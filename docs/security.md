# Node authentication and transport security

The node control plane uses **mutual TLS plus a per-node bearer token**. A node
must present:

1. a client certificate signed by the node CA;
2. a `Hello` carrying the node's secret token.

The master binds both to a Postgres node record. Neither factor alone is
sufficient.

The transport is **raw TLS passthrough**: nginx/haproxy forwards the encrypted
TCP stream to the master, and the master terminates TLS. The HTTP panel/health
listener remains a separate local HTTP port behind the proxy.

---

## 1. Trust boundaries

| Secret | Holder | Stored at rest |
|---|---|---|
| Node CA private key | Panel instance (`certs/ca.key`) | Move offline for production; never on a node |
| Node CA certificate | Master, nodes | Public |
| Master server cert/key | Master | PEM files, `0600` key |
| Node client cert/key | One node | PEM files, `0600` key |
| Per-node token | Master + one node | Master stores only `SHA-256(token)` |
| Postgres credentials | Master | Deployment secret |

The master does **not** need the CA private key at runtime. Compromise of a
node gives the attacker that node's certificate and token only; the master can
revoke the node and rotate both.

---

## 2. Node record

Migration `0002_nodes.sql`:

```sql
nodes(
    id TEXT PRIMARY KEY,             -- machine-appointed ULID
    token_hash BYTEA NOT NULL CHECK (octet_length(token_hash) = 32),
    cert_fingerprint BYTEA NOT NULL CHECK (octet_length(cert_fingerprint) = 32),
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    created_at BIGINT NOT NULL,
    last_seen_at BIGINT
);
```

* `cert_fingerprint` is `SHA-256` of the client certificate DER.
* `token_hash` is `SHA-256` of the raw token.
* `revoked = true` rejects the node even if cert and token are otherwise valid.
* Re-provisioning through `PgStore::upsert_node` rotates both and clears
  revocation.

`PgStore::authenticate_node` compares both digests with constant-time equality.
A missing, revoked, or mismatched node returns `false`; the service responds
with `ErrorCode::Unauthorized` and never registers the session.

---

## 3. Enrollment flow

1. **Generate the CA once** and keep the private key offline:

   ```rust
   use sheed_transport::certs::GeneratedCa;
   let ca = GeneratedCa::generate()?;
   // Store ca.cert_pem publicly; keep ca.key_pem offline.
   ```

2. **Issue the master server certificate** for the proxy hostname/IP:

   ```rust
   let server = ca.issue_server(&["master.example.com", "127.0.0.1"])?;
   ```

3. **For each node**:
   * generate a high-entropy token with the panel's CSPRNG;
   * issue a client certificate for the node's machine-appointed ULID
     (`ca.issue_client(node_id)?`);
   * store the node record with the token and `client.fingerprint`;
   * deliver the token, client cert/key, and **CA certificate** to the node.

   ```rust
   store.upsert_node(node_id, &token, client.fingerprint, now).await?;
   ```

4. **Master server config**:

   ```rust
   let tls = sheed_transport::server_config(
       &server.cert_pem,
       &server.key_pem,
       &ca.cert_pem,
   )?;
   server::serve_tls_with_shutdown(
       control_listener,
       service,
       tls,
       server::shutdown_signal(),
       server::DEFAULT_DRAIN_TIMEOUT,
   )
   .await?;
   ```

5. **Node client config**:

   ```rust
   let tls = sheed_transport::client_config(
       &node_cert.cert_pem,
       &node_cert.key_pem,
       &ca.cert_pem,
   )?;
   let mut config = NodeConfig::new(node_id);
   config.auth_token = NodeToken::new(token);

   let connector = || async {
       sheed_transport::connect_tls(master_addr, "master.example.com", tls.clone())
           .await
           .map_err(|error| NodeError::Transport(error.to_string()))
   };
   sheed_control::run_node_forever(connector, &mut session, &mut meter, &mut sink).await
   ```

`NodeConfig` and `Hello` implement redacted `Debug` for the token. Do not log
the raw token or private keys.

---

## 4. Handshake checks

1. TLS handshake: the client cert must chain to the configured node CA.
2. The master computes `SHA-256(leaf DER)`.
3. `Hello` arrives with `auth_token` and `node_id` (protocol v4). The node id is a machine-appointed ULID.
4. The store checks:
   * node exists;
   * not revoked;
   * constant-time token hash match;
   * constant-time certificate fingerprint match.
5. On success, `last_seen_at` is updated, the session is registered, and the
   master sends `Welcome`, assignments, and snapshots.
6. On failure, the master sends `Error { code: Unauthorized }` and does not
   register the session. The node supervisor backs off and retries.

The certificate's CN is informational (`sheed-node-<id>`); the authenticated
identity is the pinned fingerprint plus the token bound to the same node row.
A certificate issued for node A cannot claim node B unless it also has B's
token and B's fingerprint is replaced in the database.

---

## 5. Rotation and revocation

**Token rotation** (certificate unchanged):

```rust
store.upsert_node(node_id, &new_token, existing_fingerprint, now).await?;
```

**Certificate rotation** (token unchanged):

```rust
store.upsert_node(node_id, &existing_token, new_fingerprint, now).await?;
```

**Revoke immediately**:

```rust
store.set_node_revoked(node_id, true).await?;
```

Because the check happens on every new `Hello`, revocation takes effect at the
next reconnect. To force a reconnect, the operator can drain the node's
connection (the same `Drain` mechanism used for deployments) or revoke and wait
for the node's next reconnect.

TLS-level CRL/OCSP is not used; the Postgres node record is the revocation
source of truth. The TLS handshake may still succeed with a revoked cert, but
the application rejects the node before any data is accepted.

---

## 6. Proxy configuration

HTTP panel/health:

* nginx/haproxy terminates public HTTPS on `127.0.0.1:54330`.
* `/readyz` is the health check; `/healthz` is liveness.

Node control:

* nginx/haproxy **stream passthrough** to `127.0.0.1:54331`.
* Do not terminate TLS at the proxy; the master must see the client
  certificate for fingerprint pinning.

```nginx
stream {
    upstream sheed_control {
        server 127.0.0.1:54331;
    }
    server {
        listen 8443 ssl;   # proxy TLS is passthrough; certs are master-managed
        proxy_pass sheed_control;
        proxy_timeout 1h;
    }
}
```

(The exact `stream` listener should not perform TLS termination. If the proxy
does terminate TLS, it must forward the verified client certificate to the
master via a trusted mechanism; that adapter is not implemented.)

### Reverse control

When the panel has no public endpoint, the direction is inverted: the node
listens and the panel dials it.

* The node serves TLS WebSocket on `[panel] listen` using its own certificate.
  It does not request a client certificate.
* The panel verifies the node certificate against `control.client_ca` and
  records the leaf fingerprint as the peer identity, exactly as it would for a
  dial-in node.
* The node requires `Authorization: Bearer <reverse_token>` on the WebSocket
  handshake; a wrong or missing token gets `401` and no session.
* The node certificate needs a SAN the panel can verify (its public DNS name),
  issued with `sheed node-cert --dns-name`. `sheed-node-<id>` remains the
  common name and first SAN.

The panel still authenticates the node's `Hello` token and certificate
fingerprint against the node record, so the bearer token alone is not enough to
impersonate a node.

---

## 7. Panel authentication

The HTTP panel uses a separate credential system from node mTLS:

* **Passwords** are hashed with Argon2 (the `argon2` defaults, Argon2id) and a
  random per-user salt. Plaintext is never stored or logged.
* **Bearer tokens** are 32 random bytes rendered as 64 hex characters. The
  database stores only `SHA-256(token)`; the raw value is returned once at
  setup/login/token creation.
* **Owner creation is CLI-only.** `sheed -C <instance> setup` writes directly
  to the instance Postgres database. There is no owner-creation HTTP endpoint;
  `POST /api/v1/setup` is not routed (405). This prevents a remote race where an
  attacker creates the first owner through a proxied panel. `panel_users` still
  has a partial unique index on `role = 'owner'`.
* **Permission scopes** are stored per panel account as a JSON array; the owner
  has `*`, and admins have no implicit role bundle. The manifest filters actions
  the caller cannot execute, and the action endpoint re-checks every required
  scope server-side. An admin with panel-admin management scopes can only grant
  scopes it already holds and only manage accounts whose scopes are a subset of
  its own.
* **Subscription page templates are admin-authored code.** Templates are
  rendered server-side with Jinja-compatible HTML and receive only the
  subscription view and merged settings. Autoescaping is enabled by default;
  only admins with both `subscriptions.templates.read` and
  `subscriptions.templates.write` can edit templates, defaults, or per-user
  overrides. The panel does not compile JSX; precompile it to HTML
  first. Rendered custom pages are sandboxed with an opaque origin so template
  scripts cannot read panel storage or call authenticated panel APIs.
* **Subscription data has an ownership range.** `subscriptions.managed_by`
  records the admin that created or redeemed the user; all-data subscription
  scopes see every user, while own-data scopes see and mutate only that admin's
  users. `own_permissions` is stored separately from `permissions`, and every
  subscription action passes through one policy module that extracts the target
  and re-checks ownership server-side. Existing users are backfilled to the
  owner. A row with no manager stays owner-only rather than being implicitly
  visible to every admin.
* **Authorization changes are journaled.** Panel-admin scope/disable/delete
  changes, API-key creation/update/revocation/deletion, denied capabilities, and
  failed ownership checks produce explicit `security` journal entries with the
  acting admin and the new scopes or target action.
* **API keys are admin-owned credentials.** Key management is gated by
  separate `api_keys.read`, `api_keys.create`, `api_keys.update`, and
  `api_keys.delete` scopes. Admins manage their own keys; only the owner can
  target another admin. A key either inherits the owning admin's current
  permissions or stores a subset that is intersected with the admin's current
  permissions at authentication time, so reducing an admin's access also
  reduces existing keys.
* **Transport.** The panel listener is plain HTTP on loopback
  (`127.0.0.1:54330`). The public edge must terminate HTTPS. The web shell keeps
  the token in `localStorage` and sends it as `Authorization: Bearer`, so there
  is no cookie-based CSRF surface; do not expose the loopback port directly.
* **Instance scoping.** `sheed` keeps each deployment's cached CLI token at
  `<instance>/secrets/api.token` with mode `0600`; `sheed logout` removes it.
  Remote invocations can instead pass `--token`, or `--user`/`--password` for
  automatic login. No token is shared between instances by default.

API keys can be listed, re-scoped, revoked, or deleted with `api_keys.*`;
package subscription URLs can be rotated with
`subscriptions.rotate_package_token`. The owner, or an admin holding the
`panel.admins.*` scopes, can create and manage less-privileged admins.
Subscription users are not panel logins.
See [`api.md`](api.md) and [`instances.md`](instances.md) for the full contract.

---

## 8. Failure behavior

| Condition | Result |
|---|---|
| No client certificate | TLS handshake fails; no session. |
| Unknown node id | `Unauthorized`; no session. |
| Wrong token | `Unauthorized`; no session. |
| Cert fingerprint mismatch | `Unauthorized`; no session. |
| Revoked node | `Unauthorized`; no session. |
| Postgres unavailable during auth | Service error; the actor fails closed; readiness 503. |
| Token/cert rotated | Next reconnect uses the new values. |

Readiness uses Postgres connectivity and the lifecycle state; `/readyz` is 503
while draining or failed.

---

## 9. Tests

* `crates/sheed-transport/tests/transport.rs`:
  * mTLS roundtrip and fingerprint equality;
  * a client certificate from another CA is rejected;
  * generated fingerprints match the DER digest.
* `crates/sheed-store/tests/store.rs`:
  * token/certificate binding, wrong token, wrong fingerprint, missing node,
    revocation, and re-provisioning.
* `crates/sheed-master/tests/service.rs`:
  * authenticated `Hello`, wrong token, unverified peer, and revoked node.
* `crates/sheed-master/tests/tls.rs`:
  * full mTLS + token + report/ack + drain over a real TLS stream.
* `crates/sheed-store/tests/store.rs` and
  `crates/sheed-master/tests/api.rs`:
  * CLI owner creation, login, Argon2 verification, bearer-token hashing and
    revocation, one-owner enforcement, manifest permission filtering, and
    401/403 paths.

CI runs these against a Postgres service.
