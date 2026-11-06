# `sheed-node`: the data-plane node

Status: **implemented** in `crates/sheed-node`.

A node is **not** a panel. It has no web UI, no login, no action manifest, no
user database, and no authoritative billing state. It is a projection and
executor:

> The panel owns users and subscriptions. The node owns only the compiled
> data-plane state and reports usage back.

This is the difference that keeps the system from becoming another 3x-ui: there
is exactly one user authority, and no node can create a competing user record.

---

## 1. Panel vs node

| | `sheed` panel | `sheed-node` node |
|---|---|---|
| Login / UI | Yes | **No** |
| Action manifest | Yes | **No** |
| User/subscription authority | Yes | **No** |
| Database | Postgres | local state only |
| HTTP API | Yes | **No** |
| Control connection | Parent/child panels, nodes | Dials the owning panel |
| Main job | users, billing, grants, audit | apply assignments, meter, report |
| Binary | `sheed` | `sheed-node` |

A node can run on a customer VPS with no Postgres and no public API. It only
needs its config, certificates, token, and a data directory.

---

## 2. Node directory

```text
<node>/
  sheed-node.toml
  certs/
    ca.crt
    node.crt
    node.key
  secrets/
    node.token
  state/
    sheed-node.pid
    (future: applied generation, last-good desired state)
  data/
  logs/
```

No `sheed.toml`, no panel database, no `panel_users`, no web assets.

---

## 3. Configuration

```toml
[node]
name = "node-5"
id = 5
token_file = "secrets/node.token"
report_interval_ms = 10000
heartbeat_interval_ms = 30000

[panel]
control = "tls://panel.example:54331"
server_name = "panel.example"
ca = "certs/ca.crt"
cert = "certs/node.crt"
key = "certs/node.key"

[paths]
state = "state"
data = "data"
logs = "logs"
secrets = "secrets"
certs = "certs"
```

The panel assigns the node id and token. The node never assigns an id itself.
The client certificate must be signed by the node CA and its SHA-256
fingerprint must be pinned on the panel.

---

## 4. Setup flow

### Development / self-signed CA

On the panel instance:

```bash
sheed -C /srv/sheed/panel init --generate-certs

sheed -C /srv/sheed/panel node-cert --node-id 5 \
  --output /srv/sheed/issued/node-5
```

This issues `node.crt`, `node.key`, and `ca.crt`, and prints the certificate
fingerprint. In production the CA key should be offline; use an offline CA and
copy the resulting files to the node instead of keeping `ca.key` on the panel.

On the node VPS:

```bash
sheed-node -C /srv/sheed/node-5 init \
  --id 5 \
  --control tls://panel.example:54331 \
  --server-name panel.example \
  --ca /srv/sheed/issued/node-5/ca.crt \
  --cert /srv/sheed/issued/node-5/node.crt \
  --key /srv/sheed/issued/node-5/node.key
```

`init` copies the certificates, creates the directory layout, and generates a
node token if one was not supplied. The token is printed once; provision it on
the panel with the fingerprint:

```bash
sheed -C /srv/sheed/panel run nodes.provision \
  --field node_id=5 \
  --field token=<node-token> \
  --field cert_fingerprint=<fingerprint> --yes
```

Then run the node:

```bash
sheed-node -C /srv/sheed/node-5 run
```

### Checking state

```bash
sheed-node -C /srv/sheed/node-5 config --json
sheed-node -C /srv/sheed/node-5 status
```

`status` reports the configured panel, node id, and whether the pid file points
at a live process. It does not expose a login or a control API.

---

## 5. Connection and reconnection

The node dials the panel over mTLS, presents its client certificate and bearer
token, and runs the control loop:

- receives assignments and snapshots;
- applies throttling/blocking decisions;
- reports usage;
- reconnects with backoff after a panel restart or network failure;
- writes `state/sheed-node.pid` and removes it on graceful shutdown.

The node keeps its last applied state while disconnected. A panel restart does
not stop existing user traffic; the node reconnects and resynchronizes.

---

## 6. Current scope

Implemented now:

- node directory/config/token lifecycle;
- certificate fingerprint display and issuance helper on the panel;
- mTLS connection to the panel;
- the existing sequenced assignment/snapshot/report loop;
- pid/status/shutdown handling;
- logging of throttle/assignment changes.

Next:

- Xray config compiler and user projection;
- WireGuard interface/peer projection;
- kernel/Xray usage meter;
- desired-state generation/ack and last-good config;
- relay/forward tasks for relay nodes.

The node intentionally does not depend on `sheed-master`, `sheed-store`,
`sheed-api`, `axum`, or `sqlx`. It shares only the control protocol and
transport crates.

---

## 7. Security

- mTLS client certificate signed by the node CA.
- Per-node bearer token stored as a hash on the panel.
- Certificate fingerprint pinned on the panel.
- Revocation is a panel-side node record change; the node is rejected at the
  next `Hello`.
- The node has no inbound panel API. Only the outbound control connection.
- The node token file and private key are mode `0600`.
