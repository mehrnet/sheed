# Installations, instances, and directory scoping

Status: **implemented** by the `sheed-panel` binary (`src/panel`) and
`sheed-client` (`src/client.rs`).

One machine can host many independent sheed deployments. The **installation**
is shared and versioned; each **instance** is a directory with its own
configuration, database, secrets, certificates, runtime files, and services.

```
shared installation                    instances
/opt/sheed/                            /srv/sheed/one/
  current -> versions/0.1.0              sheed.toml
  versions/                              data/  run/  logs/
    0.1.0/bin/sheed-panel                      certs/  secrets/  services/
    0.1.0/...                          /srv/sheed/two/
                                         sheed.toml
                                         ...
```

The `sheed-panel` binary is stateless with respect to an instance. `-C <dir>` selects
the instance root; every relative path in that instance's `sheed.toml` resolves
against that root. Nothing is written to the shared installation at runtime.

```bash
/opt/sheed/current/bin/sheed-panel -C /srv/sheed/one serve
/opt/sheed/current/bin/sheed-panel -C /srv/sheed/two serve
```

## Panel and node are different modes

This document covers **panel** instances. A panel is an authority: it has a
database, users, subscriptions, billing, audit, and remote CLI/API control.

The data plane is a separate binary, `sheed-node`:

- no login, no web UI, no action manifest;
- no user database and no Postgres requirement;
- dials its owning panel over mTLS;
- applies assignments and reports usage.

A node directory uses `sheed-node.toml` and its own layout, not `sheed.toml`.
See [`node.md`](node.md) for the node contract and enrollment flow.

A node can run on a customer VPS with no panel installed. A panel can run
without a node if all data-plane work happens on remote nodes.

---

## 1. Instance layout

`sheed-panel init` creates this default layout:

```
<instance>/
  sheed.toml
  data/          future SQLite metrics and other local state
  run/           sheed.pid and runtime sockets/files
  logs/          reserved for the process supervisor
  certs/         CA + master certificate (when generated)
  secrets/       master.key, cached api.token
  services/      rendered service units
```

Every directory can be overridden independently in `[paths]`, including with
absolute paths. For example, ten instances can share the binary but keep their
data on different volumes:

```toml
[paths]
data = "/var/lib/sheed/one"
run = "/run/sheed/one"
logs = "/var/log/sheed/one"
secrets = "/etc/sheed/one"
services = "/etc/sheed/one/services"
```

Paths support a leading `~/`; absolute paths are used unchanged.

---

## 2. Configuration

`<instance>/sheed.toml` is TOML. Unknown keys are rejected so typos fail early.
All sections and keys are optional except the database and master key needed by
`serve`.

`init` writes a machine-appointed ULID to `[instance] id`. It is opaque and
must not be chosen by a human or replaced with a sequential number.

```toml
[instance]
name = "sheed1"
id = "01J..."   # machine-appointed by init; do not choose a number

[api]
listen = "127.0.0.1:54330"
# public_url = "https://panel1.example.com/panel"
# sub_base_path = "sub/"

[control]
listen = "127.0.0.1:54331"
require_node_auth = true
# tls_cert = "certs/master.crt"
# tls_key = "certs/master.key"
# client_ca = "certs/ca.crt"

# Optional outbound control for a panel with no public endpoint. Each entry
# dials a node's reverse-control listener and runs the master side of the
# protocol over the resulting WebSocket.
# [[control.reverse]]
# url = "wss://node1.example.com:4443/control"
# socks5 = "127.0.0.1:1080"      # SOCKS5h proxy, optional
# server_name = "node1.example.com"
# token = "reverse-control-token"

[database]
url = "postgres://sheed@127.0.0.1:5432/sheed1"
# url_env = "SHEED_DATABASE_URL"

[master]
key_file = "secrets/master.key"
drain_timeout_seconds = 30

[paths]
data = "data"
run = "run"
logs = "logs"
certs = "certs"
secrets = "secrets"
services = "services"
```

### Overrides

| Setting | CLI override | Environment |
|---|---|---|
| Instance root | `-C`, `--directory` | `SHEED_HOME` |
| Config file | `--config` | `SHEED_CONFIG` |
| API URL | `--api-url` | `SHEED_API_URL` |
| Token | `--token` | `SHEED_TOKEN` |
| Username | `--user` | `SHEED_USER` |
| Password | `--password` | `SHEED_PASSWORD` |
| Database URL | `serve --database-url` | `SHEED_DATABASE_URL` fallback |

Relative CLI path overrides (`--key-file`, `--tls-cert`, `--tls-key`,
`--client-ca`, `service unit --output`) resolve against the instance root.

`sheed config` prints the resolved view. `sheed config --json` is suitable for
automation. Database credentials are redacted as `postgres://***@host/db`.

### API URL resolution

1. `--api-url` / `SHEED_API_URL`
2. `api.public_url`
3. `http://<api.listen>`, with `0.0.0.0`/`[::]` mapped to loopback
4. default `http://127.0.0.1:54330`

### Panel and subscription base paths

`api.public_url` is the panel base URL: its scheme, host/port, and optional
path component are the panel base path (for example
`https://panel1.example.com/panel`). The CLI and panel API clients use it as
the prefix for `/api/v1/...`, `/mb/api/...`, and `/pg/api/...`.

Public subscription links are independent. `api.sub_base_path` defaults to
`sub/` and is resolved against the origin (scheme + host/port) of the panel base
URL, without inheriting the panel base path. With the example above:

* panel base: `https://panel1.example.com/panel`
* subscription base: `https://panel1.example.com/sub/`
* concrete subscription URL: `https://panel1.example.com/sub/<token>`

Setting `sub_base_path = "links/"` changes subscription URLs to
`https://panel1.example.com/links/<token>` while leaving the panel base path
unchanged. The default `/sub/<token>` route remains an alias for existing links.
A reverse proxy that exposes a panel base path must route that prefix to sheed;
the subscription prefix is configured separately and should be routed directly.

---

## 3. Creating an instance

```bash
sheed-panel -C /srv/sheed/one init \
  --name one \
  --database-url postgres://sheed@127.0.0.1:5432/sheed_one
```

`init` is idempotent and safe to re-run to add missing pieces. It:

* creates the layout directories;
* writes `sheed.toml`;
* creates a 512-bit voucher master key at `secrets/master.key` with mode `0600`;
* **never rotates an existing master key**, even with `--force`, because that
  would invalidate every outstanding voucher.

`--force` rewrites the configuration and (with `--generate-certs`) the local
certificates. It does not touch the master key.

### Certificates

```bash
sheed-panel -C /srv/sheed/one init --generate-certs --force
```

This generates a local CA and master certificate and writes:

```
certs/ca.crt       public CA certificate
certs/ca.key       CA private key (development convenience only)
certs/master.crt   master server certificate
certs/master.key   master server private key
```

For production, keep `ca.key` offline and issue the master and node
certificates separately, as described in [`security.md`](security.md). Point
`control.tls_cert`, `control.tls_key`, and `control.client_ca` at the deployed
files.

### Reverse control

A panel that is not reachable from the internet can still drive nodes: the node
listens for a TLS WebSocket and the panel dials it.

```bash
sheed-panel -C /srv/sheed/one node-cert --node-id 01J... \
  --dns-name node1.example.com --output /srv/sheed/issued/node1
```

`--dns-name` adds an extra SAN so the panel can verify the node over the
internet. The resulting certificate carries both `sheed-node-<id>` and the
public name, and is valid for client and server authentication. Configure the
node's `[panel] listen` and `reverse_token`, then add a `[[control.reverse]]`
entry on the panel. The node must present the bearer token on the WebSocket
handshake; the panel verifies the node certificate against `control.client_ca`.

---

## 4. Serving an instance

```bash
sheed-panel -C /srv/sheed/one serve
```

This connects to Postgres, opens the control and API listeners, serves the web
shell, and writes `run/sheed.pid`. `SIGTERM`/`SIGINT` triggers a graceful
drain: `/readyz` becomes `503`, connected nodes receive `Drain`, and the
process exits after the drain deadline.

Useful overrides:

```bash
sheed-panel -C /srv/sheed/one serve \
  --api-listen 127.0.0.1:54330 \
  --control-listen 127.0.0.1:54331 \
  --database-url postgres://sheed@127.0.0.1:5432/one \
  --drain-timeout 45
```

* `--no-control` serves only the API and web shell.
* If all three mTLS paths are configured, the control listener uses mTLS and
  per-node certificate/token authentication.
* Without TLS, the control listener is allowed only on loopback and node
  authentication is disabled with a warning. `--insecure-control` overrides the
  loopback restriction and should never be used in production.
* Partial TLS configuration is an error.

The API URL printed on startup is derived from the bound listener, so it
reflects `--api-listen` overrides; `api.public_url` takes precedence when set.

---

## 5. Controlling a local or remote instance

All panel capabilities remain available from the CLI. With `-C`, the CLI uses
that instance's API URL and cached token:

```bash
# Owner creation is local-only: it writes to the instance Postgres database.
sheed-panel -C /srv/sheed/one setup --username root
# Login obtains a fresh HTTP bearer token from the running panel.
sheed-panel -C /srv/sheed/one login --username root
sheed-panel -C /srv/sheed/one actions
sheed-panel -C /srv/sheed/one show subscriptions.activate_quota
sheed-panel -C /srv/sheed/one run subscriptions.activate_quota \
  --field subscription_id=1 --field bytes=10737418240 --yes
sheed-panel -C /srv/sheed/one status
```

`setup` and `login` save the returned token to `secrets/api.token` by default
when an instance config exists. Use `--save-token FILE` to choose another path;
`sheed logout` removes the cached token.

### Remote control

Point the same binary at any instance:

```bash
sheed --api-url https://panel1.example.com \
      --user root --password '...' actions

sheed --api-url https://panel2.example.com \
      --token "$SHEED_TOKEN" status
```

Credential resolution:

1. `--token` / `SHEED_TOKEN`;
2. `--user` / `SHEED_USER` → login, using `--password` / `SHEED_PASSWORD` or a
   TTY prompt;
3. cached `<instance>/secrets/api.token`;
4. otherwise the command fails with a clear message.

Passing `--user` bypasses the cached token, which is useful after a password
change. For automation, prefer a token.

---

## 6. Service units

Render a systemd unit for one instance:

```bash
sheed-panel -C /srv/sheed/one service unit
sheed-panel -C /srv/sheed/one service unit --user sheed-panel \
  --output /etc/systemd/system/sheed-one.service
```

The unit uses the current executable, sets `WorkingDirectory`, runs
`sheed-panel -C <root> serve`, restarts on failure, and allows a stop timeout derived
from `master.drain_timeout_seconds`. The command only writes the file; it does
not call `systemctl`.

Typical install:

```bash
sheed-panel -C /srv/sheed/one service unit --user sheed-panel \
  --output /etc/systemd/system/sheed-one.service
systemctl daemon-reload
systemctl enable --now sheed-one
```

---

## 7. Many instances on one host

Give every instance distinct listeners, database, root, and secrets:

```bash
for name in one two three; do
  sheed-panel -C "/srv/sheed/$name" init --name "$name" \
    --database-url "postgres://sheed@127.0.0.1:5432/sheed_$name"
done
```

Then edit each `sheed.toml`:

```toml
# /srv/sheed/one/sheed.toml
[api]     listen = "127.0.0.1:54330"
[control] listen = "127.0.0.1:54331"

# /srv/sheed/two/sheed.toml
[api]     listen = "127.0.0.1:54340"
[control] listen = "127.0.0.1:54341"
```

Postgres is shared as a server, but each instance uses its own database and
its own master key. Nothing in `/opt/sheed` is instance-specific.

Recommended Postgres layout:

```sql
CREATE DATABASE sheed_one;
CREATE DATABASE sheed_two;
CREATE DATABASE sheed_three;
```

---

## 8. Relationship to blue/green

`serve` still relies on the Postgres-authoritative design in
[`persistence.md`](persistence.md) and the lifecycle contract in
[`lifecycle.md`](lifecycle.md). Directory scoping does not change the data
plane:

* the API and control listeners are configured per instance;
* two processes for the same instance must use the same database and master
  key but different listener addresses during a handoff;
* `Drain` and `/readyz` remain the switch-over signals.

The instance directory is the natural place for per-deployment certificates,
tokens, and service units, which keeps a blue/green pair isolated from other
deployments on the same host.

---

## 9. Tests

* `src/panel`: config defaults, path resolution, API URL derivation, TLS
  completeness, init idempotence/key retention, unit rendering, URL redaction,
  and CLI integration tests for `init`, `config`, and `service unit`.
* `src/client.rs`: field parsing, defaults, and missing-field behavior.

A manual multi-instance smoke test runs two instances against separate
databases and confirms each sees only its own subscriptions.

### Access groups and provisioning templates

An access group defines inbounds and outbounds. A provisioning template combines
one access group with default quota terms applied when provisioning. Typical
presets:

| Tier | Access | Default quota |
|---|---|---|
| Basic | WireGuard inbound + one direct outbound | 50 GiB |
| VIP | WireGuard inbound + premium tunnel outbounds | 200 GiB |
A subscription owns one Access Group. Top-ups stack quotas on the same
subscription. Routes may only use outbounds allowed by that Access Group, and
node policy only projects inbound users allowed by it. Disabled Access Groups
and disabled outbounds do not grant runtime access. When
the subscription has no remaining quota, its routes are blackholed without
affecting other subscriptions. Old `/sub/{package_id}/{token}` URLs remain
usable as data-only aliases when stored in `subscriptions.subscription_token`.
