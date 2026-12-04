# sheed

Deterministic billing core for the `sheed` network family.

`sheed` is a deterministic billing and control plane for the `sheed` network
family. Nodes hold outbound control connections, meter subscriptions in the
kernel, and never require a per-subscription balance lease.

The stack is split into two binaries:

* **`sheed`** — the panel: UI/API, users, subscriptions, billing, packages, quotas, audit,
  and remote CLI/API control.
* **`sheed-node`** — the data-plane node: no login, no panel API, no user
  database; it dials its owning panel, applies assignments, and reports usage.

Both come from this workspace and share the control protocol and transport.
Infrastructure ids are machine-appointed ULIDs, never `--id 5` or other
human-chosen numbers. The panel is directory-scoped: one shared installation can serve many
independent panel instances, each with its own `sheed.toml`, database, master
key, certificates, runtime paths, and services.

## Crates

| Crate | Purpose |
|---|---|
| [`crates/sheed-id`](crates/sheed-id) | Machine-appointed ULID identifiers for panels, nodes, and future resources; no human-chosen numeric ids. |
| [`crates/muv`](crates/muv) | `muv` voucher envelope: 512-bit AES-256-SIV key, 31-byte payload, 47-byte ciphertext, exactly 64 Base62 characters. |
| [`crates/sheed-billing`](crates/sheed-billing) | Pure, deterministic quota selection, calendar windows, quota/roaming consumption, balance, burn, throttling, redemption, and soft multi-node accounting. |
| [`crates/sheed-control`](crates/sheed-control) | Node↔master control protocol, sequenced usage reports, snapshots/acks, resync, master hub, and the node poll loop. |
| [`crates/sheed-store`](crates/sheed-store) | Postgres-authoritative state, row-locked report/tick transactions, assignments, atomic voucher redemption, and LISTEN/NOTIFY. |
| [`crates/sheed-api`](crates/sheed-api) | Shared action-manifest contract: actions, fields, choices, permissions, confirmations, and input validation. |
| [`crates/sheed-master`](crates/sheed-master) | Stateless master service, session/ack state, local + cross-process snapshot fan-out, connection actor/server, and the manifest-driven HTTP API + web shell. |
| [`crates/sheed-client`](crates/sheed-client) | Manifest-driven API client: manifest rendering, typed field parsing, auto-login, and action execution. |
| [`crates/sheed-cli`](crates/sheed-cli) | `sheedctl`: compatibility CLI for the original `--server`/`--token` interface. |
| [`crates/sheed`](crates/sheed) | `sheed`: the panel binary (`init`, `config`, `serve`, `service unit`, `node-cert`, and the primary CLI). |
| [`crates/sheed-node`](crates/sheed-node) | `sheed-node`: the data-plane node binary (`init`, `config`, `status`, `run`); no panel login/API/store. |
| [`crates/sheed-transport`](crates/sheed-transport) | mTLS server/client configs, client-certificate fingerprints, and CA/certificate provisioning helpers. |

The billing crate uses no wall clock, network, or database. Callers pass Unix
timestamps and byte deltas; the engine returns charges, balance changes, and
the next decision boundary.

## Status

* `muv`: complete, byte-for-byte compatible with the reference vector.
* `sheed-billing`: complete core, with unit, integration, property, oracle,
  concurrency, and redemption-flow tests.
* `sheed-control`: protocol v12, pure node/master state machines, tokio framing,
  node poll loop, drain handling, and a reconnect supervisor, with end-to-end
  simulation tests.
* `sheed-store` + `sheed-master`: Postgres-authoritative master, transactional
  redemption, stateless services safe for blue/green overlap, and a connection
  actor, readiness probes, graceful drain for blue/green upgrades, and an mTLS
  control listener with per-node certificate/token authentication.
* `sheed-api` + `sheed-master` API + `sheed` + web shell: one owner
  capability manifest drives the HTTP API, dynamic CLI, and browser UI; the
  panel uses Argon2 passwords and hashed bearer tokens. The browser UI is
  SolidJS with manifest-driven navigation, dedicated node, inbound, and routing
  pages, searchable and paginated subscriptions, action/detail modals,
  WebSocket-first
  invalidation with an HTTP long-poll fallback, and theme/locale controls
  (English, Persian/RTL) in the account menu.
* `sheed`: runnable panel instances with directory-scoped config, per-instance
  databases/secrets/runtime paths, local or remote CLI control, optional local
  certificate generation, node-certificate issuance, and systemd unit
  rendering.
* `sheed-node`: the separate data-plane node binary. It has no panel API,
  login, user database, or Postgres dependency. It enrolls with a panel over
  mTLS using a pinned certificate and token, runs the sequenced
  assignment/snapshot/report loop, reconnects after panel restarts, writes a
  pid/status file, emits structured JSONL diagnostics that are forwarded to the
  master journal, and persists generation-tagged last-good desired state. The
  panel owns data-plane inbounds and per-subscription credentials, and pushes
  a generation-tagged desired inbound set to assigned nodes. The node renders
  WireGuard, AmneziaWG, Shadowsocks, Hysteria 2, OpenVPN, L2TP, and IKEv2
  configs from panel inbounds.
  Tunnel cores are applied with their native tools and supervised processes.
  With kernel routing enabled,
  it installs targeted fwmark rules, outbound tables, blackhole routes, and
  tunnel source-IP maps. WG/OpenVPN/SS/Hysteria 2 usage comes from core
  counters; kernel marks remain for L2TP, IKEv2, and per-route blackholes.
* The unified journal is the audit and observability plane: request IDs that
  follow an action through its job, `Assign`/`Snapshot` control messages, and
  node logs; actor/IP/user-agent attribution; security/auth events; fleet/control events;
  schedule/backup/system producers, node log forwarding, alert rule firings, a
  tamper-evident hash chain with `journal.verify`, JSONL/CSV export, retention
  with archival, and a Prometheus `/metrics` endpoint.
* Nodes can be enrolled from the panel: the panel CA issues the certificate,
  writes a one-time bundle, and registers the node.

The frozen semantics — token layout, `order_opts` v1, priority order, schedule
rules, roaming rounding, and soft-accounting rules — are in
[`docs/billing.md`](docs/billing.md). The node/master wire contract is in
[`docs/control-protocol.md`](docs/control-protocol.md). The panel contract,
CLI, and web shell are in [`docs/api.md`](docs/api.md). The instance layout,
configuration, and multi-deployment model are in
[`docs/instances.md`](docs/instances.md). The node binary and its
no-login/no-API contract are in [`docs/node.md`](docs/node.md). Portable
offline node bundles are documented in
[`docs/node-bundle.md`](docs/node-bundle.md). The in-progress
ingress/egress/kernel-routing plan is in [`TODO.md`](TODO.md). Read them before
changing the accounting, control path, or panel capability set.

## Quick start

Postgres is required for the store/master tests. For a disposable local cluster:

```bash
eval "$(./scripts/dev-postgres.sh)"
cargo test --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
(cd crates/sheed-master/web && npm ci && npm run check && npm run build)
```

CI additionally runs the privileged kernel-routing harness, verifies the
committed web bundle matches the source, and runs focused regression tests for
OpenVPN/AmneziaWG profile downloads, default routes, CCD generation, and
routing isolation. `crates/sheed-master/tests/ui_parity.rs` enforces the
API/UI contract: every action has a UI route or menu entry, every UI action
exists in the manifest, modal field kinds and static payload fields match the
API, and every UI path is documented. `docs/api-contract.json` is the
content-addressed API surface snapshot; `docs/api.md` carries its hash.
`crates/sheed-master/tests/api_contract.rs` also compares the router's actual
routes against the documented endpoint catalog. When the contract changes,
review the docs and run
`UPDATE_API_CONTRACT=1 cargo test -p sheed-master --test api_contract`.
`scripts/ci-local.sh` mirrors these checks locally, and optional pre-push hooks
can be installed with `scripts/install-hooks.sh`.

Operational hardening, deployment, backup/restore, alerts, staging smoke tests,
and recovery checks are documented in [`docs/hardening.md`](docs/hardening.md).
Code-size and duplication rules are documented in
[`docs/code-health.md`](docs/code-health.md).

## Panel API, CLI, and web shell

`sheed` serves the panel API and web shell for one instance directory. The API
manifest is the single source of truth: the CLI and browser UI render the
actions, fields, choices, permissions, and confirmation dialogs that the API
returns. The same binary can control a local instance or any remote instance.
API keys are managed with the `api_keys.*` actions; each key belongs to one
admin and either inherits that admin's permissions or uses a restricted scope
set. Key management itself is gated by separate read/create/update/delete scopes.
Subscription scopes can also be granted as own-data, limiting an admin to users
whose `managed_by` is that admin; all-data scopes see the whole panel.

```bash
cargo build -p sheed

# If you changed the web UI, rebuild the embedded SolidJS bundle first:
npm --prefix crates/sheed-master/web install
npm --prefix crates/sheed-master/web run build

# Create an instance and a local development certificate.
target/debug/sheed -C /tmp/sheed1 init \
  --name sheed1 \
  --database-url postgres://sheed@127.0.0.1:5432/sheed1 \
  --generate-certs

# Create the owner directly in Postgres and cache the CLI token.
# This is CLI-only; there is no HTTP owner-setup endpoint.
target/debug/sheed -C /tmp/sheed1 setup --username root

# Serve it, then open the web UI and sign in.
target/debug/sheed -C /tmp/sheed1 serve
target/debug/sheed -C /tmp/sheed1 actions
target/debug/sheed -C /tmp/sheed1 run subscriptions.credit \
  --field subscription_id=1 --field centi=500 --yes

# Control a remote instance with a URL and credentials.
target/debug/sheed --api-url https://panel.example.com \
  --user root --password '...' actions
```

Open `http://127.0.0.1:54330/` for the manifest-driven web shell. See
[`docs/api.md`](docs/api.md) for the manifest schema, every action, permission
scopes, error shape, and known gaps (notably: no idempotency keys yet).
See [`docs/instances.md`](docs/instances.md) for the full configuration and
multi-instance deployment model.

## Data-plane node

`sheed-node` is deliberately not a panel. It has no login, no web UI, and no
user database. It dials the panel and waits for assignments.

```bash
cargo build -p sheed -p sheed-node

# 1. On the node: create the directory. It generates its machine ID and token.
target/debug/sheed-node -C /tmp/node5 init \
  --control tls://panel.example:54331 \
  --server-name panel.example
# note the printed 26-character node ID

# 2. On the panel: issue a certificate for that exact ID.
target/debug/sheed -C /tmp/sheed1 node-cert \
  --node-id <printed-id> --output /tmp/node5-certs

# 3. Back on the node: copy the certificates. The existing ID is kept.
target/debug/sheed-node -C /tmp/node5 init \
  --ca /tmp/node5-certs/ca.crt \
  --cert /tmp/node5-certs/node.crt \
  --key /tmp/node5-certs/node.key

# 4. On the panel: provision the token and fingerprint for the same ID.
target/debug/sheed -C /tmp/sheed1 run nodes.provision \
  --field node_id=<printed-id> --field token=<token> \
  --field cert_fingerprint=<fingerprint> --yes

# 5. Run the node.
target/debug/sheed-node -C /tmp/node5 run
```

Node IDs are machine-appointed ULIDs. There is no `--id 5`; the node generates
its ID at `init` and keeps it across reinitialization.

See [`docs/node.md`](docs/node.md) for the node contract, certificate flow, and
current scope.

## What the engine guarantees

* Quotas are self-describing. The master has no product catalog and no price
  tag; `product_id` is reporting metadata only.
* Selection is exactly `(priority, expires_at, activation_seq)`, with `0` as
  the highest priority. Activation is immediate; there is no queue or stacking.
* Calendar validity starts at activation. Consumption happens only inside the
  quota's one daily window, in 15-minute slots, with a per-quota fixed UTC
  offset and no DST.
* A quota ends at validity, quota, or (for roaming) balance. Roaming drains a
  shared centi-unit balance at a per-GiB rate with exact floor rounding and a
  carried remainder.
* Vouchers are offline-minted with a shared 512-bit key. `(provider_id,
  order_id)` is the replay key; `provider_id = 0` is the master/panel channel.
  A claim is atomic, idempotent for its owning subscription, and rejected for
  any other subscription.
* Multi-node deployments use soft snapshots plus near-exhaustion throttling.
  The master ledger never overcharges; partitioned nodes can overdraw only by a
  bounded amount.

## Layout

```text
crates/muv/                 token envelope, base62, AES-256-SIV
crates/sheed-id/            machine-appointed ULID identifiers
crates/sheed-billing/       billing core
  src/quota.rs              order_opts v1 codec
  src/time.rs               schedule/window arithmetic
  src/state.rs              subscription, selection, charging, balance
  src/redemption.rs         claim, uniqueness, idempotent replay
  src/throttle.rs           near-exhaustion rate tiers
  src/node.rs               per-node soft snapshot accounting
  tests/                    integration, property, oracle, flow tests
crates/sheed-control/       control protocol + poll loop
  src/protocol.rs           versioned postcard messages
  src/frame.rs              length-prefixed tokio framing
  src/node.rs               node session, meter sampling, throttling
  src/master.rs             master hub, ledger registry, snapshots
  src/runtime.rs            async node poll loop
  tests/                    protocol properties + node/master simulation
crates/sheed-store/         Postgres state + transactional redemption
crates/sheed-api/           shared action-manifest contract
crates/sheed-client/        manifest-driven API client
crates/sheed-cli/           compatibility sheedctl binary
crates/sheed/               directory-scoped sheed panel binary
  src/config.rs             sheed.toml, path resolution, instance discovery
  src/init.rs               layout, master key, optional local certificates
  src/serve.rs              control actor + HTTP API lifecycle
  src/service.rs            systemd unit rendering
crates/sheed-node/          separate data-plane node binary
  src/config.rs             sheed-node.toml and node-local paths
  src/init.rs               node layout, token, certificate copies
  src/runtime.rs            mTLS control loop, pid, shutdown
crates/sheed-master/        stateless service + connection actor/server
  src/actions.rs            action registry and handlers
  src/api.rs                HTTP API, auth, static web shell
  web/                      SolidJS panel UI (src/; built into dist/)
docs/billing.md             normative billing specification
docs/control-protocol.md    normative control protocol
docs/persistence.md         Postgres master, transactions, blue/green, server
docs/lifecycle.md           readiness, drain, and blue/green runbook
docs/hardening.md           CI gates, preflight, backups, alerts, staging smoke
docs/code-health.md         file/function ceilings and duplicate-code ratchet
docs/security.md            mTLS, node certificates, tokens, revocation
docs/api.md                 action-manifest API, CLI, and web shell
docs/instances.md           installation/instance layout and multi-deployment
docs/node.md                node binary, no-login contract, enrollment
docs/node-bundle.md         portable offline node bundle and static cores
docs/metrics.md             live metrics, offline rollups, and shaping
TODO.md                     data-plane ingress/egress/routing roadmap
```

## License

MIT. See [`LICENSE`](LICENSE).
