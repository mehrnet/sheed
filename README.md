# sheed

Deterministic billing core for the `sheed` network family.

`sheed` is a deterministic billing and control plane for the `sheed` network
family. Nodes hold outbound control connections, meter subscriptions in the
kernel, and never require a per-subscription balance lease.

The binary is **directory-scoped**: one shared installation can serve many
independent instances on the same machine. Each instance has its own
`sheed.toml`, database, master key, certificates, runtime paths, and services;
the binaries and modules are shared and versioned outside the instance.

## Crates

| Crate | Purpose |
|---|---|
| [`crates/muv`](crates/muv) | `muv` voucher envelope: 512-bit AES-256-SIV key, 31-byte payload, 47-byte ciphertext, exactly 64 Base62 characters. |
| [`crates/sheed-billing`](crates/sheed-billing) | Pure, deterministic package selection, calendar windows, quota/roaming consumption, balance, burn, throttling, redemption, and soft multi-node accounting. |
| [`crates/sheed-control`](crates/sheed-control) | Node↔master control protocol, sequenced usage reports, snapshots/acks, resync, master hub, and the node poll loop. |
| [`crates/sheed-store`](crates/sheed-store) | Postgres-authoritative state, row-locked report/tick transactions, assignments, atomic voucher redemption, and LISTEN/NOTIFY. |
| [`crates/sheed-api`](crates/sheed-api) | Shared action-manifest contract: actions, fields, choices, permissions, confirmations, and input validation. |
| [`crates/sheed-master`](crates/sheed-master) | Stateless master service, session/ack state, local + cross-process snapshot fan-out, connection actor/server, and the manifest-driven HTTP API + web shell. |
| [`crates/sheed-client`](crates/sheed-client) | Manifest-driven API client: manifest rendering, typed field parsing, auto-login, and action execution. |
| [`crates/sheed-cli`](crates/sheed-cli) | `sheedctl`: compatibility CLI for the original `--server`/`--token` interface. |
| [`crates/sheed`](crates/sheed) | `sheed`: directory-scoped instance runner (`init`, `config`, `serve`, `service unit`) and the primary CLI. |
| [`crates/sheed-transport`](crates/sheed-transport) | mTLS server/client configs, client-certificate fingerprints, and CA/certificate provisioning helpers. |

The billing crate uses no wall clock, network, or database. Callers pass Unix
timestamps and byte deltas; the engine returns charges, balance changes, and
the next decision boundary.

## Status

* `muv`: complete, byte-for-byte compatible with the reference vector.
* `sheed-billing`: complete core, with unit, integration, property, oracle,
  concurrency, and redemption-flow tests.
* `sheed-control`: protocol v3, pure node/master state machines, tokio framing,
  node poll loop, drain handling, and a reconnect supervisor, with end-to-end
  simulation tests.
* `sheed-store` + `sheed-master`: Postgres-authoritative master, transactional
  redemption, stateless services safe for blue/green overlap, and a connection
  actor, readiness probes, graceful drain for blue/green upgrades, and an mTLS
  control listener with per-node certificate/token authentication.
* `sheed-api` + `sheed-master` API + `sheed` + web shell: one owner
  capability manifest drives the HTTP API, dynamic CLI, and browser UI; the
  panel uses Argon2 passwords and hashed bearer tokens.
* `sheed`: runnable instances with directory-scoped config, per-instance
  databases/secrets/runtime paths, local or remote CLI control, optional local
  certificate generation, and systemd unit rendering. Certificate-enrollment
  UI, metrics, and data-plane adapters (simple-vless/WireGuard) are **not** in
  this repository yet.

The frozen semantics — token layout, `order_opts` v1, priority order, schedule
rules, roaming rounding, and soft-accounting rules — are in
[`docs/billing.md`](docs/billing.md). The node/master wire contract is in
[`docs/control-protocol.md`](docs/control-protocol.md). The panel contract,
CLI, and web shell are in [`docs/api.md`](docs/api.md). The instance layout,
configuration, and multi-deployment model are in
[`docs/instances.md`](docs/instances.md). Read them before changing the
accounting, control path, or panel capability set.

## Quick start

Postgres is required for the store/master tests. For a disposable local cluster:

```bash
eval "$(./scripts/dev-postgres.sh)"
cargo test --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
```

## Panel API, CLI, and web shell

`sheed` serves the panel API and web shell for one instance directory. The API
manifest is the single source of truth: the CLI and browser UI render the
actions, fields, choices, permissions, and confirmation dialogs that the API
returns. The same binary can control a local instance or any remote instance.

```bash
cargo build -p sheed

# Create an instance and a local development certificate.
target/debug/sheed -C /tmp/sheed1 init \
  --name sheed1 \
  --database-url postgres://sheed@127.0.0.1:5432/sheed1 \
  --generate-certs

# Serve it, then set up the owner in another shell.
target/debug/sheed -C /tmp/sheed1 serve
target/debug/sheed -C /tmp/sheed1 setup --username root   # saves the token
target/debug/sheed -C /tmp/sheed1 actions
target/debug/sheed -C /tmp/sheed1 run subscriptions.credit \
  --field subscription_id=1 --field centi=500 --yes

# Control a remote instance with a URL and credentials.
target/debug/sheed --api-url https://panel.example.com \
  --user root --password '...' actions
```

Open `http://127.0.0.1:54330/` for the manifest-driven web shell. See
[`docs/api.md`](docs/api.md) for the manifest schema, every action, role
permissions, error shape, and known gaps (notably: no idempotency keys yet).
See [`docs/instances.md`](docs/instances.md) for the full configuration and
multi-instance deployment model.

## What the engine guarantees

* Packages are self-describing. The master has no product catalog and no price
  tag; `product_id` is reporting metadata only.
* Selection is exactly `(priority, expires_at, activation_seq)`, with `0` as
  the highest priority. Activation is immediate; there is no queue or stacking.
* Calendar validity starts at activation. Consumption happens only inside the
  package's one daily window, in 15-minute slots, with a per-package fixed UTC
  offset and no DST.
* A package ends at validity, quota, or (for roaming) balance. Roaming drains a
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
crates/sheed-billing/       billing core
  src/package.rs            order_opts v1 codec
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
crates/sheed/               directory-scoped sheed binary
  src/config.rs             sheed.toml, path resolution, instance discovery
  src/init.rs               layout, master key, optional local certificates
  src/serve.rs              control actor + HTTP API lifecycle
  src/service.rs            systemd unit rendering
crates/sheed-master/        stateless service + connection actor/server
  src/actions.rs            action registry and handlers
  src/api.rs                HTTP API, auth, static web shell
  web/                      manifest-driven browser UI
docs/billing.md             normative billing specification
docs/control-protocol.md    normative control protocol
docs/persistence.md         Postgres master, transactions, blue/green, server
docs/lifecycle.md           readiness, drain, and blue/green runbook
docs/security.md            mTLS, node certificates, tokens, revocation
docs/api.md                 action-manifest API, CLI, and web shell
docs/instances.md           installation/instance layout and multi-deployment
```

## License

MIT. See [`LICENSE`](LICENSE).
