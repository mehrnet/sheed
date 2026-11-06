# sheed

Deterministic billing core for the `sheed` network family.

`sheed` is a single binary with `master`, `node`, and `all` roles. Nodes hold
outbound control connections, meter subscriptions in the kernel, and never
require a per-subscription balance lease. This repository currently contains
the part that must be provably correct before any panel, database, or network
code: the **billing engine** and the **voucher token** implementation.

## Crates

| Crate | Purpose |
|---|---|
| [`crates/muv`](crates/muv) | `muv` voucher envelope: 512-bit AES-256-SIV key, 31-byte payload, 47-byte ciphertext, exactly 64 Base62 characters. |
| [`crates/sheed-billing`](crates/sheed-billing) | Pure, deterministic package selection, calendar windows, quota/roaming consumption, balance, burn, throttling, redemption, and soft multi-node accounting. |
| [`crates/sheed-control`](crates/sheed-control) | Node↔master control protocol, sequenced usage reports, snapshots/acks, resync, master hub, and the node poll loop. |
| [`crates/sheed-store`](crates/sheed-store) | Postgres-authoritative state, row-locked report/tick transactions, assignments, atomic voucher redemption, and LISTEN/NOTIFY. |
| [`crates/sheed-master`](crates/sheed-master) | Stateless master service, session/ack state, local + cross-process snapshot fan-out, and connection actor/server. |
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
  control listener with per-node certificate/token authentication. The
  panel/HTTP API, certificate-enrollment UI, metrics, and data-plane adapters
  are **not** in this repository yet.

The frozen semantics — token layout, `order_opts` v1, priority order, schedule
rules, roaming rounding, and soft-accounting rules — are in
[`docs/billing.md`](docs/billing.md). The node/master wire contract is in
[`docs/control-protocol.md`](docs/control-protocol.md). Read both before
changing the accounting or control path.

## Quick start

Postgres is required for the store/master tests. For a disposable local cluster:

```bash
eval "$(./scripts/dev-postgres.sh)"
cargo test --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
```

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
crates/sheed-master/        stateless service + connection actor/server
docs/billing.md             normative billing specification
docs/control-protocol.md    normative control protocol
docs/persistence.md         Postgres master, transactions, blue/green, server
docs/lifecycle.md           readiness, drain, and blue/green runbook
docs/security.md            mTLS, node certificates, tokens, revocation
```

## License

MIT. See [`LICENSE`](LICENSE).
