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

The billing crate uses no wall clock, network, or database. Callers pass Unix
timestamps and byte deltas; the engine returns charges, balance changes, and
the next decision boundary.

## Status

* `muv`: complete, byte-for-byte compatible with the reference vector.
* `sheed-billing`: complete core, with unit, integration, property, oracle,
  concurrency, and redemption-flow tests.
* Panel, persistence, HTTP, and node data-plane integration are **not** in this
  repository yet.

The frozen semantics — token layout, `order_opts` v1, priority order, schedule
rules, roaming rounding, and soft-accounting rules — are in
[`docs/billing.md`](docs/billing.md). Read that before changing anything in the
accounting path.

## Quick start

```bash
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
docs/billing.md             normative specification
```

## License

MIT. See [`LICENSE`](LICENSE).
