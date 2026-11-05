# Durable master: persistence, service, server

Status: **implemented** in `crates/sheed-store` and `crates/sheed-master`.
The billing semantics remain in [`billing.md`](billing.md); the wire contract
remains in [`control-protocol.md`](control-protocol.md).

---

## 1. Layers

| Layer | Responsibility |
|---|---|
| `sheed-billing` | Pure engine. `SubscriptionSnapshot` v1 captures its exact state. |
| `sheed-store` | SQLite WAL schema, subscription snapshots, assignments, atomic voucher redemption. |
| `sheed-master` | `MasterService`: load the hub, write-through every ledger change, expose redemption and admin operations. |
| `sheed-master::server` | Connection actor, per-connection queues, transport-agnostic stream handler, insecure TCP listener helper. |

The master is still **single-writer**. SQLite serializes writes; the service
owns one in-memory `MasterHub` that is reconstructed at startup.

---

## 2. Snapshot format

`sheed-billing::snapshot::SubscriptionSnapshot` (schema version **1**) is a
postcard-serialized blob containing:

* subscription id, balance, `last_event_at`, active device count;
* next package id and next activation sequence;
* every package: terms, activation/expiry, activation sequence, remaining
  bytes, roaming remainder numerator, burned/exhausted flags.

`Subscription::from_snapshot` validates every invariant before accepting the
state: package terms, expiry = activation + duration, quota bounds, roaming
remainder range, duplicate ids/sequences, next-id monotonicity, and
activation ≤ last event. Corrupt state is rejected, not normalized (the one
exception is a quota package persisted at zero without the `exhausted` bit,
which is canonicalized to exhausted).

The **control version** (the `version` in control-protocol snapshots) is stored
separately from the state blob. It is monotonic across restarts so nodes never
see a rewound snapshot.

---

## 3. SQLite schema (v1)

```sql
meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
-- schema_version, next_subscription_id

subscriptions(
    id INTEGER PRIMARY KEY,
    control_version INTEGER NOT NULL,
    state BLOB NOT NULL,          -- postcard(SubscriptionSnapshot)
    updated_at INTEGER NOT NULL
);

assignments(
    node_id INTEGER NOT NULL,
    subscription_id INTEGER NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, subscription_id)
) WITHOUT ROWID;

redemptions(
    provider_id INTEGER NOT NULL,
    order_id INTEGER NOT NULL,
    subscription_id INTEGER NOT NULL,
    token BLOB NOT NULL CHECK (length(token) = 64),
    redeemed_at INTEGER NOT NULL,
    PRIMARY KEY (provider_id, order_id)
) WITHOUT ROWID;

CREATE INDEX redemptions_by_subscription ON redemptions(subscription_id);
```

PRAGMAs: WAL, `foreign_keys=ON`, `synchronous=NORMAL`, `busy_timeout=5000`.

`schema_version` is checked on open; unknown versions are rejected. The schema
is created only when absent.

SQLite integers are signed 64-bit. Subscription ids, node ids, control
versions, and timestamps must fit `i64`; balances and byte counts live inside
the postcard blob and keep their full `u64` range.

---

## 4. Atomic voucher redemption

`Store::redeem` runs in a single `BEGIN IMMEDIATE` transaction.

1. Authenticate the token and decode the package **without** enforcing time.
2. Look up `(provider_id, order_id)`.
   * Existing record: compare the exact token and target subscription; return
     `AlreadyRedeemed` or the appropriate `TokenMismatch`/`RedeemedElsewhere`.
     No new grant is created.
   * No record: enforce the claim window/future skew.
3. Determine the subscription:
   * bootstrap: allocate `next_subscription_id` inside the transaction;
   * top-up: require an existing subscription, else `NoSuchAccount`.
4. Insert the redemption row with `INSERT OR IGNORE` on the uniqueness key.
   If a concurrent writer won, re-read and reconcile instead of charging twice.
5. Load or create the subscription, clamp `now` to its `last_event_at`, settle
   to `now` with zero bytes, activate the package, increment the control
   version, and upsert the state blob.
6. Commit.

Any error drops the transaction. There is no state where the redemption is
recorded but the package is not granted, or where a package is granted twice.

The token claim window is enforced only for **new** claims. A spent voucher
replayed for its owning account remains idempotent even after the window.

---

## 5. Master service write-through

`MasterService` owns the hub, the store, and the shared voucher key.

Startup:

1. load all subscription blobs, restore them, and insert them with their
   persisted control versions;
2. load assignments (and verify they reference known subscriptions);
3. seed the hub's monotonic clock with the newest persisted `last_event_at`.

Mutations:

| Operation | Durable effect |
|---|---|
| `handle` (Hello/report/heartbeat) | Apply to the hub, then save every dirty subscription. |
| `tick` (window/validity) | Advance subs with zero bytes, save every changed subscription. |
| `activate`/`credit`/`burn`/`set_active_devices` | Apply and save the subscription. |
| `insert_subscription`/`insert_empty_subscription` | Save the initial version-1 state. |
| `assign`/`unassign` | Save/remove the assignment row; save any subscription state the refresh changed. |
| `redeem` | Store transaction, replace the hub's subscription, broadcast a fresh snapshot, save any refresh change. |

Dirty tracking:

* the hub records subscription ids whose ledger/version changed;
* the service drains the set, clones those subscriptions, and saves them in
  one SQLite transaction;
* on a save failure the dirty markers are restored and the operation returns an
  error. The server actor treats this as fatal and closes all connections; the
  process should restart from durable state.

Crash windows:

* applied in memory, not yet persisted → on restart the report is absent; the
  node reconnects with a new epoch, drops its in-flight report, and receives the
  older remaining value. This is a bounded undercharge.
* persisted, response not delivered → on reconnect the new snapshot already
  includes the charge and the new epoch prevents double-reporting.
* redemption → atomic in the store; a retry returns the existing result.

---

## 6. Server actor

`sheed-master::server::spawn(service)` returns a `ServerHandle` and an actor
task.

* The actor owns the service and a map `ConnectionId → outbound queue`.
* Each connection has a dedicated reader task; a write or tick cannot cancel a
  partially-read frame.
* Incoming messages are serialized through the actor. A slow client that fills
  its outbound queue (256 messages) is disconnected rather than blocking the
  actor; it must reconnect and receive a fresh snapshot.
* A timer ticks the service every second. Control windows have 15-minute
  granularity, so a snapshot is at most ~1 s late at a boundary. A future
  optimization can sleep until `MasterService::next_deadline`.
* A fatal service/store error stops the actor; the listener returns the error
  and all connection queues close.

`serve_connection(stream, handle)` is the transport-agnostic entry point for a
TLS/authenticated adapter.

### `serve_tcp_insecure`

`serve_tcp_insecure(TcpListener, MasterService)` is deliberately named. It
performs **no TLS and no node authentication**. Do not expose it directly.
Put it behind a TLS-terminating proxy or implement the authenticated transport
adapter before production.

---

## 7. Limits and failure modes

| Limit | Value / behavior |
|---|---|
| Frame | 1 MiB, enforced by the protocol reader. |
| Outbound queue | 256 messages; overflow disconnects the client. |
| Reader queue | 64 messages. |
| Command queue | 256 actor commands. |
| Tick | 1 s. |
| SQLite write lock | 5 s busy timeout; `BEGIN IMMEDIATE` for writers. |
| ID range | must fit `i64`; out-of-range state is rejected as corrupt. |
| Store failure | fail closed; dirty markers restored; actor stops. |

Backups: use SQLite's backup API or `VACUUM INTO`; do not copy a live WAL file
under concurrent writes. The master key is not stored in the database and must
be provisioned separately.

---

## 8. Test matrix

| Area | Tests |
|---|---|
| Snapshot roundtrip/corruption | `sheed-billing` `snapshot::tests` |
| Save/load, file reopen, assignments | `sheed-store/tests/store.rs` |
| Bootstrap/top-up/replay/expiry/concurrency | `sheed-store/tests/store.rs` |
| Restart, report durability, window durability, redemption broadcast | `sheed-master/tests/service.rs` |
| Server actor, report ack, cross-node broadcast | `sheed-master/tests/server.rs` |

CI runs `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D
warnings`, and `cargo test --workspace --all-targets`.

---

## 9. Still out of scope

* TLS/mTLS or token authentication for the listener;
* multi-master / HA / consensus — one SQLite writer is the current model;
* schema migrations beyond v1;
* panel/HTTP APIs and offline minting CLI;
* WireGuard/VLESS data-plane adapters and kernel meter/limiter integration;
* metrics/tracing and operator tooling.

The next natural layers are authenticated transport, the panel/HTTP surface,
and the data-plane adapters.
