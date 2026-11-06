# Durable master: Postgres, stateless service, server

Status: **implemented** in `crates/sheed-store` and `crates/sheed-master`.
The billing semantics remain in [`billing.md`](billing.md); the wire contract
remains in [`control-protocol.md`](control-protocol.md).

The master is **Postgres-authoritative**. There is no authoritative in-memory
ledger, so blue and green processes can overlap during a deployment without
diverging. The in-memory state is only sessions, per-session report sequences,
and connection routing.

---

## 1. Layers

| Layer | Responsibility |
|---|---|
| `sheed-billing` | Pure engine. `SubscriptionSnapshot` v1 captures its exact state. |
| `sheed-store` | Postgres schema, row-locked report/tick transactions, assignments, atomic voucher redemption, `LISTEN/NOTIFY`. |
| `sheed-master` | `MasterService`: stateless ledger operations, sessions/acks, local snapshot fan-out, redemption/admin API. |
| `sheed-master::server` | Actor-owned service, per-connection queues, Postgres notification listener, insecure TCP helper. |

---

## 2. Snapshot format

`sheed-billing::snapshot::SubscriptionSnapshot` (schema version **1**) is a
postcard-serialized blob containing:

* subscription id, balance, `last_event_at`, active device count;
* next package id and next activation sequence;
* every package: terms, activation/expiry, activation sequence, remaining
  bytes, roaming remainder numerator, burned/exhausted flags.

`Subscription::from_snapshot` validates every invariant before accepting the
state. Corrupt state is rejected, not normalized (except a quota package
persisted at zero without the `exhausted` bit, which is canonicalized).

The **control version** is stored in the `subscriptions.control_version`
column and is monotonic across restarts and processes.

---

## 3. Postgres schema

Migrations live in `crates/sheed-store/migrations` and run automatically on
`PgStore::connect` and via `#[sqlx::test]`.

```sql
subscriptions(
    id BIGINT PRIMARY KEY,
    control_version BIGINT NOT NULL,
    state BYTEA NOT NULL,          -- postcard(SubscriptionSnapshot)
    next_event_at BIGINT,          -- first time-driven event, for tick queries
    updated_at BIGINT NOT NULL
);
CREATE INDEX subscriptions_next_event
    ON subscriptions (next_event_at) WHERE next_event_at IS NOT NULL;

assignments(
    node_id TEXT NOT NULL,          -- machine-appointed ULID
    subscription_id BIGINT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, subscription_id)
);

redemptions(
    provider_id INTEGER NOT NULL,
    order_id BIGINT NOT NULL,
    subscription_id BIGINT NOT NULL,
    token BYTEA NOT NULL CHECK (octet_length(token) = 64),
    redeemed_at BIGINT NOT NULL,
    PRIMARY KEY (provider_id, order_id)
);

CREATE SEQUENCE subscription_id_seq;

nodes(
    id TEXT PRIMARY KEY,             -- machine-appointed ULID
    token_hash BYTEA NOT NULL,       -- SHA-256(token)
    cert_fingerprint BYTEA NOT NULL, -- SHA-256(client leaf DER)
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    created_at BIGINT NOT NULL,
    last_seen_at BIGINT
);
```

`next_event_at` is maintained on every save from the billing engine's next
schedule/validity event. The tick query locks due rows with `FOR UPDATE SKIP
LOCKED`, so exactly one process advances each row.

---

## 4. Report and tick transactions

Reports for a node are applied in one transaction:

1. Sort and deduplicate subscription ids, then lock them in ascending order
   with `SELECT ... FOR UPDATE` (deadlock avoidance).
2. Load and decode the state blobs.
3. For each update: clamp `now` to the subscription's `last_event_at`, call
   `Subscription::advance`, increment the control version, recompute
   `next_event_at`.
4. Upsert the rows and `pg_notify('sheed_subscription', 'id:version')`.
5. Commit.

`tick_due` locks due rows with `SKIP LOCKED`, advances them with zero bytes,
and only bumps/notifies on a visible state change. Rows with no visible change
still get their `next_event_at` updated so they are not selected again
immediately.

`report` sequence enforcement remains **per session**. Acks are not persisted:
a reconnect uses a new epoch and starts at 0; the node drops in-flight reports
and resends unreported usage. This is the same bounded undercharge described
in the control protocol.

---

## 5. Cross-process fan-out

A report or tick committed by blue must reach nodes connected to green. The
store emits `pg_notify` in the same transaction:

* `sheed_subscription` — payload `<subscription_id>:<control_version>`;
* `sheed_assignments` — payload `<node_id>`.

Every master process runs a `PgListener` and feeds events into its actor:

* `SubscriptionChanged` loads the subscription from Postgres and sends a fresh
  snapshot to every locally connected node assigned to it.
* `AssignmentsChanged` reloads that node's assignment set and diffs it,
  sending `Assign` + `Snapshot` for additions and `Unassign` for removals.

The process that applied the change also builds local snapshots immediately;
the notification may produce duplicates, which nodes ignore by version/ack.

---

## 6. Atomic voucher redemption

`PgStore::redeem` runs in one transaction:

1. Authenticate and decode the token without enforcing time.
2. Look up `(provider_id, order_id)`:
   * existing → reconcile exact token and target; return `AlreadyRedeemed`;
   * new → enforce claim window/future skew.
3. Bootstrap allocates `nextval('subscription_id_seq')`; top-up locks the
   target row and requires it to exist.
4. `INSERT ... ON CONFLICT (provider_id, order_id) DO NOTHING`. If another
   transaction won, re-read and reconcile.
5. Load/create the subscription, clamp `now` to `last_event_at`, advance with
   zero bytes, activate the package, bump the control version, upsert, notify.
6. Commit.

Any error rolls the whole transaction back. There is no state where a voucher
is burned without its package, or a package is granted twice.

---

## 7. Stateless service

`MasterService` holds only:

* `sessions: ConnectionId → { node_id, epoch, assignments }`;
* `acks: (ConnectionId, subscription_id) → sequence`;
* node→connection routing and the connection-id allocator.

Every ledger operation reads/writes Postgres. The service methods:

| Operation | Durable effect |
|---|---|
| `handle` (Hello/report/heartbeat) | Load assignments/snapshots or apply a report transaction. |
| `tick` | `tick_due` with `SKIP LOCKED`; local snapshot fan-out. |
| `handle_event` | React to another process's `NOTIFY`. |
| `activate` / `credit` / `burn` / `set_active_devices` | Row-locked read-modify-write in the store. |
| `assign` / `unassign` | Assignment row + notification + local replay/diff. |
| `redeem` | Store transaction + local snapshot fan-out. |
| `insert_subscription` | Initial version-1 state. |

Two services on the same database can serve different nodes and converge via
notifications. This is tested in `two_blue_green_services_converge_via_notifications`
and the server's `a_second_process_receives_the_notification`.

---

## 8. Server actor

`sheed-master::server::spawn(service)` (async) creates:

* a Postgres `PgListener` task feeding `ServiceEvent`s;
* the actor loop selecting over commands, events, and a one-second tick;
* per-connection outbound queues (256 messages). A slow client is disconnected
  rather than blocking the master; it reconnects and receives a fresh snapshot;
* a `watch` lifecycle state (`Serving`/`Draining`/`Failed`) consumed by
  `/healthz` and `/readyz`;
* `Drain` delivery, a deadline, and connection draining for blue/green
  upgrades; and
* an mTLS listener (`serve_tls_with_shutdown`) that passes the client
  certificate fingerprint into the service for the node-record auth check.

`serve_connection(stream, handle)` is the transport-agnostic entry point for a
TLS/mTLS adapter. `serve_tcp_insecure` is deliberately named and performs no
TLS or node authentication.

---

## 9. Blue/green behavior

With the ledger in Postgres:

* Blue and green can both apply reports and ticks. Row locks/`SKIP LOCKED`
  serialize conflicting writes; the database is the single source of truth.
* A node connected to blue receives changes made by green via
  `LISTEN/NOTIFY` (and vice versa).
* A node reconnect or process restart loses only session ack state; the epoch
  reset and snapshot reload make that safe.
* User data-plane traffic is not tied to the control connection. During a
  master handoff the node keeps enforcing its last snapshot/throttle, buffers
  unreported usage, and reconnects. Data-plane uptime is independent of the
  control-plane upgrade.
* Readiness and drain are implemented; see [`lifecycle.md`](lifecycle.md) for
  the proxy checks, the blue/green runbook, and the drain deadline behavior.

mTLS termination and per-node token verification are implemented; see
[`security.md`](security.md) for enrollment, rotation, revocation, and proxy
passthrough.

---

## 10. Tests and local Postgres

`#[sqlx::test]` creates a fresh database per test and runs the migrations.

```bash
# Example local cluster (Postgres 18)
export DATABASE_URL=postgres://sheed@127.0.0.1:55432/sheed_test
cargo test -p sheed-store -p sheed-master
```

CI runs a `postgres:16` service and sets `DATABASE_URL` for the test job.

Current tests cover:

* snapshot roundtrip/corruption in `sheed-billing`;
* store save/load, assignments, bootstrap/top-up/replay/expiry, concurrent
  redemption, report conservation/overdraw, due ticks, and notifications;
* service restart durability, windows, redemption broadcast, two-process
  convergence, assignment persistence, session replacement, and node
  authentication (token/cert/revision);
* server assignment/ack over a duplex stream, local broadcast, cross-process
  notification delivery, mTLS + token + drain over a real TLS stream, and
  readiness/drain.

---

## 11. Out of scope

* SQLite metrics rollups (separate metrics subsystem);
* data-plane protocol workers (simple-vless/WireGuard);
* certificate-enrollment UI/CLI and API idempotency keys;
* multi-master/HA beyond Postgres row locking, and migrations beyond v1.

The action-manifest API, `sheed` (`sheed serve`), `sheedctl`, and the web shell
are implemented; see [`api.md`](api.md) and [`instances.md`](instances.md).
