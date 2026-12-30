# Durable master: Postgres, stateless service, server

Status: **implemented** in `src/store` and `src/panel`.
The billing semantics remain in [`billing.md`](billing.md); the wire contract
remains in [`control-protocol.md`](control-protocol.md).

The master is **Postgres-authoritative**. There is no authoritative in-memory
ledger, so blue and green processes can overlap during a deployment without
diverging. The in-memory state is only sessions, per-session report sequences,
and connection routing.

Access Group/template provisioning locks the group and affected inbound rows
before allocating credentials so concurrent subscriptions cannot receive the
same address. Listener-group allocation and node-policy generation run in one
node-locked repeatable-read transaction, with a unique partial index on
non-empty tunnel subnets per node. `node_policy_versions` stores each node's
content hash and monotonic policy generation, so route/entitlement/group
changes and row deletions advance the generation without depending on row
generations. Node handshake/replay data comes from one
repeatable-read snapshot, the handshake rechecks node credentials after
registration, and report/heartbeat handlers revalidate durable credentials and
revocation. Replica snapshot decoding enforces decoded-byte and record-count
budgets; redemption history stores only SHA-256 voucher token digests and
shared voucher attempt counters live in `voucher_rate_limits`; every tick
reconciles connected sessions against durable assignments, subscription
versions, policy checksums, and node credentials.

---

## 1. Layers

| Layer | Responsibility |
|---|---|
| `sheed-billing` | Pure engine. `SubscriptionSnapshot` captures its exact state. |
| `sheed-store` | Postgres schema, row-locked report/tick transactions, assignments, atomic voucher redemption, `LISTEN/NOTIFY`. |
| `sheed-master` | `MasterService`: stateless ledger operations, sessions/acks, local snapshot fan-out, redemption/admin API. |
| `src/panel::server` | Actor-owned service, per-connection queues, Postgres notification listener, insecure TCP helper. |

---

## 2. Snapshot format

`sheed-billing::snapshot::SubscriptionSnapshot` (schema version **5**) is a
postcard-serialized blob containing:

* subscription id and `last_event_at`;
* next quota id and next activation sequence;
* every quota: byte allowance (or unlimited), absolute expiry (or never),
  schedule/priority/burnable, activation sequence, remaining bytes (or none),
  used bytes, and burned/exhausted flags.

Version 4, 3, and 2 blobs are converted on read. Version 4 GiB quotas become
bytes; started quotas keep their absolute expiry, queued quotas get an absolute
expiry measured from the last event, and used bytes are derived from capacity
minus remaining. Version 2 conversion is refused if it has a non-zero balance,
roaming remainder, or roaming quota. Any unsupported state is rejected instead
of silently discarding value.

`Subscription::from_snapshot` validates every invariant before accepting the
state. Corrupt state is rejected, not normalized (except a quota persisted at
zero without the `exhausted` bit, which is canonicalized).

The **control version** is stored in the `subscriptions.control_version`
column and is monotonic across restarts and processes. Data-plane access is
stored outside the billing snapshot:

* inbounds (`inbounds`, `inbound_nodes`, `inbound_users`) and outbounds
  (`outbounds`, `outbound_nodes`);
* access groups (`access_groups`, `access_group_inbounds`,
  `access_group_outbounds`) and provisioning templates
  (`provisioning_templates` with `access_group_id`, `quota_bytes`, and
  `validity_seconds`; template validity is converted to absolute quota expiry
  when applied);
* the subscription's single `access_group_id` and opaque public
  `subscription_token` (may contain `/` or other URL-safe path characters for
  custom aliases);
* the subscription's `billing_mode` column (`stacked` default or `fixed`):
  fixed billing allows only one mutable quota #0 and rejects stacked
  activations, template quota stacking, and voucher top-ups; updating quota
  #0 mutates capacity/expiry in place while preserving `used_bytes`;
* shared Marzban v0.8.4 and PasarGuard v5.6.0 compatibility mappings in
  `pasarguard_users` (`username -> subscription_id`, shared proxy settings,
  optional Marzban per-protocol inbound tags, status, note, reset strategy, next
  plan, HWID limit, and explicit reset usage balance), stable numeric PasarGuard
  group IDs in `pasarguard_groups`, and bounded per-user-agent subscription
  fetch history in `subscription_update_log`; see
  [`marzban-compat.md`](marzban-compat.md) and
  [`pasarguard-compat.md`](pasarguard-compat.md);
* voucher product mappings (`voucher_products`) from `(provider_id, product_id)`
  to an Access Group and optional quota plan (`quota_bytes`, `validity_seconds`);
  legacy v1 tokens still carry their own quota terms, while contract v2 tokens
  resolve the quota from this mapping at redemption time;
* subscription routes (`subscription_routes`), validated against the
  subscription's Access Group;
* a stable per-subscription `fwmark` in `subscriptions` for kernel policy
  routing;
* `subscription_quota_overage` bytes consumed after a quota exhausted, keyed by
  subscription and quota. This stays outside the postcard snapshot so existing
  states remain readable; the UI derives `net_remaining_bytes = remaining -
  overage`.
* `subscription_usage_windows` (hourly quota usage buckets, applied with the
  report transaction) and `subscription_ip_windows` (idempotent source-IP
  access windows uploaded by nodes); see [`observability.md`](observability.md).

---

## 3. Postgres schema

Migrations live in `migrations` and run automatically on
`PgStore::connect` and via `#[sqlx::test]`.

```sql
subscriptions(
    id BIGINT PRIMARY KEY,
    control_version BIGINT NOT NULL,
    billing_mode TEXT NOT NULL DEFAULT 'stacked'
        CHECK (billing_mode IN ('stacked', 'fixed')),
    state BYTEA NOT NULL,          -- postcard(SubscriptionSnapshot)
    next_event_at BIGINT,          -- first time-driven event, for tick queries
    updated_at BIGINT NOT NULL
);
CREATE INDEX subscriptions_next_event
    ON subscriptions (next_event_at) WHERE next_event_at IS NOT NULL;

pasarguard_users(                 -- shared /mb Marzban + /pg PasarGuard mapping
    username TEXT PRIMARY KEY,
    subscription_id BIGINT NOT NULL UNIQUE REFERENCES subscriptions(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'active',
    data_limit_reset_strategy TEXT NOT NULL DEFAULT 'no_reset',
    note TEXT,
    proxy_settings JSONB NOT NULL DEFAULT '{}'::jsonb,
    marzban_inbounds JSONB,       -- per-protocol /mb inbound tags (migration 0064)
    on_hold_timeout BIGINT,
    on_hold_expire_duration BIGINT,
    next_plan JSONB,
    auto_delete_in_days INTEGER,
    hwid_limit INTEGER,
    reset_used_traffic BIGINT NOT NULL DEFAULT 0,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

assignments(
    node_id TEXT NOT NULL,          -- machine-appointed ULID
    subscription_id BIGINT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, subscription_id)
);

jobs(
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    kind TEXT NOT NULL,             -- assignment.set, node.sync, ...
    payload JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    replay_count INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    result JSONB,
    requested_by TEXT,
    actor_ip TEXT,
    user_agent TEXT,
    client_type TEXT,
    client_version TEXT,
    created_at BIGINT NOT NULL,
    started_at BIGINT,
    finished_at BIGINT,
    updated_at BIGINT NOT NULL
);
CREATE INDEX jobs_status ON jobs (status, id);

journal(
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    source TEXT NOT NULL,           -- job, action, schedule, backup, system, security, node, alert
    source_id TEXT,
    level TEXT NOT NULL,            -- trace, debug, info, warn, error
    message TEXT NOT NULL,
    context JSONB,
    actor TEXT,
    request_id TEXT,
    actor_ip TEXT,
    user_agent TEXT,
    auth_method TEXT,
    client_type TEXT,
    client_version TEXT,
    status TEXT,
    duration_ms BIGINT,
    error_code TEXT,
    prev_hash TEXT,
    entry_hash TEXT,
    created_at BIGINT NOT NULL
);
-- The hot journal is RANGE-partitioned by created_at (monthly partitions plus
-- journal_default). `journal` has PRIMARY KEY (id, created_at).
CREATE INDEX journal_source ON journal (source, id DESC);
CREATE INDEX journal_created ON journal (id DESC);
CREATE INDEX journal_level_id ON journal (level, id DESC);
CREATE INDEX journal_actor_id ON journal (actor, id DESC);
CREATE INDEX journal_created_at ON journal (created_at DESC);
CREATE INDEX journal_search ON journal USING GIN (
    to_tsvector('simple'::regconfig, message || ' ' || coalesce(context::text, ''))
);

idempotency_keys(                  -- action replay cache
    key TEXT PRIMARY KEY,
    action_id TEXT NOT NULL,
    actor TEXT,
    request_id TEXT,
    status TEXT NOT NULL,
    response_status INTEGER,
    response_body JSONB,
    error_code TEXT,
    error_message TEXT,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

journal_checkpoints(               -- signed chain heads
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    last_id BIGINT NOT NULL,
    last_hash TEXT,
    signature TEXT NOT NULL,
    created_at BIGINT NOT NULL
);

notifications(                     -- panel and subscription notifications
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    scope TEXT NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT,
    context JSONB,
    source TEXT,
    source_id TEXT,
    subscription_id BIGINT,
    created_at BIGINT NOT NULL
);

notification_recipients(           -- per-recipient read/ack state
    notification_id BIGINT REFERENCES notifications(id) ON DELETE CASCADE,
    recipient_kind TEXT NOT NULL,  -- user | subscription
    recipient_id TEXT NOT NULL,
    read_at BIGINT,
    acknowledged_at BIGINT,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (notification_id, recipient_kind, recipient_id)
);

notification_hooks(                -- outbound notification webhooks
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    scope TEXT NOT NULL,
    kind TEXT,
    url TEXT NOT NULL,
    secret TEXT,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at BIGINT NOT NULL
);

journal_sink_state(                -- external sink cursors
    name TEXT PRIMARY KEY,
    cursor BIGINT NOT NULL
);

alert_state(                       -- durable alert firing state
    rule TEXT PRIMARY KEY,
    last_fired_at BIGINT NOT NULL,
    status TEXT NOT NULL,
    acknowledged_at BIGINT,
    acknowledged_by TEXT
);

request_contexts(                  -- HTTP attribution by request id
    request_id TEXT PRIMARY KEY,
    actor TEXT,
    actor_ip TEXT,
    user_agent TEXT,
    client_type TEXT,
    client_version TEXT,
    created_at BIGINT NOT NULL
);

control_requests(                  -- control dispatch trace
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    node_id TEXT NOT NULL,
    subscription_id BIGINT,
    kind TEXT NOT NULL,              -- assign, unassign, sync
    request_id TEXT,
    actor TEXT,
    created_at BIGINT NOT NULL
);

journal_archive(                   -- immutable copy of pruned rows
    id BIGINT NOT NULL,
    source TEXT NOT NULL,
    ...
    archived_at BIGINT NOT NULL
);

redemptions(
    id BIGSERIAL UNIQUE,            -- stable keyset cursor for admin history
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
* `sheed_assignments` — payload `<node_id>`;
* `sheed_node_sync` — payload `<node_id>`; used for inbound, provisioning template,
  subscription access-group, and route changes that affect a node's rendered policy;
* `sheed_node_session` — payload `<node_id>`; emitted when node credentials are
  rotated or a node is revoked so connected masters drop its control session.

Every master process runs a `PgListener` and feeds events into its actor:

* `SubscriptionChanged` loads the subscription from Postgres and sends a fresh
  snapshot to every locally connected node assigned to it.
* `AssignmentsChanged` reloads that node's assignment set and diffs it,
  sending `Assign` + `Snapshot` for additions and `Unassign` for removals.
* `NodeSync` resends every current assignment and snapshot to one node and
  unassigns any stale entries from that session.
* `NodeSessionInvalidated` removes that node's live control session and sends
  an unauthorized error to force re-authentication. The event is ignored when
  the live session already matches newer node credentials.

The process that applied the change also builds local snapshots immediately;
the notification may produce duplicates, which nodes ignore by version/ack.

`subscriptions.set_assignments` and `nodes.sync` do not perform fleet work
directly. They insert a row in `jobs` with a kind-specific JSON payload. The
API process and the `serve_api` worker drain pending jobs with
`FOR UPDATE SKIP LOCKED`, dispatch by `kind`, apply the effect in one
transaction, notify the fleet, and write the status change plus `journal` rows
together. A crash rolls the transaction back, so the job stays pending.

Job transitions write journal rows with `source = 'job'`: `Job queued`, `Job
started`, `Job applied`/`Job failed`, and `Job replayed`. Mutating action
executions write `source = 'action'` rows for `Action started`, `Action
completed`/`Action failed`, and previews write `Action previewed`; secret
fields and token-shaped result keys are redacted. Job rows carry the requester
as `actor` and the originating `request_id`. The control ticker writes
`source = 'schedule'` rows for due subscription events; `system.backup` writes
`source = 'backup'`; node diagnostics are staged first and later written with
`source = 'node'`; security/auth events use `source = 'security'`; and the
alert evaluator uses `source = 'alert'`.

Nodes advertise `+ingest1` in their software version. New panels answer with
`IngestReady`; the node then sends sequenced `NodeIngest` batches from its
segmented spool. The panel commits a batch to `node_ingest` before returning
`NodeLogAck`, and a background processor drains that queue into the journal at
a bounded rate. If the queue is full the ack is negative and the node retries
after the requested delay. Old nodes keep using the legacy unacknowledged
`NodeLog` path, which is also staged before processing.

## Node offline state

The node persists its bounded soft-accounting view to
`state/session-state.json` with an atomic rename. It contains, per
subscription, the last panel snapshot, locally unreported bytes, a reservation
for reports that may already be in the panel ledger, the last cumulative meter
reading, the enable flag, and the last offline lease.

Nodes advertise `+lease1`. A capable panel follows every `Snapshot` with a
`Lease` carrying the next local expiry (`active_until`, Unix seconds) from the
active quota's validity window and schedule. The node enforces that instant
even with no panel traffic; a lease is never extended locally. Old panels do
not send leases, and old nodes ignore them, so both mixed-version directions
keep working.

On startup the node restores the file, reapplies the persisted throttle and
lease to the data plane, and keeps sampling usage and minute metrics during
reconnect backoff. A fresh panel snapshot is authoritative: it clears the
restart reservation and re-arms a new lease. `desired-state.json` advances only
after every selected data-plane protocol and outbound applied successfully, so
a failed render can never become restart state.

## Backups and snapshots

Panel backups are written under a hidden temporary name, fsynced, verified with
`pg_restore --list`, optionally GPG-encrypted, and only then renamed into place.
A JSON manifest next to the dump records its SHA-256, size, timestamp, and
label. The `Backup completed` journal row is written after the dump and
manifest are durable. Retention supports age, count, and total bytes through
`SHEED_BACKUP_RETENTION_DAYS`, `SHEED_BACKUP_RETENTION_COUNT`, and
`SHEED_BACKUP_MAX_BYTES`; `scripts/restore-backup.sh` verifies the manifest
before restoring.

Nodes expose `sheed-node snapshot create|verify|restore`. A snapshot directory
is staged, fsynced, and renamed atomically. `manifest.json` hashes every file
and records the log-spool index, including per-segment checksums and the acked
sequence watermark. The default snapshot contains only non-secret metadata: a redacted config,
desired/session state, executor status, the metrics and observations databases, and the spool
index. Rendered endpoint configs (WireGuard/OpenVPN/L2TP/Shadowsocks/Hysteria),
certificates, the node token, and the full config are omitted because they
contain credentials or private keys. `--include-certs`/`--include-secrets`
include them and require `--encrypt --passphrase-file`; each sensitive file is
GPG-symmetric encrypted, including rendered configs under `state/`. `snapshot restore` verifies
all hashes first and refuses a non-empty target without `--force`.

Log spool segments get a `*.sha256.json` sidecar when they rotate. A segment
whose sidecar does not match is skipped at load rather than replayed. The spool
`meta.json` watermark is written with fsync plus atomic rename, so an
acknowledged sequence survives a crash before the segment is reclaimed.

Session state is compacted to `session-state.json` and then updated through a
bounded `session-state.journal`. Only changed subscriptions are appended;
generations make stale journal records harmless after a compaction. Enablement
and lease changes append immediately, usage-only updates are coalesced, and the
journal compacts by size or record count.

## Subscription replicas

An optional node role (`[subscription_replica] enabled = true`) serves the
public subscription page from a compact projection. The panel exports
subscription display metadata keyed by SHA-256 of the public token, user page
settings, and templates. It never exports the ledger, usage buckets,
credentials, or raw tokens.

The control connection negotiates `+replica2` (with legacy `+replica1`
fallback). A v2 manifest, delta, and snapshot header carry an explicit
`ReplicaContract` whose `live_data`, `profiles`, and `voucher_state` flags are
`false`: live usage/quota state, entitlement-derived profiles, and voucher state
remain panel-only. The node rejects a contract that exposes those fields. A
node asks for its current generation; the panel answers with either a bounded
`ReplicaDelta`/`ReplicaDeltaV2` or a zstd stream of length-prefixed postcard
records sent in 256 KiB chunks. The node writes chunks to a temp file, verifies
the manifest SHA-256, and applies the stream through SQLite one record at a
time. A reconnect can resume an incomplete stream from its byte offset. Deltas
are driven by a revision table whose triggers ignore usage-only subscription
updates and allocate revisions through the locked `replica_revision_state`
counter, so revision order matches commit order. Access Group metadata changes
emit a reset change because group names and descriptions are projected to
replicas.

Snapshot encoding uses a bounded writer that aborts as soon as compressed
output would exceed `MAX_SNAPSHOT_BYTES`, so the master does not materialize an
oversized payload before rejecting it. Each replica carries a short lease and a minimum generation. A node stops
serving when the lease expires or its local generation falls behind the floor,
so a rotated or cleared subscription token cannot be served indefinitely by a
stale or partitioned replica. The listener serves only `/sub/{token}` (which
also covers legacy slash-containing tokens) and `/healthz`; requests for
profile files redirect to the panel public URL.

The listener is plain HTTP only on loopback unless
`SHEED_ALLOW_PUBLIC_REPLICA=1` explicitly opts into an off-host plaintext bind.
For native HTTPS configure `subscription_replica.tls_cert` and `tls_key`;
`tls_client_ca` enables optional client-certificate authentication (mTLS). The
TLS handshake, request parsing, and idle request reads have timeouts, connections
are capped, and responses are `Cache-Control: no-store` with `Vary: Accept,
User-Agent`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, a restrictive `Permissions-Policy`, and the
shared page CSP on HTML. If an external reverse proxy fronts a loopback
listener instead, it must preserve those response headers, cap request headers
at 16 KiB and bodyless GETs, set connect/read timeouts, and pass the public
port/address through unchanged.

Reverse (panel-to-node) WebSocket control also uses TLS in both directions: the
node requires a client certificate signed by the configured panel CA in
addition to the per-node reverse bearer token, matching the forward control
channel's mTLS plus token model.

Assignment and sync jobs write `control_requests` rows in the same transaction
as the assignment change. Direct assignment actions do the same through the
store request context. Billing mutations run inside the same scoped context;
their `sheed_subscription` notification carries `id:version:request_id`, so the
control actor can attach the id to every resulting `Snapshot` without a race.
The actor writes `Control dispatch`/`Snapshot dispatch` journal rows, and the
node records the request id from the message and includes it in forwarded
`NodeLog` context. `jobs.get` returns all `system`/`node` journal rows sharing
the job request id as `trace`; the action log modal fetches the same trace by
request id.

The API records `request_contexts` before executing a mutating action. Jobs copy
the same attribution onto their row, and job logs repeat it so they remain
attributable after retention prunes the request context. The control actor
looks the context up by request id when it journals `Control dispatch` and
`Snapshot dispatch`, and when it stores forwarded node logs.

Journal rows are append-only: a database trigger rejects `UPDATE`/`DELETE`
unless the retention transaction sets `sheed.journal_maintenance`. Every new row
stores `prev_hash` and a SHA-256 `entry_hash` over canonical fields, giving a
verifiable chain. `journal.verify` recomputes it. Retention copies rows older
than `SHEED_JOURNAL_RETENTION_DAYS` into `journal_archive` and deletes them from
the hot table.

`jobs.list` exposes status counts; `jobs.get` returns the payload, result, and
ordered job log; `jobs.replay` resets an applied or failed job to pending and
wakes the worker. `journal.list` exposes the unified feed with source, level,
and message filters. This keeps requests non-blocking, makes retries safe across
blue/green panels, and gives operators one audit trail.

---

## 6. Atomic voucher redemption

`PgStore::redeem` runs in one transaction:

1. Authenticate and decode the token without enforcing time.
2. Look up `(provider_id, order_id)`:
   * existing → reconcile exact token and target; return `AlreadyRedeemed`;
   * new → enforce claim window/future skew.
3. Bootstrap allocates `nextval('subscription_id_seq')`; top-up locks the
   target row and requires it to exist and use stacked billing mode (fixed
   subscriptions reject voucher stacking).
4. `INSERT ... ON CONFLICT (provider_id, order_id) DO NOTHING`. If another
   transaction won, re-read and reconcile.
5. Load/create the subscription, clamp `now` to `last_event_at`, advance with
   zero bytes, activate the quota, bump the control version, upsert, notify.
6. Sync Access Group assignments, prune stale users/routes, provision missing
   inbound credentials (including panel-owned OpenVPN credentials through the
   caller-supplied generator), create the default route when needed, bump
   affected inbound generations, and notify assigned nodes — all in the same
   transaction.
7. Commit.

Any error rolls the whole transaction back. There is no state where a voucher
is burned without its quota, credentials, route, or assignments, or where a quota
is activated twice. Replaying an already-redeemed token returns
`AlreadyRedeemed` and idempotently repairs missing credentials/routes for its
current enabled Access Group. Credential generation returns typed outcomes:
intentional manual/no-credential protocols are `NotNeeded`, while malformed
settings or exhausted pools are `Failed` and abort the transaction.

`RedeemResult` returns the committed access group and stored subscription token
from the same transaction, so the action response cannot mix revisions. Voucher
previews run inside one repeatable-read `ReadSnapshot`. Voucher redemption is
available to `vouchers.write` admins and to subscription users through the
public uniform-failure endpoint. Attempts reserve slots atomically in shared
`voucher_rate_limits` rows locked in hashed-key order before execution (plus
the local limiter), and successful attempts clear the counters. `redemptions`
stores only a SHA-256 voucher-token digest for new claims; legacy raw rows are
hashed and cleared at startup, can be migrated explicitly with
`sheed-panel backfill-redemptions`, and are listed without tokens via
`vouchers.redemptions.list`. Public redemptions audit with the dedicated
token-free `voucher` journal source and use scoped, hashed idempotency keys.

---

## 7. Stateless service

`MasterService` holds only:

* `sessions: ConnectionId → { node_id, epoch, assignments, sent_versions }`;
* `acks: (ConnectionId, subscription_id) → sequence`;
* node→connection routing and the connection-id allocator.

Every ledger operation reads/writes Postgres. The service methods:

| Operation | Durable effect |
|---|---|
| `handle` (Hello/report/heartbeat) | Load assignments/snapshots or apply a report transaction. |
| `tick` | `tick_due` with `SKIP LOCKED`; local snapshot fan-out; durable reconciliation of connected sessions against assignment versions, policy checksums, and node credentials/revocation so missed notifications self-heal. |
| `handle_event` | React to another process's `NOTIFY`. |
| `activate` / `burn` / fixed quota updates / billing mode changes | Row-locked read-modify-write in the store; fixed mode rejects stacked activation and mutates quota #0 in place. |
| `assign` / `unassign` | Assignment row + notification + local replay/diff. |
| `redeem` | Store transaction + local snapshot fan-out. |
| `insert_subscription` | Initial version-1 state. |

Two services on the same database can serve different nodes and converge via
notifications. This is tested in `two_blue_green_services_converge_via_notifications`
and the server's `a_second_process_receives_the_notification`.

---

## 8. Server actor

`src/panel::server::spawn(service)` (async) creates:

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
cargo test --test store --test panel_service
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
* data-plane protocol workers (WireGuard/WireGuard);
* certificate-enrollment UI/CLI and API idempotency keys;
* multi-master/HA beyond Postgres row locking, and migrations beyond v1.

The action-manifest API, `sheed-panel` (`sheed-panel serve`), and the web shell
are implemented; see [`api.md`](api.md) and [`instances.md`](instances.md).
