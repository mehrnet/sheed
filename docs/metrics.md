# Node metrics and shaping

The node treats **kernel marks and kernel counters** as the source of truth for
traffic, drops, and shaping. Core APIs are used only for identity, health,
authentication failures, and protocol-specific request counts.

## Current implementation

- SQLite rollup store on the node (`state/metrics.db`).
- nftables per-mark accounting counters for ingress and egress.
- `tc` police shaping per fwmark on the outbound interface, with drop and
  overlimit counters.
- `NodeMetrics` protocol message (protocol v12) with:
  - boot id, sequence, sampled time
  - load, memory, process RSS, uptime
  - per-core health, session count, request count, and authentication failures
  - per-route bytes/packets/drops
- Node sends metrics about once per second through the existing control
  connection.
- Master retains the latest `NodeMetrics` per node in memory.
- Master keeps a ten-minute, one-second in-memory ring per node and derives
  throughput from consecutive cumulative counters.
- `GET /api/v1/live/metrics` returns a fleet snapshot.
- `GET /api/v1/live/metrics/ws?ticket=...` streams the snapshot once per second.
  Tickets come from `POST /api/v1/events/ticket`.
- The `/fleet` page shows live node cards with throughput sparklines, health,
  core status, session counts, drops, and authentication failures.
- Nodes upload completed minute rollups about every 30 seconds; the master
  acknowledges whole minutes so the node can advance its upload watermark.
- Usage billing reads the same nftables counters as live metrics, so core APIs
  cannot disagree with the data plane.
- Uploads are idempotent by `(node_id, boot_id, minute, scope, key, metric)`.
- Postgres stores 1m rollups and downsamples them into 5m and 1h buckets with
  configurable retention.

## Pipeline

```text
kernel counters (nft/tc)
  → node collector (1s, memory only)
  → node SQLite rollups (1m node/core, 5m route)
  → panel reconnect
      → live snapshot
      → backfill of missing rollups
  → master in-memory ring
      → WebSocket live view
  → Postgres rollups
      → history and alerts
```

## Node local store

`state/metrics.db` is SQLite in WAL mode:

- cumulative counter snapshots
- one row per minute per scope/key/metric
- `boot_id` to distinguish counter resets
- bounded retention
- `uploaded_minute` watermark

The node does not persist 1-second samples. During a panel outage it keeps
minute/5-minute rollups locally and backfills them on reconnect.

## Master live view

The master keeps a 5–15 minute in-memory ring per node. The UI reads snapshots
and deltas over the existing WebSocket event stream; it does not query Postgres
per tick.

## Master history

Postgres stores rollups, not raw samples:

| Table | Resolution | Retention |
|---|---|---|
| `node_metrics_1m` | 1 minute | short |
| `route_metrics_5m` | 5 minutes | medium |
| `route_metrics_1h` | 1 hour | long |
| `node_health_latest` | latest only | permanent |

Short-lived high-write tables can be `UNLOGGED` and time-partitioned. Batch
inserts and retention jobs keep write amplification low.

## Cardinality budget

At 10,000 subscriptions:

- 1s per subscription is not feasible
- 1m per subscription is too large
- 5m per subscription is manageable with retention
- 1h per subscription is cheap

Live per-route data is kept in memory for the visible node or top-N talkers
only.

## Metric families

- traffic: bytes, packets, rx/tx
- connections: active, new, auth successes/failures
- requests: protocol-specific connection/request/handshake counts
- shaping: configured rate, shaped bytes, drops, overlimits
- drops: qdisc, blackhole, invalid, auth rejects
- health: process, CPU, memory, load, uptime, restarts

Counters are cumulative. The master computes deltas and rates and handles
`boot_id`/counter resets.

## Offline behavior

- Panel offline for days: node keeps SQLite rollups; backfill on reconnect.
- Node restart: new `boot_id`; counters start fresh.
- Master restart: nodes resend latest snapshot and pending backfill; master
  deduplicates by `(node_id, boot_id, metric, timestamp)`.
- Billing usage uses a separate durable report queue with exact sequencing;
  metrics are aggregate and may be lossy.

## Shaping

Shaping is applied with `tc` per fwmark and its stats feed the same metric
pipeline:

- shaped bytes
- dropped bytes
- overlimits
- queue backlog

A rate of zero or disabled maps to blackhole/block. Changing a rate touches
only that mark.

## Package and quota enforcement

A subscription can hold several packages, each carrying one or more quotas. A
route is allowed by every package whose outbound set contains the route's
outbound. The route stays open while at least one quota under those packages has
remaining balance; it is blackholed only when all of them are exhausted and the
subscription has no other active quota.

Direct `activate_quota` quotas have no explicit package owner. They are treated
as account-level top-ups and keep every route open while they have remaining
quota.

The billing ledger is the only quota authority. The master re-plans a node
when a subscription report changes the active balance; nodes apply the new
blackhole policy and core cutoffs immediately. There is no separate route-usage
rollup quota path.

The node also tracks unreported and in-flight bytes against the latest snapshot.
When that local estimate reaches zero, it installs a hard-drop `tc` filter
immediately instead of removing shaping. The master's blackhole policy and auth
cutoffs follow on the next report; the local drop bounds overage to the meter
sampling window rather than the full report interval.
