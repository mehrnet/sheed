# sheed control protocol — v4

Status: **implemented in `src/control`**. This document is normative
for the node↔master control stream. Billing semantics remain in
[`billing.md`](billing.md).

The protocol carries only control and accounting data. It does not carry
WireGuard/OpenVPN credentials or user traffic.

---

## 1. Roles and transport

* Nodes connect **outbound** to the master. This works through NAT and keeps
  the master from needing a route to every node.
* One ordered, reliable byte stream per connection. TLS/TCP or a QUIC stream
  are both suitable. The framing and state machine are transport-agnostic.
* The transport must authenticate the node (mTLS or a bearer token) and bind
  the connection to a `node_id`. That layer is not part of this crate yet.
* `NodeId` is a machine-appointed ULID (26 Crockford Base32 characters), not a
  human-chosen integer. Node and panel ids are never numeric.
* Messages are versioned by `Hello`/`Welcome` (`PROTOCOL_VERSION = 14`). An
  incompatible schema change bumps the version.

---

## 2. Framing and encoding

```text
frame := u32_be(payload_len) || postcard(Message)
```

* `payload_len` must be non-zero and at most **1 MiB** (`MAX_FRAME_BYTES`).
* A clean EOF between frames is `Ok(None)`; EOF in the middle of a frame is an
  error.
* Collections are bounded: at most **4096** report entries per message
  (`MAX_REPORTS_PER_MESSAGE`). Diagnostic strings are at most **256** bytes.
* `postcard` is deterministic and compact. The enum variant index is part of
  the payload; the version gate in `Hello`/`Welcome` protects compatibility.

The tokio adapter uses a dedicated reader task, so a timer tick can never
cancel a partially-read frame.

---

## 3. Message summary

| Message | Direction | Purpose |
|---|---|---|
| `Hello` | node → master | Protocol version, node id, connection epoch, software version, and the per-node auth token. |
| `Welcome` | master → node | Accepts the session, echoes the epoch, sets report/heartbeat intervals and master time. |
| `Assign` | master → node | The node now meters this subscription. Followed by a `Snapshot`. Carries the originating `request_id` when the assignment came from an admin action. |
| `AssignmentsComplete` | master → node | End of the initial assignment replay; remove any local subscription that was not re-assigned. |
| `Unassign` | master → node | Stop metering; the data-plane adapter should tear down. Carries the originating `request_id` when known. |
| `Drain` | master → node | The process is being replaced. Flush usage, keep the data plane, reconnect with jitter. |
| `Snapshot` | master → node | Authoritative remaining bytes, version, per-node ack, enabled flag, and the originating `request_id` when known. |
| `Report` | node → master | Batched `(subscription, seq, bytes)` usage. |
| `Heartbeat` | node → master | Liveness + epoch. |
| `HeartbeatAck` | master → node | Echoes the nonce and master time. |
| `Resync` | master → node | The report sequence has a gap; drop acknowledged reports and resend the rest. |
| `Error` | both | Code + diagnostic; the transport may close the connection. |
| `NodeLog` | node → master | Batched structured diagnostics (`level`, `message`, pre-serialized JSON `context`). The master writes them to the journal with `source = 'node'`. |
| `Inbounds` | master → node | Legacy complete inbound-only set. Still decoded for compatibility; new masters send `Policy` instead. |
| `Policy` | master → node | Complete ingress/egress/routing policy: inbound specs, outbound specs, stable fwmarks, selected routes, and blackhole flags. Initial replay after `AssignmentsComplete`; live updates after a node sync. |
| `NodeMetrics` | node → master | Live cumulative kernel counters and node health: boot id, sequence, load/memory/RSS/uptime, per-core health, and per-route bytes/packets. Sent about once per second. |
| `MetricsBatch` | node → master | Buffered minute rollups for offline backfill. Carries the node id, boot id, and `(minute, scope, key, metric, value)` samples. Sent about every 30 seconds when completed minutes are pending. |
| `MetricsAck` | master → node | Highest whole minute persisted from a `MetricsBatch`. The node advances its upload watermark and stops resending that minute. |
| `NodeState` | node → master | Applied desired-state generations, the applied policy checksum, the last apply error, and the node's capabilities. Sent within a second of an apply and refreshed every 30 seconds. |
| `UpdateReady` | master → node | The master accepts dashboard-triggered updates; sent only to nodes advertising `+update1`. |
| `NodeUpdate` | master → node | One verified release command for a node job: job id, target version/tag, asset name, download URL, SHA-256 checksum, and optional size. |
| `NodeUpdateProgress` | node → master | Progress for a dashboard-triggered update: job id, status, percent, bytes, message, and error. |

`ConnectionId` is a server-local routing handle; it never appears on the wire.

Replica subscription-page nodes negotiate the versioned `ReplicaReady` /
`ReplicaHello` flow. Nodes advertising `+replica2` receive
`ReplicaManifestV2`/`ReplicaDeltaV2` and v2 snapshot headers carrying an explicit
`ReplicaContract` (`live_data`, `profiles`, and `voucher_state` are false so
panel-only data never enters the replica projection). Legacy `+replica1` nodes
continue to receive the v1 messages and snapshot format.

---

## 4. Session lifecycle

1. Node opens a TLS connection and sends `Hello { version, node_id, epoch,
   software_version, auth_token }`. A new `epoch` is generated for **every
   connection attempt**.
2. Master validates the TLS client certificate fingerprint and the token
   against the Postgres node record (see [`security.md`](security.md)). It then
   validates the version, replaces any older connection for the same `node_id`
   (the old connection receives an `Error`), resets that node's ack counters,
   and replies `Welcome`.
3. Master sends `Assign` + `Snapshot` for every subscription assigned to the
   node, then `AssignmentsComplete`.
4. Node marks every existing local subscription unconfirmed on `Welcome`;
   each `Assign` confirms one. On `AssignmentsComplete` it removes the rest
   (applying rate 0). This cleans up subscriptions that were unassigned while
   the node was offline.
5. Node samples its meter baseline on `Assign` and applies `Snapshot`:
   `rate = policy.rate_for(remaining)` when `enabled`, else `0`.
6. Node's poll loop samples meters on every tick, records usage, applies
   throttle changes immediately, and sends `Report` every report interval plus
   `Heartbeat` every heartbeat interval.
7. Master applies reports to the authoritative ledger and broadcasts fresh
   snapshots.
8. On disconnect, the node keeps its session object, calls `begin_session(new
   epoch)`, and reconnects. In-flight reports are dropped; unreported usage is
   kept. The master's fresh snapshot is authoritative.
9. The node uses exponential backoff between reconnect attempts (runtime
   concern; the state machine only requires a new epoch per attempt).

### Why a new epoch per connection?

The master can reset per-node ack state without a persistent session table.
Any late message from the old connection is rejected by the epoch check.

**Bounded trade-off:** reports sent but not acknowledged before a disconnect
are dropped. If the master had applied them, the new snapshot already reflects
them; if not, those bytes are not charged. This is a bounded **undercharge**
(one report interval), never a double charge. Unreported usage continues under
the new epoch.

---

## 5. Reports and sequencing

* A report sequence is scoped to `(node_id, epoch, subscription_id)` and
  starts at **1**.
* The master applies only `acked + 1`.
  * `seq <= acked` → duplicate, ignored, re-acknowledged with a snapshot.
  * `seq > acked + 1` → `Resync { acked_report_seq: acked }`.
* A `Report` may contain several subscriptions and several strictly increasing
  entries for the same subscription.
* Zero-byte reports are not sent.
* A report changes the ledger (or at least the ack). The master broadcasts the
  new snapshot to **every assigned node**, not just the reporter, so stale
  local views converge.
* A duplicate report does not re-charge. It may produce an ack-only snapshot
  with the same ledger version and a higher ack.

### Resync

On `Resync`:

1. Drop in-flight reports with `seq <= acked_report_seq`.
2. Keep later reports and resend them in order.
3. Advance the local sequence past the ack.
4. If there is a hole (a report was lost before it could be sent), drop the
   later reports rather than charge out of order. This is a bounded
   undercharge and never an overcharge.

---

## 6. Snapshots

```rust
Snapshot {
    subscription_id,
    epoch,
    version,            // monotonic per subscription
    remaining_bytes,    // zero when blocked/closed/exhausted; u64::MAX = unlimited data
    acked_report_seq,   // per (node, epoch, subscription)
    enabled,            // an eligible quota exists
}
```

Rules:

* `remaining_bytes == 0` or `enabled == false` → the node installs a hard-drop
  traffic filter for the subscription's marks. A zero rate is a stop, not
  "unshaped". `remaining_bytes == u64::MAX` means unlimited data (full rate).
* Older versions are ignored.
* An **equal** version is ignored unless it advances `acked_report_seq`; an
  ack-only update clears acknowledged in-flight reports but does not change
  the remaining estimate.
* A regressing ack is ignored.
* A snapshot from another epoch is rejected (the runtime disconnects/reconnects).
* The master is authoritative. The node never adds bytes that the master did
  not send.

`version` is bumped on:

* quota activation, burn, and device-count changes;
* a report that moves the ledger;
* a window/validity transition that changes the active quota or remaining.

`acked_report_seq` is per node and per epoch; it is not a global watermark.

---

## 7. Poll loop and throttling

`NodeSession::on_tick(now_ms, meter, sink)` is the poll loop:

1. Sample every assigned subscription's cumulative meter.
2. `delta = sample - last_sample`; if the counter reset, delta is 0 and the
   baseline resets.
3. `estimate.record_usage(delta)`.
4. Recompute `rate = policy.rate_for(estimate.estimated_remaining())` when
   enabled, else 0.
5. Apply the rate through `ThrottleSink` if it changed.
6. Every report interval, move each non-zero `unreported` counter into a
   sequenced report; the bytes remain in the local estimate until acknowledged.
7. Every heartbeat interval, emit `Heartbeat`.

Sampling continues while unregistered, so a control-plane outage does not lose
usage.

Defaults and bounds:

| Setting | Default | Bounds |
|---|---|---|
| `report_interval_ms` | 10 000 | 100 ..= 300 000 |
| `heartbeat_interval_ms` | 30 000 | 1 000 ..= 300 000 |
| `tick_interval_ms` | 500 | 1 ..= report interval |

The master's `Welcome` may override the intervals; the node clamps them.

Throttling is advisory to the node's kernel meter. The node's `ThrottlePolicy`
is local; different nodes may apply different rate tables to the same remaining
bytes.

### Applied-state acknowledgement

`ThrottleSink::state` lets the node report what it actually applied:

* `applied_policy_generation` and `applied_inbound_generation` advance only on a
  successful apply. A failed apply leaves the last-good generation in place and
  records `last_error`, so the panel can distinguish "online" from "converged".
* `policy_checksum` is FNV-1a over the postcard encoding of the applied
  `NodePolicy`. The master computes the same value when it sends the policy, and
  `live/metrics` exposes `policy_matches` once both are known.
* `capabilities` is static for the process: protocol version, OS, architecture,
  kernel release, detected kernel features (`nftables`, `wireguard`, `xfrm`, …),
  and each configured core with availability and a best-effort version string.

Reports are coalesced: the sink returns `None` unless something changed or 30
seconds have passed.

---

## 8. Master registry and time

* The master owns the authoritative `Subscription` ledger in Postgres. The
  in-memory hub is a test-only reference implementation compiled only into unit
  tests; the production `MasterService` is stateless and applies every operation
  in a database transaction. See [`persistence.md`](persistence.md).
* `Registry::apply_report` calls `Subscription::advance(now, bytes)`. The
  ledger never charges more than the quota allows; excess is reported
  as `unconsumed` and the report is still acknowledged.
* `Registry::tick(now)` advances every subscription to `now` with zero bytes
  and bumps versions for visible changes. The runtime calls it at
  `next_deadline(now)` and periodically as a safety net.
* The hub clamps its clock monotonically (`now = max(last_now, now)`). A
  backwards NTP step cannot rewind a subscription.
* On window open/close and validity expiry, the hub broadcasts new snapshots to
  every assigned, connected node.

The ledger's time attribution rule is the same as the billing spec: bytes in a
report belong to the selection at the start of the report interval. Nodes
should report frequently; crossing a window boundary with a large batch
attributes the batch to the old selection and is bounded by one report
interval.

---

## 9. Assignment and teardown

* `Assign` is billing-level only. Data-plane credentials, egress targets, and
  kernel routes arrive separately in a `Policy` message owned by the panel.
* `Policy` is a full replacement set. It contains the inbound specs, outbound
  specs, one stable fwmark per subscription, and the selected route for each
  subscription/inbound pair. `blackhole = true` tells the node to send that
  mark to the blackhole table. Removing an inbound, outbound, user, or route
  from the set removes it from the local data plane.
* The initial `Policy` message is always sent after `AssignmentsComplete`,
  including empty lists, so a node that reconnects after a deletion drops any
  stale last-good state. A node sync also always sends a `Policy` message, so
  live enable/disable and deletion propagate without a reconnect. Policy
  generations are durable, content-versioned per node, and strictly increase
  whenever policy content changes; they never decrease on row deletion.
* Outbounds are node-local execution targets. A route is blackholed when its
  outbound is disabled, not assigned to the receiving node, or the subscription
  has no remaining quota.
* `Unassign` removes the node's ack state immediately. The master should drain
  gracefully: stop new traffic, let the node send its final report, then
  unassign. The current node implementation removes the subscription and
  applies rate 0 on `Unassign`; any later report is rejected as
  `UnknownSubscription`.
* Assignments survive node disconnects; they are replayed on the next `Hello`.
* The replay is bracketed by `Welcome` and `AssignmentsComplete`. A node that
  reconnects after an administrative unassignment removes the stale local
  subscription instead of reporting into `UnknownSubscription` forever.
* `nodes.sync` queues a durable `node.sync` job. The master resends every
  current `Assign` + `Snapshot` to that node and `Unassign`s stale session
  entries, so a missed notification can be repaired without a reconnect.

---

## 10. Errors and failure handling

| Code | Meaning |
|---|---|
| `ProtocolVersion` | The peer's protocol version is not supported. |
| `NotRegistered` | A non-`Hello` message arrived before `Welcome`. |
| `UnknownSubscription` | Report for a subscription not assigned to this node. |
| `StaleEpoch` | Message belongs to a previous connection attempt. |
| `UnexpectedMessage` | Message direction/state is invalid. |
| `SequenceGap` | See `Resync`. |
| `InvalidMessage` | Semantic limits violated (report count, string length). |
| `Internal` | Master-side ledger/clock failure; the node should reconnect. |
| `Unauthorized` | TLS certificate/token pair does not match a non-revoked node. |

A node receiving `Error` returns `NodeError::Remote`; the runtime closes and
reconnects with backoff. A connection that hits a frame/IO error is treated the
same way.

---

## 11. Security and trust

* The control stream runs over mutual TLS. The master requires a client
  certificate signed by the node CA, pins its SHA-256 fingerprint to a node
  record, and checks the `Hello.auth_token` against the stored token hash.
* `GET /readyz` and the panel API use the local HTTP listener; the
  control TCP stream is passed through by nginx/haproxy and terminated by the
  master so the client certificate is visible.
* The master trusts the node's byte reports after authentication. A
  compromised node can under-report (revenue loss) or over-report its own
  usage (self-harm); it cannot make the master charge another subscription or
  exceed the ledger.
* The token is redacted from `Debug` in both `NodeConfig` and `Hello`; only the
  token hash is stored.
* Snapshot/ack messages are master→node only. A node cannot grant itself bytes.
* Frame and collection limits bound decode work. The transport should also
  apply connection rate limits and idle timeouts.

---

## 12. Non-goals for this milestone

* certificate-enrollment UI/CLI (the transport helpers exist; operator
  ergonomics are next);
* multi-master / HA and schema migrations beyond v2;
* data-plane credential provisioning and kernel meter/limiter adapters;
* panel/HTTP APIs and the offline minting CLI;
* strict quota leases (deliberately rejected; see the billing spec).

Persistence, transactional redemption, the connection actor, mTLS + per-node
token authentication, readiness, and graceful drain are now implemented in
`sheed-store` / `sheed-master` / `sheed-transport`; see
[`persistence.md`](persistence.md), [`security.md`](security.md), and
[`lifecycle.md`](lifecycle.md).

---

## 13. Test matrix

| Area | Tests |
|---|---|
| Postcard roundtrip, semantic limits, garbage decode | `src/protocol.rs`, `tests/properties.rs` |
| Frame roundtrip, EOF, truncation, oversize | `src/frame.rs` |
| Node setup, baseline, throttle, reports, acks, resync, reconnect | `src/node.rs` |
| Master registration, assignment, reports, duplicates, gaps, overdraw, windows, reconnect | `src/master.rs` |
| Node↔master simulation | `tests/e2e.rs` |
| Async stream poll loop | `src/runtime.rs` |

CI runs `cargo fmt --check`, `cargo clippy --all-targets -- -D
warnings`, and `cargo test --all-targets`.
