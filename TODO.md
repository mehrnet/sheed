# Data-plane roadmap

Tracks the ingress → kernel routing → egress executor.

Principles:

- The panel owns access: subscriptions, packages, credentials, inbounds, outbounds, and routes.
- Nodes are executors. Operators configure inbounds/outbounds, never cores or system services directly.
- Cores only authenticate users and apply a stable per-subscription mark. They do not route destinations.
- All destination selection, multi-hop, blackholing, and quota enforcement happens in the kernel.
- Per-user changes must be targeted. No global reload may be required to change one user's quota,
  credentials, or outbound.
- Cores only authenticate users and apply a stable per-subscription mark; no core-side destination routing.
- A subscription may only receive credentials for allowed inbounds and may only route through
  allowed outbounds.

---

## Phase 1 — panel contracts and storage

- [x] Add first-class **outbounds** (`outbounds`, `outbound_nodes`) with protocol settings and enabled state.
- [x] Add **user templates**, **packages**, and **quotas**:
  - [x] `user_templates` and default access bundles
  - [x] `packages` issued from templates with materialized inbounds/outbounds
  - [x] `quota_packages` linking quotas to their package.
- [x] Store the selected outbound per subscription, with optional per-inbound override.
- [x] Add inbound/outbound assignment actions:
  - [x] `outbounds.list/get/import/assign/set_enabled/delete`
  - [x] `user_templates.list/get/import/set_access/delete`
  - [x] `subscriptions.add_package` / `revoke_package` / `set_route`
- [x] Validate every subscription route against its allowed inbounds and outbounds, and prune invalid routes on access changes.
- [x] Allocate and persist a stable **fwmark** per subscription route.
- [x] Classify cores as built-in capabilities, not user-managed services.
- [x] Document the panel-side ingress/egress/routing model.

Acceptance: a subscription can be given a set of inbounds and outbounds, and the panel can produce
a deterministic route plan (marks, outbounds, blackhole state) for each assigned node.

---

## Phase 2 — protocol v8 node policy

- [x] Extend the control protocol with a complete `NodePolicy` message:
  - [x] inbound specs and per-subscription credentials
  - [x] outbound specs and local marks/tables
  - [x] subscription routes and selected outbound
  - [x] blackhole/quota state
  - [x] policy generation
  - [x] policy checksum
- [x] Send policy replay after `AssignmentsComplete` and on every node sync.
- [x] Add node capability reporting (installed cores, versions, kernel features).
- [x] Add desired-state acknowledgement: applied generation, per-core health, last error.
- [x] Keep last-good policy on disk, redacted where credentials are not required for replay.
- [x] Protocol roundtrip, size-limit, and dispatch tests.

Acceptance: a node can apply and acknowledge a full ingress/egress/routing plan without reconnecting.

---

## Phase 3 — node executor and kernel routing

- [x] Introduce a `NodeExecutor` that owns adapters, marks, and the kernel router.
- [x] Define the adapter contract:
  - [x] render/validate config
  - [x] start/stop/health
  - [x] add/remove/rotate user
  - [x] apply mark for user or inbound
  - [x] report usage
- [x] Build `KernelRouter` without a shell:
  - [x] `nftables` source-IP → mark maps for tunnel protocols
  - [x] `ip rule` mark → outbound table
  - [x] outbound tables/interfaces/nexthops
  - [x] blackhole set/table
  - [x] atomic apply with rollback
  - [x] targeted updates only
  - [x] scoped `conntrack -D --mark <mark>` cleanup
- [x] Add mark allocation/layout and persistence.
- [x] Add policy diffing so unchanged users/cores are not touched.
- [x] Add full executor status to `sheed-node status`; policy apply failures are logged.
- [x] Fake-runner tests for core `ip`/`nft` operations and failure paths.

Acceptance: changing one user's outbound updates only that mark; changing quota to blackhole drops only
that user's traffic; no other user's session, core process, or kernel rule is reloaded.

---

## Phase 4 — core adapters

### Shared
- [x] Process supervisor with start/stop/restart, health checks, and log files.
- [x] Adapter capability matrix: native mark, source-IP mark, or unsupported.
- [x] Credential rotation without restarting unrelated users for WireGuard; other cores follow their adapters.
- [x] Usage source per core (kernel counters first, core API when needed).

### WireGuard
- [x] Keep current peer config rendering.
- [x] Map each peer tunnel IP to its subscription mark.
- [x] Apply peer add/remove incrementally with `wg set` when possible.
- [x] Tests for per-user isolation and teardown.

### AmneziaWG
- [x] Add `amneziawg` core kind and obfuscation settings.
- [x] Support kernel-only `awg`/`awg-quick`; userspace `amneziawg-go` removed.
- [x] Reuse WireGuard peer/mark logic.
- [x] Tests for config rendering and apply commands.

### OpenVPN
- [x] Generate server config, per-user auth database, and CCD assignment.
- [x] Panel-side CA/client certificate issuance and client config generation.
- [x] Map assigned client IP → mark.
- [x] Add/remove clients without restarting the server.
- [x] Support UDP/TCP settings and username/password auth via the bundled helper.

### L2TP
- [x] Integrate accel-ppp raw L2TP (own PPP, no per-session pppd).
- [x] Generate per-subscription credentials and fixed PPP addresses.
- [x] Map PPP peer IP → mark through the source-IP map.
- [x] Send `SIGUSR1` for user/config reload instead of restarting all sessions.
- [x] Render `l2tp-ipsec` strongSwan IKEv1 transport config for Apple-native clients.
- [x] Supervise strongSwan/charon and load swanctl configs from the node.
- [x] Render IKEv2 EAP-MSCHAPv2 swanctl config.
- [x] Add IKEv2 per-user static IP assignment and kernel marks.
- [x] Add static accel-ppp + strongSwan build recipes and portable bundle entries.
- [x] Add kernel-module preflight for `wireguard`, `amneziawg`, L2TP/PPP, and XFRM.
- [x] Provide a DKMS/vendor package path for the out-of-tree AmneziaWG module.
- [x] Add package-aware `mirror.sh` with freshness and package availability checks.
- [x] Integrate mirror fallback into the offline installer.

Acceptance: every core in `wireguard`, `amneziawg`, `openvpn`, `l2tp`, `ikev2` can be assigned
an inbound, authenticate a subscription, mark its traffic, and be updated per-user without a global reload.

---

## Metrics and shaping

- [x] Add node-local SQLite rollup store with `boot_id` and upload watermark.
- [x] Document the live/rollup/offline metrics architecture.
- [x] Add kernel mark accounting (`nft` counters per mark).
- [x] Add `tc` shaping with per-mark stats.
- [x] Add live 1s collector and node `NodeMetrics` message.
- [x] Add master in-memory ring and WebSocket metrics stream.
- [x] Add Postgres 1m/5m/1h rollups and retention.
- [x] Add fleet metrics UI.
- [x] Add core-specific health, session, and auth-failure collectors.
- [x] Add offline backfill/deduplication protocol.

## Engine verification

- [x] Run real WireGuard/OpenVPN engine checks in CI.
- [x] Validate WireGuard config with `wg-quick strip`.
- [x] Validate AmneziaWG config with `awg-quick strip`.
- [x] Start OpenVPN with the generated config and a null TUN device.
- [x] Verify accel-ppp config/module startup in CI (`accel-ppp` job).
- [x] Verify strongSwan `charon`/`swanctl` with the generated configs. The check now skips when charon starts but VICI never answers (sandbox limitation) and still fails on a rejected config.
- [x] Exercise live kernel routing with `ip rule`/`nft` in CI (`kernel` job).

## Outbound adapters

- [x] Render and apply WireGuard/AmneziaWG outbound tunnels from policy.
- [x] Add OpenVPN outbound client adapter.
- [x] Allow multiple inbound core kinds on one node (except l2tp+ikev2).

## Packaging and offline node bundles

- [x] Reproducible node bundle builder for Linux amd64/arm64.
- [x] Bundle static `sheed-node` and ready core binaries.
- [x] Verify `mehrnet/static-builds` assets against their published checksums.
- [x] Offline installer, systemd unit, config template, and bundle checksums.
- [x] CI workflow for amd64/arm64 bundles and tagged release assets.
- [x] Bundle OpenVPN, WireGuard tools/daemon, and AmneziaWG tools/daemon.
- [x] Pin source-built cores to exact commits instead of branches.
- [x] Add a portable accel-ppp (raw L2TP) build and bundle entry.
- [x] Add a portable strongSwan build for L2TP/IPsec and IKEv2.
- [ ] Optionally bundle static `ip`, `nft`, and `conntrack` utilities for fully dependency-free kernel routing.
- [x] Bundle signing and signed checksums.

## Phase 5 — package and enforcement flows

- [x] Package tiers: e.g. WireGuard-only B-tier outbounds vs full inbound set with one premium location.
- [x] Generate per-subscription client configs only for package inbounds (WireGuard/AmneziaWG/OpenVPN).
- [x] Enforce allowed outbound selection in the panel and on nodes.
- [x] Quota exhaustion switches route marks to blackhole; no core restart.
- [x] Per-package quotas: packages gate their own routes; a route stays open while any quota under a package allowing it has remaining balance, and account-level quotas top up every route.
- [x] Packages: one issued template per subscription with its own id, materialized access, quota list, and subscription URL.
- [x] Issuing provisions WireGuard/AmneziaWG keypairs and addresses in the package inbounds; revoking removes them when no package remains.
- [x] Outbound location change updates only the affected route table/rule.
- [x] Fail-closed behavior if policy application fails.
- [x] Multi-user isolation tests covering quota, rotation, outbound switch, and core restart.
- [x] Node and panel metrics for routes, blackholes, adapter health, and apply latency.

Acceptance: a package-level entitlement change is applied without affecting unrelated subscriptions, and
all enforcement paths fail closed.

---

## Phase 6 — panel surface

- [x] Outbounds page.
- [x] User templates page with default inbound/outbound selection.
- [x] Subscription route selector (allowed outbound locations).
- [x] Inbound page shows core, users, route default, and outbound health.
- [x] Node page shows executor generation, core health, and applied policy.
- [x] Path-based deep links for outbounds/user templates/routes (`/outbounds/<id>`, `/user_templates/<id>`).
- [x] English/Persian strings and RTL coverage for every new page.

---

## Immediate next slice

1. ~~Schema + actions for outbounds and package access.~~
2. ~~Protocol v8 `NodePolicy` types and master replay.~~
3. ~~Node executor skeleton + `KernelRouter` with marks, tables, and blackhole.~~
4. ~~WireGuard as the first core using source-IP marking.~~
5. ~~Shadowsocks 2022 via a shared shadowsocks-go listener with per-user stats.~~
6. ~~Hysteria 2 multi-user server with per-user traffic stats.~~

## Shared-port egress groups

Goal: one shared listener per protocol per egress group, with per-user quotas.

- Group key is the **outbound**. All users routed through the same outbound
  share one egress group.
- **WireGuard / OpenVPN**: keep one listener per inbound and map every user in
  the group to the group's mark/table. Per-user bytes come from `wg show dump`
  and the OpenVPN status file, not nftables marks. The node seeds each counter
  baseline on first observation so a restart does not re-bill prior traffic.
- **Shadowsocks / Hysteria 2**: the server's egress is process-global, so run
  one listener per `(inbound, outbound)` group. Ports come from a panel-owned
  `inbound_listener_groups` table; WireGuard/OpenVPN subnets are allocated per
  group from the inbound's base range.
- `NodePolicy` gains a `groups` list so the node knows each group's port and
  optional subnet.
- Links use the group's port and address, not the inbound template's.
- Kernel marks become group-level accounting only. Billing uses the
  `CompositeMeter` fed by core-side per-user counters.

Phases:

1. Group model: migration, store allocation, `NodePolicy.groups`, master
   expansion of default/per-inbound routes into `(inbound, outbound)` groups.
2. ~~WireGuard group listeners + group-aware links.~~
3. ~~OpenVPN group listeners + group-aware profiles.~~
4. ~~Hysteria 2 group listeners + traffic-stats API + links.~~
5. ~~Shadowsocks group processes on top of the same table (its stats are done).~~
6. ~~WireGuard/OpenVPN core-side byte metrics (`wg show dump`, OpenVPN status
   file), including status version 1 and version 2/3 parsers, wired into the
   billing meter.

---

# Control-plane durability and subscription replicas

Principles:

- The panel is the authority; nodes own the live data plane.
- A panel restart must pause reconciliation, not traffic.
- Node diagnostics and metrics are a bounded, durable ingest stream, never an
  unbounded write storm into the journal.
- Large fan-in must use explicit credits/acks, not “send everything and hope.”
- Replica nodes serve a projection of subscription presentation data, never a
  copy of the billing ledger.

## Phase 1 — durable node ingest

- [x] Capability-gated ingest protocol (`IngestReady`, `NodeIngest`, `NodeLogAck`)
  that remains compatible with old panel/new node and new panel/old node.
- [x] Node segmented log spool with persisted sequence/boot id, bounded disk,
  in-memory fallback, and ack-before-truncate.
- [x] One-batch in-flight window and retry after reconnect/backpressure.
- [x] Panel `node_ingest` staging table; ack only after a durable insert.
- [x] Background ingest processor with bounded batches and per-tick limits.
- [x] Move `MetricsBatch` into the same durable queue (logs are first).
- [x] Flood test: many nodes × queued logs, panel restart mid-stream, no loss
  after ack and no unbounded memory/CPU.
  - 10,000 queued log batches across 100 synthetic nodes drain in bounded
    batches; metric batches are staged with the same ack/backpressure rules.

## Phase 2 — offline node correctness

- [x] Persist `SoftSnapshot`/throttle state per subscription and rehydrate
  `NodeSession` on node restart while the panel is offline.
  - Atomic `state/session-state.json`, including unreported bytes and a
    restart reservation for reports that may already be in the ledger.
- [x] Record minute metrics while unregistered and during reconnect backoff.
- [x] Advance last-good state/config only after a fully successful apply.
- [x] Capability-gated `+lease1` lease/expiry/schedule projection for offline
  quota enforcement without breaking old panels or old nodes.
- [x] Chaos test on the test server: panel down, active sessions, node restart,
  panel returns.
  - Panel down for 75 s: minute metrics kept accumulating; 30 persisted
    subscriptions kept their leases.
  - Node restart with the panel down: last-good data plane plus 30 offline
    subscription states restored and re-applied.
  - A near-future lease blocked locally at expiry with the panel still down,
    then a fresh snapshot/lease re-enabled the subscription on panel return.
  - A proxy holding a TCP connect open no longer stops offline ticks.

## Phase 3 — atomic snapshots and backups

- [x] Panel backup: temp dump, fsync, atomic rename, SHA-256 manifest, success
  journal only after durability.
- [x] Node `snapshot` command: config, certs (opt-in encrypted), desired state,
  rendered configs, metrics DB, replica DB, ingest index.
- [x] Retention by count/size and restore drills for both binaries.
- [x] Atomic log segment checksums and acked-sequence watermark.
- [x] Replace the full `session-state.json` rewrite with an incremental
  journal/SQLite store for high-density nodes; keep the same restore contract.

## Phase 4 — subscription replicas

- [x] Optional node role `[subscription_replica]`.
- [x] Compact replica view: package id/token hash, names, display metadata,
  page settings; no ledger or usage buckets.
- [x] SQLite replica store keyed by package id/token hash, memory O(record).
- [x] Chunked, resumable, zstd-compressed snapshot sync + versioned deltas.
- [x] Optional tiny HTTP listener for `/sub/{package}/{token}` only.
- [x] Sync lease/version floor so stale replicas stop serving revoked URLs.
- [x] Replica sync/backpressure tests with hundreds of thousands of packages.
- [x] Snapshot/restore includes a consistent replica SQLite database.
- [x] Test-server drill: 34 packages / 27 pages synced; page served at the
  replica; profile requests redirected; add/revoke deltas applied; offline
  lease returned 503 after expiry and serving resumed on panel return.

## Production rollout

- [x] Deploy the Phase 2-4 panel/node to production with a pre-deploy backup.
- [x] Verify panel readiness, node policy, migration 45, session state, durable
  log/metric ingest, and a post-deploy backup manifest on
  `85.117.240.217`.

## Immediate next slices

1. Migrate the existing ~14k users once a source DB dump or API is available.
2. Run the larger 100-node × 10k-log synthetic flood outside CI.
3. Optionally enable the subscription replica role on production edge nodes.
