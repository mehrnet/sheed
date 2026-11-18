# Data-plane roadmap

Tracks the ingress → kernel routing → egress executor.

Principles:

- The panel owns access: subscriptions, packages, credentials, inbounds, outbounds, and routes.
- Nodes are executors. Operators configure inbounds/outbounds, never cores or system services directly.
- Cores only authenticate users and apply a stable per-subscription mark. They do not route destinations.
- All destination selection, multi-hop, blackholing, and quota enforcement happens in the kernel.
- Per-user changes must be targeted. No global reload may be required to change one user's quota,
  credentials, or outbound.
- Never use Xray routing/geoip/domain matching. Xray rules are allowed only to map a user to a mark.
- A subscription may only receive credentials for granted inbounds and may only route through
  granted outbounds.

---

## Phase 1 — panel contracts and storage

- [x] Add first-class **outbounds** (`outbounds`, `outbound_nodes`) with protocol settings and enabled state.
- [x] Add **packages** and access grants:
  - [x] `packages`
  - [x] `package_inbounds(package_id, inbound_id)`
  - [x] `package_outbounds(package_id, outbound_id)`
  - [x] subscription grants derived from packages and explicit overrides.
- [x] Store the selected outbound per subscription, with optional per-inbound override.
- [x] Add inbound/outbound assignment actions:
  - [x] `outbounds.list/get/import/assign/set_enabled/delete`
  - [x] `packages.list/get/import/set_access/delete`
  - [x] `subscriptions.set_access` / `subscriptions.set_route` / `subscriptions.set_packages`
- [x] Validate every subscription route against its granted inbounds and outbounds, and prune invalid routes on grant changes.
- [x] Allocate and persist a stable **fwmark** per subscription route.
- [x] Classify cores as built-in capabilities, not user-managed services.
- [x] Document the panel-side ingress/egress/routing model.

Acceptance: a subscription can be granted a set of inbounds and outbounds, and the panel can produce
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

### Xray / VLESS
- [x] Keep Xray as ingress-only; no geoip/domain routing.
- [x] Generate one marked outbound per subscription route.
- [x] Use the Xray API for hot user/outbound/rule changes; no full restarts for user changes.
- [x] Pass through XHTTP/REALITY/TLS stream settings.
- [x] Validate XHTTP-specific fields and add a UI preset.
- [x] Map quota/secret changes to blackhole or user removal without touching other users.
- [x] Spike: confirm the minimum Xray version and API surface for rules/outbounds/users.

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

### MTProto (`halfmt`)
- [x] Spike halfmt config, multi-user secrets, and process control.
- [x] Render TOML config and supervise the process.
- [x] Apply per-user `SO_MARK` in halfmt via `access.user_marks` (packaging patch).
- [x] Map Telegram user/secret to subscription mark and blackhole.

Acceptance: every core in `xray`, `wireguard`, `amneziawg`, `openvpn`, `l2tp`, `mtproto` can be assigned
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
- [x] Add per-core request counters (Xray access log, opt-in).
- [x] Add fleet metrics UI.
- [x] Add core-specific health, session, and auth-failure collectors.
- [x] Add offline backfill/deduplication protocol.

## Engine verification

- [x] Validate generated Xray config with the real Xray binary.
- [x] Start a real Xray process and verify its API.
- [x] Run real Xray/WireGuard/OpenVPN engine checks in CI.
- [x] Validate the Xray TUN outbound config with the real Xray binary.
- [x] Validate WireGuard config with `wg-quick strip`.
- [x] Validate AmneziaWG config with `awg-quick strip`.
- [x] Start OpenVPN with the generated config and a null TUN device.
- [x] Start halfmt with the generated config and per-user marks.
- [x] Verify accel-ppp config/module startup in CI (`accel-ppp` job).
- [ ] Verify strongSwan `charon`/`swanctl` with the generated configs (CI job added; in this sandbox the portable charon starts but VICI never responds, so the test fails after 10s instead of hanging).
- [x] Exercise live kernel routing with `ip rule`/`nft` in CI (`kernel` job).

## Outbound adapters

- [x] Render and apply WireGuard/AmneziaWG outbound tunnels from policy.
- [x] Add OpenVPN outbound client adapter.
- [x] Add Xray outbound adapter (TUN inbound + Xray outbound process).
- [x] Allow multiple inbound core kinds on one node (except l2tp+ikev2).

## Packaging and offline node bundles

- [x] Reproducible node bundle builder for Linux amd64/arm64.
- [x] Bundle static `sheed-node` and ready core binaries.
- [x] Verify `mehrnet/static-builds` assets against their published checksums.
- [x] Offline installer, systemd unit, config template, and bundle checksums.
- [x] CI workflow for amd64/arm64 bundles and tagged release assets.
- [x] Bundle xray, OpenVPN, WireGuard tools/daemon, AmneziaWG tools/daemon, and halfmt.
- [x] Pin source-built cores to exact commits instead of branches.
- [x] Add a portable accel-ppp (raw L2TP) build and bundle entry.
- [x] Add a portable strongSwan build for L2TP/IPsec and IKEv2.
- [ ] Optionally bundle static `ip`, `nft`, and `conntrack` utilities for fully dependency-free kernel routing.
- [x] Bundle signing and signed checksums.

## Phase 5 — package and enforcement flows

- [x] Package tiers: e.g. WireGuard-only B-tier outbounds vs full inbound set with one premium location.
- [x] Generate per-subscription client configs/links only for granted inbounds (WireGuard profiles, VLESS links).
- [x] Enforce allowed outbound selection in the panel and on nodes.
- [x] Quota exhaustion switches route marks to blackhole; no core restart.
- [x] Per-package quota: usage from route rollups; an exhausted package blackholes only its own routes.
- [x] Package grants: one activated package per subscription with its own id, quota instance, and subscription URL.
- [x] Granting provisions WireGuard keypairs/addresses and VLESS UUIDs in the granted inbounds; revoking removes them when no grant remains.
- [x] Credential rotation updates only the affected user (Xray API user diff).
- [x] Outbound location change updates only the affected route table/rule.
- [x] Fail-closed behavior if policy application fails.
- [x] Multi-user isolation tests covering quota, rotation, outbound switch, and core restart.
- [x] Node and panel metrics for routes, blackholes, adapter health, and apply latency.

Acceptance: a package-level entitlement change is applied without affecting unrelated subscriptions, and
all enforcement paths fail closed.

---

## Phase 6 — panel surface

- [x] Outbounds page.
- [x] Packages/access page with inbound/outbound grant selection.
- [x] Subscription route selector (allowed outbound locations).
- [x] Inbound page shows core, users, route default, and outbound health.
- [x] Node page shows executor generation, core health, and applied policy.
- [x] Path-based deep links for outbounds/packages/routes (`/outbounds/<id>`, `/packages/<id>`).
- [x] English/Persian strings and RTL coverage for every new page.

---

## Immediate next slice

1. ~~Schema + actions for outbounds and subscription grants.~~
2. ~~Protocol v8 `NodePolicy` types and master replay.~~
3. ~~Node executor skeleton + `KernelRouter` with marks, tables, and blackhole.~~
4. WireGuard as the first core using source-IP marking.
5. Xray hot-update adapter on top of the same contract.
