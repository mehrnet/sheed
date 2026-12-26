# Security invariants and their tests

This table maps the security and access-control invariants that must stay true
to the automated tests that enforce them. Add a row when introducing a new
guardrail so future refactors do not drop the matching coverage.

| Invariant | Primary tests |
|---|---|
| Subscription eligibility is computed once and consumed consistently by public output, node policy, protocol configs, and the kernel planner. | `tests/access_parity.rs` |
| Disabled Access Groups, disabled inbounds/outbounds/users, revoked nodes, unassigned subscriptions, exhausted quotas, and rotated tokens fail closed across every layer. | `tests/access_parity.rs`, `tests/lifecycle_transitions.rs` |
| Lifecycle transitions reconcile credentials, routes, assignments, and policy without stale or orphan rows. | `tests/lifecycle_transitions.rs`, `tests/access_parity.rs` |
| Every manifest action has an explicit authorization class and own-data/subscription target policy. | `tests/panel_authorization_matrix.rs`, `src/panel/policy.rs` |
| Empty-permission API keys only reach self-service/notification actions; disabled admins cannot authenticate. | `tests/panel_authorization_matrix.rs` |
| Shared configuration mutations (`access_groups.*`, `provisioning_templates.*`) are all-data only; own-data callers get forbidden. | `tests/panel_authorization_matrix.rs` |
| Foreign subscription rows return the same hidden 404 shape as missing rows for own-data principals. | `tests/panel_authorization_matrix.rs` |
| Non-action routes (`/api/v1/live/metrics`, `/api/v1/events/*`, `/sub/*`, `/metrics`, `/readyz`) have explicit authentication metadata and behavior tests. | `tests/panel_authorization_matrix.rs`, `src/panel/policy.rs` |
| Live fleet metrics require `nodes.read` or `system.read`; event-only tickets cannot open live metrics. | `tests/panel_authorization_matrix.rs`, `tests/panel_api.rs` |
| Negative inputs (unknown IDs, duplicate users, revoked nodes, disabled groups, wrong owner, missing templates) return clean 4xx responses and leave no partial rows. | `tests/negative_inputs.rs`, `tests/audit_regressions.rs`, `tests/panel_api_inbounds.rs`, `tests/panel_batch.rs` |
| Notification read/ack state stays per recipient, notification targets must exist, and explicit subscription ids keep generated ids collision-free. | `tests/audit_regressions.rs` |
| Protocol inputs reject oversized or render-unsafe values before persistence, and node planners reject unsafe outbound device names. | `tests/audit_regressions.rs`, `src/node/data_plane/strongswan_config.rs`, `src/node/data_plane/hysteria2.rs` |
| Multi-step template/batch writes are transactional or compensated on failure. | `tests/lifecycle_transitions.rs`, `tests/panel_batch.rs` |
| Public voucher redemption authenticates subscription users by token, returns one uniform failure envelope for every voucher failure, audits token-free outcomes, and caps concurrent bursts through shared atomic rate-limit admission. | `tests/public_vouchers.rs`, `tests/voucher_hardening.rs` |
| Snapshot and policy dispatch share one node-locked revision; policy generations are content-versioned and monotonic, and missed notifications reconcile from durable assignment/version/policy/credential state on tick. | `tests/panel_service_cases/convergence.rs`, `tests/panel_service_cases/sync.rs` |
| Replica revisions are commit-ordered, access-group metadata changes resync replicas, and grouped tunnel source marks use the same remapped addresses as rendered configs. | `tests/panel_service_cases/sync.rs`, `src/node/planner/tests.rs` |
| Listener groups are pruned when node links change, inbound deletes prune inbound routes, failed assignment jobs do not block the queue, and inbound re-import preserves credential provenance. | `tests/store_cases/access.rs`, `tests/store_cases/audit.rs` |
| Disabled protocol inbounds stop listeners, malformed OpenVPN/Trojan/AmneziaWG settings are rejected consistently, template output is bounded during rendering, and public token/TOTP material stays out of audit surfaces. | `src/node/data_plane_tests/openvpn.rs`, `tests/input_hardening.rs`, `src/subscription_render.rs`, `src/panel/api/tests.rs` |
| Node apply rejects control characters, invalid types/ranges, and malformed embedded PEM material even for legacy policy rows. | `tests/input_hardening.rs`, `src/node/data_plane/validate.rs`, `src/node/data_plane_tests.rs` |
| Direct/batch assignment validates locked node/subscription rows, node capacity is enforced transactionally, and destructive deletes notify affected nodes. | `tests/store_cases/access.rs`, `tests/panel_service_cases/sync.rs` |
| Database ownership and eligibility consistency invariants hold before and after upgrades/restores. | `scripts/check-db-invariants.sh`, `scripts/test-migration-upgrade.sh`, `scripts/test-db-restore.sh` |
| File-size, function-size, duplicate-code, migration immutability, browser, kernel, and protocol-config checks remain active. | `.github/workflows/ci.yml`, `scripts/check-code-health.sh`, `scripts/check-migration-immutability.sh` |

## Periodic mutation verification

`.github/workflows/mutants.yml` runs targeted `cargo-mutants` checks on the
authorization and eligibility policy surfaces. A surviving mutant means a guard
is not covered by a behavioral test (or the test asserts only a constant).
