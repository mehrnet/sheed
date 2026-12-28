# sheed

Deterministic VPN control plane, panel, and data-plane node for the `sheed` network family.

`sheed` is a deterministic billing and control plane for the `sheed` network
family. Nodes hold outbound control connections, meter subscriptions in the
kernel, and never require a per-subscription quota lease.

The package produces two binaries:

* **`sheed-panel`** — the panel: UI/API, users, subscriptions, billing, access groups, quotas,
  audit, and remote CLI/API control.
* **`sheed-node`** — the data-plane node: no login, no panel API, no user
  database; it dials its owning panel, applies assignments, and reports usage.
  It also serves the hidden OpenVPN `auth-user-pass-verify` helper.

Both come from one crate and share the control protocol and transport.
Infrastructure ids are machine-appointed ULIDs, never `--id 5` or other
human-chosen numbers. The panel is directory-scoped: one shared installation can serve many
independent panel instances, each with its own `sheed.toml`, database, master
key, certificates, runtime paths, and services.

## Modules

| Module | Purpose |
|---|---|
| [`src/id.rs`](src/id.rs) | Machine-appointed ULID identifiers for panels, nodes, and future resources; no human-chosen numeric ids. |
| [`src/muv.rs`](src/muv.rs) | `muv` voucher envelope: 512-bit AES-256-SIV key, 31-byte payload, 47-byte ciphertext, exactly 64 Base62 characters. |
| [`src/billing/`](src/billing) | Pure, deterministic quota selection, calendar windows, quota consumption, burn, throttling, redemption, and soft multi-node accounting. |
| [`src/control/`](src/control) | Node↔master control protocol, sequenced usage reports, snapshots/acks, resync, master hub, and the node poll loop. |
| [`src/store/`](src/store) | Postgres-authoritative state, row-locked report/tick transactions, assignments, atomic voucher redemption, and LISTEN/NOTIFY. |
| [`src/api.rs`](src/api.rs) | Shared action-manifest contract: actions, fields, choices, permissions, confirmations, and input validation. |
| [`src/panel/`](src/panel) | Stateless master service, session/ack state, local + cross-process snapshot fan-out, connection actor/server, and the HTTP API + web shell. |
| [`src/panel/surface.rs`](src/panel/surface.rs) | Curated CLI/TUI/WebUI surface catalogs and API/CLI/TUI/WebUI parity gap reporting. |
| [`src/client.rs`](src/client.rs) | API client shared by the curated CLI and TUI: typed field parsing, auto-login, and action execution. |
| [`src/node/`](src/node) | The `sheed-node` binary modules: config, runtime, data plane, and OpenVPN auth helper. |
| [`src/transport/`](src/transport) | mTLS server/client configs, client-certificate fingerprints, and CA/certificate provisioning helpers. |

The billing module uses no wall clock, network, or database. Callers pass Unix
timestamps and byte deltas; the engine returns charges and the next decision
boundary.

## Status

* `muv`: complete, byte-for-byte compatible with the reference vector.
* `src/billing`: complete core, with unit, integration, property, oracle,
  concurrency, and redemption-flow tests.
* `src/control`: protocol v14, pure node/master state machines, tokio framing,
  node poll loop, drain handling, and a reconnect supervisor, with end-to-end
  simulation tests.
* `src/store` + `src/panel`: Postgres-authoritative master, transactional
  redemption, stateless services safe for blue/green overlap, and a connection
  actor, readiness probes, graceful drain for blue/green upgrades, and an mTLS
  control listener with per-node certificate/token authentication.
* `src/api` + `src/panel` API + web shell: one owner capability manifest
  describes the HTTP API; the panel uses Argon2 passwords and hashed bearer
  tokens. The browser UI is SolidJS with dedicated node, inbound, and routing
  pages, searchable and paginated subscriptions, action/detail modals,
  WebSocket-first invalidation with an HTTP long-poll fallback, and
  theme/locale controls (English, Persian/RTL) in the account menu. The UI/CLI
  are moving from runtime manifest rendering to curated surface catalogs;
  [`docs/surface-parity.md`](docs/surface-parity.md) tracks the remaining
  action/field gaps enforced by `tests/surface_parity.rs`.
* `sheed-panel`: runnable panel instances with directory-scoped config, per-instance
  databases/secrets/runtime paths, local or remote CLI control, optional local
  certificate generation, node-certificate issuance, and systemd unit
  rendering.
* `sheed-node`: the separate data-plane node binary. It has no panel API,
  login, user database, or Postgres dependency. It enrolls with a panel over
  mTLS using a pinned certificate and token, runs the sequenced
  assignment/snapshot/report loop, reconnects after panel restarts, writes a
  pid/status file, emits structured JSONL diagnostics that are forwarded to the
  master journal, and persists generation-tagged last-good desired state. The
  panel owns data-plane inbounds and per-subscription credentials, and pushes
  a generation-tagged desired inbound set to assigned nodes. The node renders
  WireGuard, AmneziaWG, Shadowsocks, Hysteria 2, OpenVPN, L2TP, and IKEv2
  configs from panel inbounds.
  Tunnel cores are applied with their native tools and supervised processes.
  With kernel routing enabled,
  it installs targeted fwmark rules, outbound tables, blackhole routes, and
  tunnel source-IP maps. WG/OpenVPN/SS/Hysteria 2 usage comes from core
  counters; kernel marks remain for L2TP, IKEv2, and per-route blackholes.
* The unified journal is the audit and observability plane: request IDs that
  follow an action through its job, `Assign`/`Snapshot` control messages, and
  node logs; actor/IP/user-agent attribution; security/auth events; fleet/control events;
  schedule/backup/system producers, node log forwarding, alert rule firings, a
  tamper-evident hash chain with `journal.verify`, JSONL/CSV export, retention
  with archival, and a Prometheus `/metrics` endpoint.
* Nodes can be enrolled from the panel: the panel CA issues the certificate,
  writes a one-time bundle, and registers the node.

The frozen semantics — token layout, `order_opts` v1, priority order, schedule
rules, and soft-accounting rules — are in
[`docs/billing.md`](docs/billing.md). The node/master wire contract is in
[`docs/control-protocol.md`](docs/control-protocol.md). The panel contract,
CLI, and web shell are in [`docs/api.md`](docs/api.md). The instance layout,
configuration, and multi-deployment model are in
[`docs/instances.md`](docs/instances.md). The node binary and its
no-login/no-API contract are in [`docs/node.md`](docs/node.md). Portable
offline node bundles are documented in
[`docs/node-bundle.md`](docs/node-bundle.md). The in-progress
ingress/egress/kernel-routing plan is in [`TODO.md`](TODO.md). Read them before
changing the accounting, control path, or panel capability set.

## Quick start

Tests, web builds, and release binaries run in GitHub Actions on pull requests
and tags. For a disposable local development cluster:

```bash
eval "$(./scripts/dev-postgres.sh)"
cargo test --all-targets
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
(cd web && npm ci && npm run check && npm run build)
```

GitHub Actions additionally runs the privileged kernel-routing harness, verifies
the committed web bundle matches the source, and runs focused regression tests
for OpenVPN/AmneziaWG profile downloads, default routes, CCD generation, and
routing isolation. `tests/panel_ui_parity.rs` enforces the API/UI contract:
every action has a UI route or menu entry, every UI action exists in the
manifest, modal field kinds and static payload fields match the API, and every
UI path is documented. `tests/surface_parity.rs` checks the explicit curated
CLI/TUI/WebUI catalogs against the API action catalog and pins the gap
inventory in [`docs/surface-parity.md`](docs/surface-parity.md) and
`docs/surface-gaps.json`. `docs/api-contract.json` is the content-addressed API
surface snapshot; `docs/api.md` carries its hash.
`tests/panel_api_contract.rs` also compares the router's actual routes against
the documented endpoint catalog. When the contract changes, review the docs and
run `UPDATE_API_CONTRACT=1 cargo test --test panel_api_contract`.
`scripts/ci-local.sh` is an optional local mirror, and optional pre-push hooks
can be installed with `scripts/install-hooks.sh`.

Version tags `v*` trigger `.github/workflows/release.yml`, which publishes
static `sheed-panel` and `sheed-node` binaries for `linux-amd64` and
`linux-arm64` with SHA-256 checksums on GitHub Releases.

Operational hardening, release/upgrade flow, deployment, backup/restore, alerts,
staging smoke tests, and recovery checks are documented in
[`docs/hardening.md`](docs/hardening.md).
Code-size and duplication rules are documented in
[`docs/code-health.md`](docs/code-health.md).

## Panel API, CLI, and web shell

`sheed-panel` serves the panel API and web shell for one instance directory. The API
manifest is the single source of truth: the CLI and browser UI render the
actions, fields, choices, permissions, and confirmation dialogs that the API
returns. The same binary can control a local instance or any remote instance.
API keys are managed with the `api_keys.*` actions; each key belongs to one
admin and either inherits that admin's permissions or uses a restricted scope
set. Key management itself is gated by separate read/create/update/delete scopes.
Subscription scopes can also be granted as own-data, limiting an admin to users
whose `managed_by` is that admin; all-data scopes see the whole panel.

```bash
cargo build --bins

# If you changed the web UI, rebuild the embedded SolidJS bundle first:
npm --prefix web install
npm --prefix web run build

# Create an instance and a local development certificate.
target/debug/sheed-panel -C /tmp/sheed1 init \
  --name sheed1 \
  --database-url postgres://sheed@127.0.0.1:5432/sheed1 \
  --generate-certs

# Create the owner directly in Postgres and cache the CLI token.
# This is CLI-only; there is no HTTP owner-setup endpoint.
target/debug/sheed-panel -C /tmp/sheed1 setup --username root

# Serve it, then open the web UI and sign in.
target/debug/sheed-panel -C /tmp/sheed1 serve

# Curated CLI commands (the static catalog also drives --help).
target/debug/sheed-panel -C /tmp/sheed1 users list
target/debug/sheed-panel -C /tmp/sheed1 users create \
  --name alice --bytes 10737418240 --yes
target/debug/sheed-panel -C /tmp/sheed1 users quota-add \
  --subscription-id 1 --bytes 10737418240 --yes
target/debug/sheed-panel -C /tmp/sheed1 nodes list --json
target/debug/sheed-panel -C /tmp/sheed1 tui

# Control a remote instance with a URL and credentials.
target/debug/sheed-panel --api-url https://panel.example.com \
  --user root --password '...' nodes list
```

Open `http://127.0.0.1:54330/` for the curated SolidJS web shell. The WebUI,
CLI, and TUI each own a static catalog in `src/panel/surface/` and
`web/src/surface.json`; `/api/v1/manifest` remains an API discoverability
surface for external clients but no longer drives our own surfaces. See
[`docs/surface-parity.md`](docs/surface-parity.md) for the API/CLI/TUI/WebUI
coverage report. See [`docs/api.md`](docs/api.md) for the API contract,
permission scopes, error shape, and known gaps (notably: no mandatory
idempotency keys yet). See [`docs/instances.md`](docs/instances.md) for the
full configuration and multi-instance deployment model.

## Data-plane node

`sheed-node` is deliberately not a panel. It has no login, no web UI, and no
user database. It dials the panel and waits for assignments.

```bash
cargo build --bins

# 1. On the node: create the directory. It generates its machine ID and token.
target/debug/sheed-node -C /tmp/node5 init \
  --control tls://panel.example:54331 \
  --server-name panel.example
# note the printed 26-character node ID

# 2. On the panel: issue a certificate for that exact ID.
target/debug/sheed-panel -C /tmp/sheed1 node-cert \
  --node-id <printed-id> --output /tmp/node5-certs

# 3. Back on the node: copy the certificates. The existing ID is kept.
target/debug/sheed-node -C /tmp/node5 init \
  --ca /tmp/node5-certs/ca.crt \
  --cert /tmp/node5-certs/node.crt \
  --key /tmp/node5-certs/node.key

# 4. On the panel: provision the token and fingerprint for the same ID.
target/debug/sheed-panel -C /tmp/sheed1 nodes provision \
  --node-id <printed-id> --token <token> \
  --cert-fingerprint <fingerprint> --yes

# 5. Run the node.
target/debug/sheed-node -C /tmp/node5 run
```

Node IDs are machine-appointed ULIDs. There is no `--id 5`; the node generates
its ID at `init` and keeps it across reinitialization.

See [`docs/node.md`](docs/node.md) for the node contract, certificate flow, and
current scope.

## What the engine guarantees

* Quotas are self-describing. The master has no product catalog and no price
  tag; `product_id` is reporting metadata only.
* Every quota has an arbitrary byte allowance (or unlimited data) and an
  absolute Unix expiry (or never expires). Selection is exactly
  `(priority, expires_at, activation_seq)`, with `0` as the highest priority
  and unlimited expiry sorting after finite expiry.
* Consumption happens only inside the quota's one daily window, in 15-minute
  slots, with a per-quota fixed UTC offset and no DST.
* A quota ends at its absolute expiry or quota exhaustion. There is no roaming pass,
  wallet, or monetary balance.
* Vouchers are offline-minted with a shared 512-bit key. `(provider_id,
  order_id)` is the replay key; `provider_id = 0` is the master/panel channel.
  A claim is atomic, idempotent for its owning subscription, and rejected for
  any other subscription.
* Multi-node deployments use soft snapshots plus near-exhaustion throttling.
  The master ledger never overcharges; partitioned nodes can overdraw only by a
  bounded amount.

## Layout

```text
src/
  lib.rs                    shared module surface
  bin/
    sheed-panel.rs          panel binary
    sheed-node.rs           node binary (incl. OpenVPN auth mode)

  muv.rs                    voucher envelope
  id.rs                     machine-appointed ULID ids
  api.rs                    shared action-manifest contract
  client.rs                 API client for CLI commands
  replica.rs                subscription-page replica protocol

  billing/                  billing core
    quota.rs                quota terms + legacy voucher v1 codec
    time.rs                 schedule/window arithmetic
    state.rs                subscription, selection, charging
    redemption.rs           claim, uniqueness, idempotent replay
    throttle.rs             near-exhaustion rate tiers
    node.rs                 per-node soft snapshot accounting

  control/                  node/master control protocol
    protocol.rs             versioned postcard messages
    frame.rs                length-prefixed tokio framing
    node.rs                 node session, meter sampling, throttling
    master.rs               master hub, ledger registry, snapshots
    runtime.rs              async node poll loop

  store/                    Postgres state and transactions
  transport/                mTLS and certificate helpers
  panel/                    panel service, HTTP API, and CLI
    actions/                action registry and handlers
    api/                    HTTP API and static web shell
    surface.rs              curated CLI/TUI/WebUI parity catalogs
    config.rs               sheed.toml and instance discovery
    init.rs                 layout, master key, optional certificates
    serve.rs                control actor + HTTP API lifecycle
    service.rs              systemd unit rendering
  node/                     data-plane node modules
    config.rs               sheed-node.toml and node-local paths
    init.rs                 node layout, token, certificate copies
    runtime.rs              mTLS control loop, pid, shutdown
    data_plane.rs           protocol config generation and application
    planner.rs              pure kernel policy and shaping plan derivation
    executor.rs             data-plane and kernel reconciliation
    openvpn_auth.rs         OpenVPN auth-user-pass-verify helper

web/                        SolidJS panel UI
migrations/                 Postgres migrations
tests/                      unit/integration/property/e2e-adjacent tests
docs/                       normative specifications and runbooks


## License

MIT. See [`LICENSE`](LICENSE).
