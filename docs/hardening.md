# Hardening and operations

This document covers the operational guardrails around the panel and nodes.
The goal is to make failures visible, bounded, and recoverable without
requiring a manual database edit.

## GitHub Actions tests, builds, and releases

Tests and release artifacts are built in GitHub Actions rather than on
developer hosts.

- `.github/workflows/ci.yml` runs format, clippy, all-target Postgres tests,
  focused regressions, migration upgrade/restore drills, browser E2E with axe,
  web typecheck/build, code-health, the privileged kernel harness, and real
  OpenVPN/AmneziaWG/strongSwan/accel-ppp config loads.
- `.github/workflows/security.yml` runs dependency policy, RustSec and
  production npm audits, secret scanning, and SBOM generation.
- `.github/workflows/release.yml` runs on `v*` tags and builds static musl
  binaries for `linux-amd64` and `linux-arm64`:
  - `sheed-panel-linux-amd64` / `sheed-panel-linux-arm64`
  - `sheed-node-linux-amd64` / `sheed-node-linux-arm64`
  - `SHA256SUMS-linux-amd64` / `SHA256SUMS-linux-arm64`

  The workflow uploads Actions artifacts and attaches the same files to the
  GitHub Release. `node-bundle.yml` remains the separate `node-v*` portable
  node bundle workflow.
- `.github/workflows/staging-smoke.yml` runs real tunnel traffic on a
  self-hosted staging runner when dispatched.
- `scripts/ci-local.sh` remains available as an optional local mirror, and
  optional pre-push hooks can be installed with `scripts/install-hooks.sh`.
  Bypass one push with `SKIP_CI=1 git push ...`.

`main` is protected by required checks for all CI/security jobs. If a job fails
before any step runs, check the repository's Actions runner/billing settings
first.

## Release and upgrade flow

1. Merge the change after the required GitHub Actions checks pass.
2. Create and push a version tag, for example `v0.1.0`. The `release` workflow
   builds the static binaries and publishes the GitHub Release assets.
3. On the deployment workstation, download and verify the release:

   ```bash
   gh release download v0.1.0 --repo mehrnet/sheed \
     --pattern 'sheed-*-linux-amd64' \
     --pattern 'SHA256SUMS-linux-amd64'
   sha256sum -c SHA256SUMS-linux-amd64
   ```

4. Take and verify a database backup through the running panel before changing
   binaries:

   ```bash
   curl -fsS "$PANEL_URL/api/v1/actions/system.backup" \
     -H "Authorization: Bearer $SHEED_API_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"label":"pre-upgrade-v0.1.0"}'
   ```

   Confirm the dump and `.manifest.json` exist in `SHEED_BACKUP_DIR` and that
   the reported size/SHA-256 match.
5. Upgrade the panel. Back up the systemd unit, instance config, and previous
   binary; install the release as `sheed-panel`; reload systemd; restart; wait
   for `/readyz`. Migrations run automatically at startup.
6. Upgrade the node. Stage the new binary and run preflight **before** stopping
   the service; back up the old binary; stop, install, start, and verify
   `state: running`. For replica nodes, upgrade panel and node during the same
   rollout because the replica snapshot/delta format changes together.
7. Run the post-upgrade checks below.

### Self-updates from the panel and node CLI

The Overview page shows the running panel version, checks the latest official
`mehrnet/sheed` GitHub release, and can run a background panel update job with
visible progress. The job downloads the platform asset
(`sheed-panel-linux-{amd64,arm64}`), verifies its SHA-256 checksum, validates
the binary with `--version`, stages it under the writable instance `updates/`
directory, and chain-execs it. On every later service start the original
`ExecStart` binary sees the persistent pending marker and chains into the same
verified staged binary, so panel updates do not need write access to
`/usr/local/bin`.

The **Mirror URL** setting is optional and only rewrites asset downloads; GitHub
release metadata remains authoritative. Set a base URL replacing
`https://github.com/mehrnet/sheed/releases/download` (the final path is
`<tag>/<asset>`), or use a template containing `{tag}`, `{version}`, and/or
`{asset}`. Both the binary and `SHA256SUMS-linux-{arch}` are fetched from the
configured source unless the release asset carries an official GitHub SHA-256
digest.

Nodes can be updated from the master Nodes page (dashboard action `nodes.update`)
only when the node is online and advertises the `+update1` control feature, or
locally on the node server with:

```bash
sheed-node -C /etc/sheed-node update --check
sheed-node -C /etc/sheed-node update --yes
# optional: --version v0.1.5 --mirror https://mirror.example/sheed/releases/download
```

The node CLI and dashboard path both verify the checksum, run the staged binary
`--version` and `-C <node> check` preflight, and atomically activate the staged
binary with rollback retry accounting. Nodes never accept update requests over
any public HTTP endpoint; dashboard updates are delivered only over the
authenticated node control session.

### Upgrading from the legacy `sheed` binary name

Through `v0.1.0` the panel binary was named `sheed`; from `v0.1.0` onward it is
`sheed-panel`.

Existing hosts may have:

```ini
ExecStart=/opt/sheed/bin/sheed -C /srv/sheed/panel serve
```

Install the new release as `/usr/local/bin/sheed-panel`, update the systemd
unit `ExecStart` to `/usr/local/bin/sheed-panel -C /srv/sheed/panel serve`, run
`systemctl daemon-reload`, and restart `sheed-panel`. Keep the old binary as a
rollback copy. The node binary name remains `sheed-node`.

### Upgrade compatibility notes

- Migrations `0048`–`0058` are applied by `sheed-panel` startup. `0058` adds
  node software-version reporting, cached update settings, and background
  panel/node update jobs.
- Migrations `0048`–`0056` add Access
  Groups/Provisioning Templates, move subscriptions to one Access Group and
  one public token, preserve old `/sub/{package_id}/{token}` paths as
  data-only aliases in `subscriptions.subscription_token`, drop package tables,
  add `voucher_products`, add a stable `redemptions.id` history cursor,
  enforce unique non-empty listener subnets per node, add the shared
  `voucher_rate_limits` table, move `redemptions` to a SHA-256 `token_hash`
  with legacy raw-token compatibility, persist node capability reports, record
  assignment provenance, add a durable webhook `notification_outbox`, and
  enforce assignment/notification/redemption ownership with foreign keys.
- Because `0050_remove_packages.sql` is destructive, rolling back to a pre-`v0.1.0`
  binary after migration requires restoring the pre-upgrade backup.
- Voucher redemption requires `(provider_id, product_id)` mappings to Access
  Groups via `vouchers.products.set`; unmapped or mismatched voucher products
  are rejected. Administrators keep the `vouchers.write` diagnostic action;
  end users can redeem at `POST /api/v1/vouchers/redeem`, bootstrapping without
  authentication or topping up with `Authorization: Bearer <subscription
  token>`. Public voucher failures share one uniform anti-enumeration envelope,
  successful public audits use the dedicated token-free `voucher` journal
  source, and public idempotency keys are scoped and hashed separately from
  admin keys.
- Shared DB-backed voucher rate limiting reserves attempts atomically before
  execution (row locks in hashed-key order) both in-process and across panel
  processes, including concurrent bursts. `redemptions` stores only SHA-256
  `token_hash` for new claims; legacy raw rows are backfilled and cleared at
  startup and can be explicitly migrated with
  `sheed-panel -C <instance> backfill-redemptions [--json]`, which reports the
  count. Token-free redemption history remains available through
  `vouchers.redemptions.list` scoped for own-data admins. Live subscription
  state and voucher state remain panel-only; replica nodes use the versioned
  `+replica2` panel-only contract (`live_data`, `profiles`, and
  `voucher_state` all false).
- Provisioning and inbound import lock Access Group/inbound rows in one order
  before replacing users or generating credentials; node inbound/outbound
  capacity is enforced inside store transactions, and direct/batch assignment
  validates node existence, revocation, and subscription existence under row
  locks. Destructive store deletes (inbound/outbound/access group/template)
  run in one row-locked transaction and notify affected subscription nodes.
- Listener-group allocation and node policy generation share one node-locked
  repeatable-read transaction with a unique per-node non-empty subnet index.
  Policy generations are durable and content-versioned in
  `node_policy_versions`: they only change when policy content changes and
  never decrease when an inbound/outbound row is deleted. Snapshot and policy
  dispatch are revision-coupled per node, and every control tick reconciles
  connected sessions against durable assignment versions, policy checksums,
  and node credentials/revocation so missed `LISTEN/NOTIFY` events self-heal.
  Node handshake/replay uses one snapshot, rechecks credentials after
  registration, and validates report/heartbeat sessions without relying on
  notifications. Grouped WireGuard/OpenVPN source marks use the same remapped
  group addresses that the node renders into configs. Disabled OpenVPN,
  Hysteria2, L2TP, and IKEv2 inbounds stop instead of serving stale users.
- Replica revisions are allocated through one locked counter in
  `replica_revision_state`, so revision order matches commit order and a
  late-committing change cannot be skipped by a reader. Access Group metadata
  edits trigger a replica resync because group names/descriptions are part of
  the projection. Inbound/outbound node-link changes prune listener groups for
  removed nodes, group allocation rejects unassigned pairs, and inbound
  deletes remove inbound-specific routes and notify affected subscriptions.
  Re-importing an inbound preserves `provisioned_by` provenance. Failed
  expected assignment jobs are marked failed instead of poisoning the job
  queue.
- Node-side apply validates incoming policy settings and credentials for
  control characters, type/range constraints, and embedded OpenVPN TLS/PEM
  material in addition to panel import validation; invalid legacy rows fail
  closed without rendering unsafe configuration. WireGuard/AmneziaWG/OpenVPN
  generated-profile fields and response header titles reject control
  characters and config/PEM injection; public URL paths reject decoded
  control/query/fragment separators, traversal segments, and unbracketed IPv6
  authorities, and subscription tokens reject backslashes. OpenVPN/AmneziaWG
  profile/link rendering mirrors uppercase obfuscation aliases, preshared keys,
  keepalives, server certificate verification names, and the server's default
  `auth SHA256`; empty passwords and malformed OpenVPN mode/boolean/server
  values are rejected on import.
- Template rendering is bounded while writing rather than after allocation,
  subscription audit paths redact `/sub/<token>`, TOTP enrollment URLs are
  percent-encoded and their `otpauth_url` is redacted from journals, protocol
  ingest sequences cannot overflow or exceed storage bounds, and empty metric
  boot ids are rejected.
- Replica snapshot encoding and decoding enforce compressed, decompressed,
  record-count, and projection-count budgets; clone/direct-send snapshot data
  reads subscription and assignment targets from one repeatable-read snapshot.
- Remaining multi-query admin reads (`subscriptions.get`,
  `subscriptions.channels`, `subscriptions.list`, `inbounds.list/get`,
  `access_groups.list`, `routing.graph`, and assignment/route validation) use
  repeatable-read snapshots or transactional validation.
- Subscription observations are bounded and restart-safe: quota usage windows
  update in the report transaction, source-IP windows use node SQLite outboxes
  with idempotent acknowledged uploads, and both Postgres tables are pruned by
  the retention job. Evidence is presented as direct observations only.
- Non-empty deployments should verify a preserved legacy subscription URL after
  upgrade. Empty installations still apply the schema changes normally.

### Post-upgrade checks

- Both `systemctl is-active sheed-panel sheed-node` report `active`.
- `GET /readyz` returns `ready`.
- `_sqlx_migrations` has successful rows through `0057`; `packages` and
  `subscription_inbounds` are gone; `access_groups`, `provisioning_templates`,
  `voucher_products`, `redemptions.id`, `redemptions.token_hash`,
  `voucher_rate_limits`, `inbound_listener_groups_address`,
  `node_policy_versions`, `replica_revision_state`, `nodes.capabilities`,
  `assignments.provisioned_by`, `notification_outbox`,
  `subscription_usage_windows`, and `subscription_ip_windows` exist, and legacy
  `redemptions.token` rows are `NULL`.
- `scripts/check-db-invariants.sh` passes against the upgraded database.
- The panel manifest contains `access_groups.*`, `provisioning_templates.*`,
  `subscriptions.apply_template`, `subscriptions.rotate_token`,
  `subscriptions.set_access_group`, `vouchers.products.*`,
  `vouchers.redemptions.list`, and `vouchers.redeem`, does not contain the
  removed package actions, and `/api/v1/docs` advertises
  `POST /api/v1/vouchers/redeem`.
- `nodes.list` shows every node online with `policy_matches: true` and no
  `last_error`; `sheed-node -C <config> status` reports `state: running` with no
  executor error.
- Installed binary SHA-256 values match the downloaded GitHub Release checksums.

## Node preflight and deployment

Run the new binary against the existing configuration **before** stopping the
old service:

```bash
sheed-node -C /srv/sheed/node check
sheed-node -C /srv/sheed/node check --json
```

`check` verifies the config schema, token/key permissions, certificates, tool
binaries, directories, last-good state, executor status, and kernel access. It
does not change the data plane.

Deploy a node safely:

```bash
scripts/deploy-node.sh \
  --host root@node.example \
  --binary ./sheed-node-linux-amd64
```

The script backs up the binary/config, runs `check`, restarts the service,
verifies the process, and restores the previous binary on failure. If
`SHEED_PANEL_URL`, `SHEED_API_TOKEN`, and `SHEED_NODE_ID` are set, it also waits
for `policy_matches: true`.

## Panel deployment and backups

```bash
scripts/deploy-panel.sh \
  --host root@panel.example \
  --binary ./sheed-panel-linux-amd64
```

The panel deploy requests `system.backup` through the running panel, backs up
the config/binary, restarts, and waits for `/readyz`. A failed readiness check
rolls the binary and config back. The script installs to
`/usr/local/bin/sheed-panel`; legacy `/opt/sheed/bin/sheed` hosts must update
the unit path as described in the upgrade flow above.

Scheduled backups are controlled by:

| Variable | Default | Meaning |
|---|---|---|
| `SHEED_BACKUP_INTERVAL_SECS` | `86400` | Backup interval; `0` disables the scheduler |
| `SHEED_BACKUP_DIR` | `backups` | Output directory |
| `SHEED_BACKUP_RETENTION_DAYS` | `7` | Delete older `sheed-<timestamp>.dump` files |

Each backup is written with `pg_dump --format=custom`, verified with
`pg_restore --list`, and serialized across panel processes with a PostgreSQL
advisory lock. Restore with:

```bash
scripts/restore-backup.sh --backup /path/sheed-....dump \
  --database postgres://.../sheed_lab --yes
```

Restore into a staging database first. Keep encrypted offsite copies and test a
restore on a schedule.

## Alerts

The alert evaluator runs every `SHEED_ALERT_INTERVAL_SECS` (default 30) and
records firings in the unified journal. Current rules include:

- authentication failures and rate limiting
- failed/stuck jobs
- offline nodes
- node policy mismatch
- node apply errors
- excessive blackholed routes
- core with active sessions not running
- elevated core authentication failures
- expiring certificates
- stale backups
- elevated proxy connect errors

Useful settings:

```bash
SHEED_ALERT_BLACKHOLED_ROUTES=50
SHEED_ALERT_PROXY_ERRORS=100
SHEED_ALERT_PROXY_WINDOW_SECS=300
SHEED_ALERT_CORE_AUTH_FAILURES=100
SHEED_ALERT_CERT_DAYS=30
SHEED_ALERT_CERT_INTERVAL_SECS=3600
SHEED_ALERT_BACKUP_MAX_AGE_SECS=172800
SHEED_ALERT_REQUIRE_BACKUP=1
SHEED_ALERT_WEBHOOK=https://...
SHEED_ACTION_CONCURRENCY=64
```

Certificate expiry checks use `openssl x509 -checkend` over `.crt` files below
the panel `certs/` directory. If `openssl` is unavailable the rule is skipped.

## Staging traffic smoke test

`scripts/staging-smoke.py` creates an isolated network namespace, downloads the
OpenVPN and AmneziaWG profiles for one subscription/node, sends real HTTP
traffic through both tunnels, and verifies that quota decreases.

```bash
sudo -E python3 scripts/staging-smoke.py \
  --panel-url https://panel.example \
  --token "$SHEED_API_TOKEN" \
  --subscription-id 23 \
  --node-id 01... \
  --protocols openvpn,amneziawg \
  --openvpn /opt/sheed-node/bin/openvpn \
  --awg-quick /opt/sheed-node/bin/awg-quick
```

Use a dedicated staging subscription. It consumes a few KiB of quota per run.

## Recovery checks

`scripts/chaos-recovery.sh` restarts nodes/panels or kills a supervised core and
waits for the panel to report a matching policy:

```bash
scripts/chaos-recovery.sh --host root@node --node-id 01... --restart-node
scripts/chaos-recovery.sh --host root@node --node-id 01... --kill-core openvpn
scripts/chaos-recovery.sh --host root@panel --node-id 01... --restart-panel
```

The script needs a panel token file and panel URL. It does not modify the
database.

## Database invariants

Before a release or after a restore:

```bash
DATABASE_URL=postgres://... scripts/check-db-invariants.sh
```

It rejects duplicate route marks and subscription tokens, orphan assignments and users,
duplicate listener ports, unassigned listener outbounds, short public tokens,
and routes without an outbound.

Apply migrations only after a successful backup. `deploy-panel.sh` takes one
automatically. Migrations are transactional per file through `sqlx`; a failure
leaves the panel unready, and the deploy script restores the previous binary.

## Authentication and transport

- Login is rate-limited per source IP and per username:
  `SHEED_LOGIN_MAX_ATTEMPTS` (10), `SHEED_LOGIN_WINDOW_SECS` (300),
  `SHEED_LOGIN_BLOCK_SECS` (900).
- The panel sends `X-Content-Type-Options`, `X-Frame-Options`, Referrer-Policy,
  CSP, Permissions-Policy, and HSTS only when the trusted-proxy flag is enabled
  and the edge reports `X-Forwarded-Proto: https`. Public subscription requests
  are rate-limited in-process and acquire a bounded render slot before DB reads.
- The panel API refuses a non-loopback listener unless
  `SHEED_ALLOW_PUBLIC_API=1` is set deliberately. Keep the API on loopback and
  terminate TLS at the edge.
- Node control is loopback on the panel; remote nodes reach it through an mTLS
  passthrough frontend. Restrict that frontend to known node IPs. The live
  HAProxy uses:

  ```haproxy
  frontend panel_control
      bind <panel-public-ip>:54331
      mode tcp
      acl sheed_node src <fi-node-ip>
      tcp-request connection reject if !sheed_node
      default_backend panel_control
  ```

  The panel still verifies the client certificate fingerprint and token; the
  ACL is defense in depth, not authentication.
- Nginx access logs redact `/sub/<token>` to `/sub/[redacted]`.
  Access logs are mode `0600` and rotated by `packaging/panel/logrotate`.
- The panel systemd unit runs as the unprivileged `sheed-panel` account.
- JSON/action bodies are capped at 2 MiB and concurrent actions are capped by
  `SHEED_ACTION_CONCURRENCY` (64 by default).
- API keys can be listed, re-scoped, revoked, or deleted with `api_keys.*`.
  New keys expire after 90 days by default (`expires_in_days`, 0–365; 0 means
  no expiry), and browser login sessions expire after 30 days. Existing rows
  without an expiry are backfilled from `created_at` by migration `0037`.
- Owners can enroll TOTP with `account.mfa.enroll`, confirm it with
  `account.mfa.enable`, and turn it off with `account.mfa.disable`. Once enabled,
  password logins require a six-digit code; replayed steps are rejected. Keep a
  recovery session or API token before enrolling, and do not enable MFA until
  the authenticator has imported the secret.
- The login limiter is still per process. Multiple panel processes need a shared
  limiter (for example Redis or the database) before horizontal scaling.
- Subscription URLs can be rotated with `subscriptions.rotate_token`; the old
  URL stops working immediately.
- Keep the node CA private key offline. The live panel has only the public CA
  certificate; `nodes.enroll` returns `unavailable` because the signing key is
  absent. Issue new node certificates on the offline host with
  `sheed-panel node-cert --ca-key <offline-key>` and provision the token and
  fingerprint with `nodes.provision`. Node tokens and keys are mode `0600`.
  The panel still accepts `SHEED_NODE_CA_KEY` for deployments that choose to
  keep the key on the panel.

## Backup and monitoring

- Run backups from the external `sheed-backup.timer`, not an in-process
  scheduler. Set `SHEED_BACKUP_GPG_RECIPIENT` to encrypt dumps with a public key
  and `SHEED_BACKUP_UPLOAD_CMD` to copy the finished file off-host. The panel
  reads the same `backup.env`, so manual `system.backup` actions also encrypt
  and upload.
- `scripts/upload-backup-offsite.sh` uploads over SFTP to a restricted
  `internal-sftp` account. Keep the GPG private key on a different host from
  the panel; the panel only needs the public key.
- Run a restore drill after changing the backup path. The 2026-12-01 drill
  restored an encrypted dump into a scratch database and verified row counts.
- PostgreSQL archives WAL to `<instance>/wal-archive` with a one-hour timeout,
  `sheed-prune-wal.timer` keeps 21 days, and `sheed-pg-basebackup.timer` writes
  a weekly base backup. See [`pitr.md`](pitr.md); both directories must be
  shipped off-host.
- `scripts/health-check.sh` checks the panel, nodes, backup age, certificate
  expiry, and disk. Run it from the panel and alert through
  `SHEED_HEALTH_WEBHOOK`.
- `scripts/external-health-check.sh` is the off-box probe. Run it on an
  independent host and point `SHEED_HEALTH_WEBHOOK` at a real paging service;
  the local timer cannot detect a panel-host outage by itself.
- `sheed-certbot-renew.timer` renews certificates daily and reloads nginx after
  a successful renewal. Nginx allows TLS 1.2/1.3 with ECDHE AEAD ciphers only.
  Let's Encrypt certificates no longer carry OCSP responder URLs, so OCSP
  stapling is intentionally disabled rather than left as a no-op warning.

## Log and token exposure

- Access logs redact `/sub/<token>` and are mode `0600`.
- The historical access log was world-readable before redaction. It was
  truncated and no other local copies were found. If that log was shipped to a
  logging service, object store, or backup, rotate the affected subscription
  tokens with `subscriptions.rotate_token`; existing subscription URLs then
  stop working immediately, so rotation is a deliberate user-visible action.

## Dependency policy

- `cargo deny check` enforces advisory, license, source, and duplicate-version
  policy from `deny.toml`. The two ignored advisories are documented there.
- `cargo machete` rejects unused dependencies.

## Process and log limits

- `packaging/panel/systemd/sheed-panel.service.in` is a hardened unit template.
- `packaging/node/systemd/sheed-node.service.in` uses `NoNewPrivileges`, a
  restricted capability set (`CAP_NET_ADMIN`, `CAP_NET_RAW`,
  `CAP_NET_BIND_SERVICE`), `ProtectSystem=strict`, a private `/tmp`, and
  memory/task ceilings (`MemoryMax=1536M`, `TasksMax=4096`).
- The node still starts as UID 0 because the vendored `wg-quick`/`awg-quick`
  scripts re-exec themselves through `sudo` unless the caller is root. The
  capability bounding set removes every capability except the three networking
  capabilities above, so the process cannot change ownership, load modules,
  write kernel tunables, or escape the read-only filesystem. Do not run it as a
  non-root account until direct netlink WireGuard apply replaces `*-quick`.
- Install `conntrack` on every node. The node uses it to clear stale flows when
  a route target changes; missing `conntrack` is a preflight warning.
- A zero throttle rate is a hard `tc` drop filter, not "unshaped". When the
  node's local estimate reaches zero it also removes the subscription from
  protocol auth maps and terminates its sessions, without waiting for the next
  master policy.
- `packaging/node/logrotate/sheed-node` rotates core/OpenVPN logs at 100 MB,
  and `sheed-node-logrotate.timer` checks every five minutes. Shadowsocks runs
  at `error` level because its UDP warning loop can write hundreds of megabytes
  per minute.
- `packaging/panel/nginx/sheed-panel.conf` enables gzip at the edge. The panel
  serves plain JS/CSS so committed assets stay byte-reproducible across Node
  versions.
- Monitor disk usage for `/srv/sheed/node/state`, `/srv/sheed/node/logs`, and
  the SQLite metrics database.

## Residual risks

These are intentionally visible rather than silently accepted:

- PITR has WAL archiving and weekly base backups, but no streaming standby or
  automatic failover. A panel-host loss still needs a manual restore on another
  host. The WAL archive and base backups are local; only the encrypted logical
  dumps are uploaded off-host automatically.
- The off-box probe records failures locally until `SHEED_HEALTH_WEBHOOK` points
  at a real paging service. A monitor host outage is not detected by the probe
  itself.
- The node starts as UID 0 with a three-capability bounding set because
  `wg-quick`/`awg-quick` require root. Direct netlink WireGuard apply is the
  prerequisite for an unprivileged node account.
- Login rate limiting is per panel process. Add a shared limiter before running
  more than one panel process.
- The staging smoke workflow still needs a self-hosted runner and a dedicated
  staging subscription. Production deploys do not yet require a canary gate.
