# Hardening and operations

This document covers the operational guardrails around the panel and nodes.
The goal is to make failures visible, bounded, and recoverable without
requiring a manual database edit.

## CI and local gates

- `.github/workflows/ci.yml` runs format, clippy, workspace tests, focused
  regressions, web typecheck/build, and the privileged kernel harness.
- `.github/workflows/security.yml` runs RustSec and production npm audits.
- `.github/workflows/staging-smoke.yml` runs real OpenVPN/AmneziaWG traffic on
  a self-hosted staging runner.
- `scripts/ci-local.sh` mirrors the core checks locally.
- `.githooks/pre-push` is optional. Install it with:

  ```bash
  scripts/install-hooks.sh
  ```

  Bypass one push with `SKIP_CI=1 git push ...`.

The repository is public, Actions run on GitHub-hosted runners, and `main` is
protected by required checks for all CI/security jobs. If a job fails before
any step runs, check the repository's Actions runner/billing settings first.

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
  --binary target/x86_64-unknown-linux-musl/release/sheed-node
```

The script backs up the binary/config, runs `check`, restarts the service,
verifies the process, and restores the previous binary on failure. If
`SHEED_PANEL_URL`, `SHEED_API_TOKEN`, and `SHEED_NODE_ID` are set, it also waits
for `policy_matches: true`.

## Panel deployment and backups

```bash
scripts/deploy-panel.sh \
  --host root@panel.example \
  --binary target/x86_64-unknown-linux-musl/release/sheed
```

The panel deploy requests `system.backup` through the running panel, backs up
the config/binary, restarts, and waits for `/readyz`. A failed readiness check
rolls the binary and config back.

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
- low balance (optional threshold)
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

It rejects duplicate route marks/package tokens, orphan assignments and users,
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
  CSP, Permissions-Policy, and HSTS when the edge reports HTTPS.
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
- Nginx access logs redact `/sub/<package>/<token>` to `/sub/[redacted]`.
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
- Package subscription URLs can be rotated with
  `subscriptions.rotate_package_token`; the old URL stops working immediately.
- Keep the node CA private key offline. The live panel has only the public CA
  certificate; `nodes.enroll` returns `unavailable` because the signing key is
  absent. Issue new node certificates on the offline host with
  `sheed node-cert --ca-key <offline-key>` and provision the token and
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

- Access logs redact `/sub/<package>/<token>` and are mode `0600`.
- The historical access log was world-readable before redaction. It was
  truncated and no other local copies were found. If that log was shipped to a
  logging service, object store, or backup, rotate the affected package tokens
  with `subscriptions.rotate_package_token`; existing subscription URLs then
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
