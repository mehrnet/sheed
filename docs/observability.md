# Observability

## Prometheus

`GET /metrics` exposes process and database gauges/counters:

- `sheed_up`, `sheed_uptime_seconds`
- `sheed_actions_total{outcome=...}`
- `sheed_action_duration_ms_{bucket,sum,count}{action=...}`
- `sheed_auth_failures_total`, `sheed_logins_total`
- `sheed_request_duration_ms_{sum,count}`
- `sheed_journal_entries{source=...}`, `sheed_journal_errors`
- `sheed_jobs{status=...}`, `sheed_job_queue_oldest_age_seconds`
- `sheed_nodes_online`, `sheed_nodes_offline`

Set `SHEED_METRICS_TOKEN` to require `Authorization: Bearer <token>`.

```yaml
scrape_configs:
  - job_name: sheed
    metrics_path: /metrics
    authorization:
      credentials: replace-me
    static_configs:
      - targets: ["127.0.0.1:54330"]
```

A minimal Grafana dashboard can use:

- `rate(sheed_actions_total{outcome="failed"}[5m])`
- `histogram_quantile(0.95, sum(rate(sheed_action_duration_ms_bucket[5m])) by (le, action))`
- `sheed_job_queue_oldest_age_seconds`
- `sheed_nodes_offline`
- `sheed_journal_errors`

## OpenTelemetry

Set `SHEED_OTLP_ENDPOINT` (for example `http://127.0.0.1:4318`) to export one
OTLP/HTTP JSON span per action to `/v1/traces`. Each span carries action, actor,
client type, request ID, status, duration, and error code.

## External journal sinks

All sinks persist their cursor in `journal_sink_state`, so restarts do not
replay the whole journal. Set `SHEED_JOURNAL_SINK_FROM_START=1` to start at id 0.

| Sink | Environment | Transport |
|---|---|---|
| Webhook | `SHEED_JOURNAL_WEBHOOK` | POST JSON array of entries |
| Syslog | `SHEED_SYSLOG_ADDR` | UDP, one JSON payload per line |
| S3/object storage | `SHEED_JOURNAL_S3_PRESIGNED_URL` | PUT JSONL to a presigned URL |

Polling interval: `SHEED_JOURNAL_SINK_INTERVAL_SECS` (default 5).

For S3 Object Lock/WORM, generate a presigned PUT URL per batch from your
storage gateway or use the webhook sink behind a small shipper.

## Retention

- `SHEED_JOURNAL_RETENTION_DAYS` (default 30; `0` disables time pruning)
- `SHEED_JOURNAL_MAX_ROWS` (default 0, unlimited)
- `SHEED_JOURNAL_SOURCE_RETENTION` — JSON map, for example
  `{"node":7,"schedule":14}`
- `SHEED_JOURNAL_RETENTION_DAYS` also prunes `request_contexts`,
  `control_requests`, and `idempotency_keys`.

Pruned rows move to `journal_archive`. Use `journal.archive` / the Logs
**Archive** scope to browse them.

## Checkpoints

Set `SHEED_JOURNAL_CHECKPOINT_KEY` to sign chain heads with HMAC-SHA256.
`SHEED_JOURNAL_CHECKPOINT_INTERVAL_SECS` (default 3600) controls the background
checkpoint. Set `SHEED_CHECKPOINT_WEBHOOK` to ship checkpoints to external WORM
storage.

## Notifications

Alerts are notifications. Every alert firing fans out one notification per
enabled panel admin, and each admin has independent read/ack state in
`notification_recipients`. A new condition fires immediately; while it stays
active the rule reminds at most once per reminder window. Acknowledging an
alert notification also acknowledges the shared alert rule, so reminders stop
until the condition clears; a later recurrence fires again. User events
(`created`, `activated`, `quota_activated`, `devices_set`) create user-scoped
notifications. Firings still land in the unified journal under the `alert`
source.

The bell in the app header shows the current user's last 100 notifications with
a fixed header/footer. **View all** opens a modal with scope, severity, kind,
and unread filters plus cursor pagination. Notifications whose `source` is
`journal` expose **View log**, which opens the matching journal entry.

### Notification hooks

`notifications.hook.create` registers an outbound webhook with scope
(`panel`, `subscription`, or `all`) and an optional `kind` filter. Matching
payloads are POSTed as JSON. When a `secret` is set the body is signed with
`X-Sheed-Signature: sha256=<hex>` (HMAC-SHA256). Hooks are managed from the
Notifications modal (**Hooks**) or the API.

- `SHEED_ALERT_INTERVAL_SECS` (default 30)
- `SHEED_ALERT_REMINDER_SECS` (default 3600; minimum 60)
- `SHEED_ALERT_WEBHOOK`

## Proxy and PII

- `SHEED_TRUST_PROXY_HEADERS=1` trusts `X-Forwarded-For` / `X-Real-IP` and
  `X-Forwarded-Proto` (including HSTS emission).
  Otherwise the direct peer address is used.
- `SHEED_TRUST_INBOUND_REQUEST_ID=1` honors client-supplied `X-Request-ID`.
  Otherwise IDs are server-generated.
- `SHEED_HASH_ACTOR_IP=1` stores `sha256:<hex>` instead of the raw address.
- Secret-shaped keys (`token`, `secret`, `password`) are redacted from action,
  job, and journal output.

---

## Subscription usage and source-IP evidence

Status: **implemented** in `src/store/observations.rs`,
`src/node/observations.rs`, `src/panel/observations.rs`, the public subscription
page, and the management user modal.

The panel records bounded, restart-safe observations for each subscription:

* **quota usage windows** — `(started_at, ended_at, bytes)`;
* **source-IP access windows** — `(protocol, ip, started_at, ended_at, bytes)`.

The data is evidence only. There is no automatic penalty, freeze, or limit in
this phase, and the panel does not pair subscription fetches to inbound
sessions or infer device identity.

---

### 1. Data model

#### 1.1 Quota usage windows

`subscription_usage_windows` is keyed by `(subscription_id, started_at)` and
stores `ended_at` and `bytes`. Windows are fixed one-hour buckets:

* `started_at` is the hour bucket start;
* `ended_at` is the latest applied report time in that bucket;
* `bytes` is the sum of billable usage applied to the subscription in that
  bucket.

The row is updated in the same Postgres transaction as `apply_reports` and the
billing ledger, so a panel crash cannot lose or double-apply a usage window
relative to the quota state.

#### 1.2 Source-IP access windows

`subscription_ip_windows` is keyed by
`(node_id, subscription_id, protocol, ip, started_at)` and stores `ended_at`
and `bytes`. Addresses use Postgres `INET`, which stores IPv4 in 4 bytes and
IPv6 in 16 bytes without allocating a JSON or text row per observation.

Node uploads use compact IPv4/IPv6 bytes on the control protocol. The upsert
is retried with the same natural key and absolute window values, so duplicate
or replayed batches are idempotent. `ended_at` only moves forward; `bytes`
replaces the node's current aggregate for that window.

#### 1.3 Node durability

Each node keeps a local SQLite outbox at `state/observations.db`:

* active windows are merged per `(subscription, protocol, ip)`;
* a gap of more than 120 seconds or a window longer than one hour starts a new
  window;
* windows are flushed into SQLite at a bounded interval;
* rows stay dirty until the panel acknowledges their upload batch;
* a reconnect clears only in-flight state, so unacknowledged rows replay after
  a control-plane or node restart;
* the local buffer is bounded by a 14-day age limit, a 50,000 clean-row cap,
  and a 100,000 total-row cap.

The panel acknowledges an observation batch only after it is durably enqueued
in `node_ingest`. The existing ingest worker then applies the batch to
`subscription_ip_windows` in bounded transactions. `node_ingest` retains
processed staging rows for one day before pruning them.

---

### 2. Scale and retention

The design targets thousands of daily subscriptions on a 1 vCPU / 1 GB master:

* hourly usage bucketing produces at most one row per active subscription per
  hour, not one row per node report;
* IP windows are merged per natural key and queried with a bounded limit;
* `subscription_ip_windows` has an index on `(subscription_id, ended_at DESC)`;
* reads on the public page and management modal fetch at most 168 usage
  windows and 100 IP windows, within one repeatable-read snapshot;
* node observation uploads are appended to the existing bounded ingest queue,
  so a reconnect storm cannot block control traffic;
* the panel prunes both observation tables hourly using
  `SHEED_OBSERVATION_RETENTION_DAYS` (default `30`, must be positive).

The retention window is shown in the evidence payload and both UIs so users and
administrators can see how far back observations are retained.

---

### 3. Honest evidence and protocol coverage

Evidence is labelled as observation, not identity:

* quota usage windows are direct aggregates of node usage reports;
* source-IP windows are direct observations where a protocol core exposes a
  client address;
* the panel performs no fetch-IP to inbound-session pairing and does not claim
  that an IP, session, or config belongs to a particular person or device;
* protocols without source-address reporting do not fabricate IP rows.

Current direct emitters:

| Protocol | Source-IP observation | Byte attribution | Caveat |
|---|---|---|---|
| Native SOCKS5 / HTTP / mixed proxy | Accepted peer address and session start/end | Per session bytes | Exact for the listener connection. |
| OpenVPN | `Real Address` from the OpenVPN status file | Per-subscription status delta | Reflects the address seen by the VPN listener. |
| WireGuard / AmneziaWG | Peer endpoint from `wg show dump` / `awg show dump` | Peer counter delta | WireGuard stores only the latest endpoint per peer; multiple devices using one key overwrite each other. |
| Hysteria 2 | `addr` from the HTTP auth callback | Stats API delta attributed to the most recent recently seen IP | Behind a CDN/proxy the callback address is the proxy. |
| Shadowsocks / Trojan / L2TP / IKEv2 | Not currently emitted | Existing usage metering only | No source-IP window is shown until a core exposes it. |

NAT, CGNAT, IPv6 privacy addresses, roaming, and reverse proxies/CDNs all
affect what a node can see. Short connection tests or config probing produce
short windows; no penalty is derived from them today.

---

### 4. Subscription model and protocol caveats

Subscriptions follow **Model A: one subscription per user/device**:

* one subscription is one billing, quota, access-group, and route identity;
* each physical device or separate person should obtain its own subscription;
* sharing one fetched configuration between multiple users or devices is
  unsupported and not recommended.

Protocol consequences:

* **WireGuard / AmneziaWG:** a config contains one keypair and one tunnel
  address. Two devices using the same config present the same public key and
  race over the single server peer endpoint; the latest endpoint wins.
* **OpenVPN:** a config uses one username/certificate identity and the current
  generator assigns one fixed CCD tunnel address per subscription. Copying the
  config does not provide independent concurrent sessions, and the fixed
  address is part of the node routing design.
* **Proxies/Hysteria 2:** separate subscriptions get separate credentials.
  Shared configs share the same credentials and quota.

There is no client-header-based identity or enforcement. If an operator later
introduces policies, they must be based on sustained direct observations and
configurable grace windows so short probing/testing does not trigger
penalties.

---

### 5. Exposure

The public subscription JSON (`GET /sub/{token}?format=json`) and custom page
templates expose an `observations` object:

```json
{
  "generated_at": 1800003600,
  "retention_days": 30,
  "quota_usage_windows": [
    { "started_at": 1800000000, "ended_at": 1800003600, "bytes": 123456 }
  ],
  "ip_access_windows": [
    {
      "protocol": "wireguard",
      "ip": "198.51.100.10",
      "version": 4,
      "started_at": 1800000000,
      "ended_at": 1800000600,
      "bytes": 65536
    }
  ],
  "notes": {
    "quota_usage": "Directly aggregated from node usage reports in fixed one-hour windows.",
    "ip_access": "Directly reported source-IP windows from node cores that expose client addresses. Protocols without source-address reporting, shared NATs, and CDN/proxy fronting affect coverage.",
    "pairing": "No fetch-IP to inbound-session pairing or identity inference is performed."
  }
}
```

`subscriptions.get` returns the same shape in its `observations` field, with
`node_id` added to each IP access window for administrators. The built-in
public page renders both window types, and the management user modal shows the
same evidence plus the count of distinct observed source IPs.
