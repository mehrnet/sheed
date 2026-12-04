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
(`created`, `activated`, `credited`, `debited`) create user-scoped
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
- `SHEED_ALERT_LOW_BALANCE_CENTI` (0 disables the low-balance rule)

## Proxy and PII

- `SHEED_TRUST_PROXY_HEADERS=1` trusts `X-Forwarded-For` / `X-Real-IP`.
  Otherwise the direct peer address is used.
- `SHEED_TRUST_INBOUND_REQUEST_ID=1` honors client-supplied `X-Request-ID`.
  Otherwise IDs are server-generated.
- `SHEED_HASH_ACTOR_IP=1` stores `sha256:<hex>` instead of the raw address.
- Secret-shaped keys (`token`, `secret`, `password`) are redacted from action,
  job, and journal output.
