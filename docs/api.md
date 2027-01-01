# Action-manifest API, CLI, and web shell

<!-- api-contract: 3a4a155aad4acee8941463b66ac1c28bcde1cda6236f5f98486bb5d26ca51c02 -->

The hash above pins this document to the content-addressed contract in
[`api-contract.json`](api-contract.json). The contract covers actions, fields,
permission scopes, and documented endpoints. When it changes, review this
document and refresh both the snapshot and pin with
`UPDATE_API_CONTRACT=1 cargo test --test panel_api_contract`.

Status: **implemented** in `src/api.rs`, `src/panel/api`, and
`src/panel/actions.rs`.

The master exposes one capability contract. The CLI (`sheed-panel`) and the web
shell do **not** hardcode menus, forms, buttons, choices, permission checks, or
confirmation dialogs. They fetch `/api/v1/manifest` and render and execute
whatever the authenticated principal is allowed to see. Adding an action to
`src/panel/actions.rs` exposes it in both interfaces at once.

This API belongs to **panels only**. `sheed-node` has no HTTP API, no login, and
no action manifest; see [`node.md`](node.md).

### Ownership and attribution

The panel owns every piece of state: nodes, inbounds, outbounds, user
templates, access groups, subscriptions, quotas, routes, credentials, and certificates. There is no
out-of-band configuration that an outside party manages — every change goes
through a panel action, which validates it against current access.

Actions are **attributed**, not owned. The journal records the authenticated
principal (owner or scoped admin), client IP, user agent, request id, and outcome
for every action, so an audit can answer "who did this" without implying that
the actor owns the record. The same rule applies to generated material: the
panel issues it, and the journal records which action caused the issuance.

---

## 1. Listeners

| Listener | Default | Purpose |
|---|---|---|
| HTTP API + web shell | `127.0.0.1:54330` | `/api/v1/*`, `/`, `/healthz`, `/readyz`. Put nginx/haproxy HTTPS in front. |
| Node control | `127.0.0.1:54331` | Raw mTLS-framed control protocol. Raw TLS passthrough only. |

The API listener is plain HTTP on loopback. The public edge terminates HTTPS and
must **not** expose `54331` to browsers. See [`lifecycle.md`](lifecycle.md) and
[`security.md`](security.md).

The API is stateless with respect to billing. Handlers read and write Postgres
directly; `LISTEN/NOTIFY` delivers mutations to connected nodes, so blue and
green masters converge without an RPC hop. Readiness still requires
`LifecycleState::Serving` and a reachable database.

---

## 2. Authentication

### 2.1 Owner creation (CLI only)

```http
GET /api/v1/setup
```

```json
{ "needs_setup": true }
```

`GET` is the only method on this route. `POST /api/v1/setup` returns
`405 Method Not Allowed`.

Owner creation is deliberately **not an HTTP endpoint**. Run it on the panel
host, where the CLI can reach the instance database and configuration:

```bash
sheed-panel -C /srv/sheed/panel setup --username root
```

The CLI connects directly to the instance Postgres database, creates the only
owner, creates a CLI bearer token, and writes it to
`<instance>/secrets/api.token` with mode `0600`.

This avoids a remote setup race: if the panel is proxied publicly, an exposed
setup endpoint would let an attacker create the first owner. Creating the owner
requires local access to the instance directory and database credentials.
`panel_users` still has a partial unique index on `role = 'owner'`, so even
concurrent local setup attempts cannot create two owners.

Passwords are hashed with Argon2. Usernames are trimmed and must be 3–64
characters; passwords must be 8–256 characters.

### 2.2 Login

```http
POST /api/v1/auth/login
Content-Type: application/json

{ "username": "root", "password": "correct horse battery staple" }
```

Returns the same shape as setup. Every login creates a new bearer token. The
raw token is shown once; the database stores only `SHA-256(token)`.

### 2.3 Bearer tokens

```http
Authorization: Bearer <token>
```

`GET /api/v1/me` returns the current principal. Missing, revoked, unknown, or
disabled-user tokens return `401`.

API keys are managed through the `api_keys.*` actions. Each key belongs to one
admin or the owner, can inherit that account's current permissions, and may be
restricted to a smaller scope set. The raw key is shown once; only its hash is
stored.

---

## 3. Manifest

```http
GET /api/v1/manifest
Authorization: Bearer <token>
```

The response is filtered to the caller's permissions.

```json
{
  "version": 1,
  "generated_at": 1793932800,
  "principal": {
    "user_id": 1,
    "username": "root",
    "role": "owner",
    "permissions": ["*"]
  },
  "navigation": [
    {
      "id": "subscriptions",
      "label": "Users",
      "icon": "users",
      "order": 10,
      "actions": ["subscriptions.list", "subscriptions.get"]
    }
  ],
  "actions": [
    {
      "id": "subscriptions.get",
      "title": "Inspect user",
      "description": "Return the exact persisted billing snapshot and a summary.",
      "category": "subscriptions",
      "method": "POST",
      "path": "/api/v1/actions/subscriptions.get",
      "permissions": ["subscriptions.read"],
      "fields": [
        {
          "name": "subscription_id",
          "label": "User ID",
          "description": "",
          "type": "integer",
          "required": true,
          "default": null,
          "choices": [],
          "min": 0,
          "max": null,
          "placeholder": null,
          "advanced": false
        }
      ],
      "confirm": null,
      "danger": "normal",
      "result": "JSON object",
      "safe": true,
      "previewable": false
    }
  ]
}
```

Field types: `string`, `text`, `secret`, `integer`, `boolean`, `select`, `json`.
Danger levels: `normal`, `warning`, `danger`.

### 3.1 Public documentation

The complete management API is published at:

```text
GET /docs
GET /api/v1/docs
```

`/docs` is a public HTML reference generated from the live action manifest.
`/api/v1/docs` is the same catalog as JSON, including endpoints, scopes, action
ids, permissions, fields, defaults, and examples. Neither route requires a
bearer token. The HTML page is linked from the account menu as **API documentation**.

- `safe: true` means the action is read-only and can be retried freely.
- `safe: false` is a mutation. Mutating requests can supply an `Idempotency-Key`
  to replay the original response (see §4.7); without a key, retries execute the
  mutation again.
- `confirm` is advisory UI metadata; the API does not enforce it. The CLI asks
  unless `--yes` is passed; the web shell opens the confirmation panel.
- Confirmation is reserved for destructive or security-sensitive mutations:
  burn, voucher redemption, node provision/revoke/drain, API-token creation,
  and batch operations. Reversible single-subscription actions (quota
  activation, assign/unassign) execute immediately.
- Successful mutations are reported as localized human summaries; the raw
  action response stays behind a `Details` disclosure. API-token creation shows
  the token once with a copy button.
- Reversible actions raise a five-second toast with `Undo`. Undo issues the
  inverse mutation: assign↔unassign, and a quota activation is voided through
  `subscriptions.void_quota`. That operator action bypasses the quota's
  `burnable` flag and marks it spent so it can no longer be selected.

---

## 4. Executing actions

All actions use one endpoint:

```http
POST /api/v1/actions/{id}
Authorization: Bearer <token>
Content-Type: application/json

{ ...flat fields... }
```

An empty body is treated as `{}` for fieldless actions. Unknown fields are
rejected. Defaults and `required` rules from the manifest are applied before the
handler runs. `null` is treated as absent.

Validation errors return `400`; a principal lacking every listed permission
returns `403`. Action handlers map missing resources to `404`, conflicting
state to `409`, and a detached control server to `503`.

### 4.1 Action catalog

Infrastructure identifiers (`node_id`) are machine-appointed ULIDs: 26-character strings. The panel never accepts a human-chosen numeric node id.

| Action | Permissions | Fields | Notes |
|---|---|---|---|
| `server.status` | `system.read` | — | Lifecycle, DB reachability, counts, version, and panel update status. Safe. |
| `panel.update.check` | `system.write` | — | Fetch and cache the latest official GitHub release metadata. Safe. |
| `panel.update.set_mirror` | `system.write` | optional `mirror_url` | Configure an optional asset download base URL or `{tag}`/`{version}`/`{asset}` template; empty clears it. |
| `panel.update.start` | `system.write` | — | Start a background job that downloads, verifies, stages, and restarts the panel on the latest release. |
| `jobs.list` | `system.read` | `status`, `limit` (default 50, 1–200), `cursor` | Newest-first jobs plus pending/applied/failed counts. Safe. |
| `jobs.get` | `system.read` | `job_id` | Job payload, result, timestamps, ordered log entries, and the request trace (`system`/`node` journal rows sharing the job request id). Safe. |
| `jobs.replay` | `system.write` | `job_id` | Resets an applied or failed job to pending and runs it again. |
| `journal.list` | `audit.read` | `source`/`sources`, `level`/`levels`, `query`, `full_text`, `actor`, `actor_ip`, `source_id`, `request_id`, `context`, `since`, `until`, `sort`, `limit` (default 100, 1–500), `cursor` | Unified journal with structured filters, full-text search, counts, and a next cursor. Safe, and audited when `audit_read` is set. |
| `journal.archive` | `audit.read` | Same filters as `journal.list` | Browse archived entries and archive counts. Safe. |
| `journal.export` | `audit.read` | `format` (`jsonl`/`csv`), `scope` (`hot`/`archive`/`all`), filters, `ids`, `limit` | Downloadable journal export, including selected entries. Safe. |
| `journal.verify` | `audit.read` | `include_archive`, `limit` (batch), `cursor`, `after_hash` | Verify the hash chain incrementally and report progress. Safe. |
| `journal.checkpoint` | `system.write` | — | Sign the current chain head (HMAC-SHA256). |
| `journal.checkpoints` | `audit.read` | `limit` | List signed checkpoints. Safe. |
| `journal.prune` | `system.write` | `retention_days`, `max_rows` | Archive and delete old entries. |
| `alerts.list` | `audit.read` | `limit` | Alert state and recent alert entries. Safe. |
| `alerts.ack` | `system.write` | `rule` | Acknowledge an alert rule (panel-wide, legacy; prefer `notifications.ack`). |
| `notifications.list` | — | `scope` (`all`/`panel`/`subscription`), `kind`, `severity`, `unread`, `limit` (default 100, 1–200), `cursor` | Current user's panel notifications plus subscription notifications, with an unread count. Safe. |
| `notifications.read` | — | `notification_id` | Mark one notification read for the current user. Idempotent. |
| `notifications.ack` | — | `notification_id` | Acknowledge one notification for the current user; other recipients are unaffected. Idempotent. |
| `notifications.read_all` | — | — | Mark every panel notification read for the current user. Idempotent. |
| `notifications.hooks` | `audit.read` | `limit` | List outbound notification webhooks. Safe. |
| `notifications.hook.create` | `system.write` | `scope` (`panel`/`subscription`/`all`), `kind`, `url`, `secret` | Add a webhook. Payloads are HMAC-SHA256 signed when `secret` is set. |
| `notifications.hook.delete` | `system.write` | `hook_id` | Remove a webhook. |
| `notifications.send` | `system.write` | `scope`, `subscription_id`, `kind`, `severity`, `title`, `body`, `context` | Create a panel or subscription notification and deliver matching hooks. |
| `journal.get` | `audit.read` | `id` | Read one journal entry (hot or archived). Safe. |
| `system.backup` | `backups.write` | `label` | Run `pg_dump` into `SHEED_BACKUP_DIR` and journal the result. |
| `subscriptions.list` | `subscriptions.read` | `query`, `limit` (default 50, 1–1000), `cursor` | Search by id and keyset-paginate. Returns `subscriptions`, `total`, and `next_cursor`. Safe. |
| `subscriptions.get` | `subscriptions.read` | `subscription_id` | Full persisted snapshot plus the Access Group, billing mode, quota list, assignment list, subscription URL, summary, and bounded `observations` evidence. Safe. |
| `subscriptions.create` | `subscriptions.write` | optional `name`, optional `billing_mode` (`stacked` default/`fixed`), optional `template_id`, optional starter quota fields | Creates a subscription and optionally applies a provisioning template. Fixed billing starts with at most quota #0. |
| `subscriptions.create_empty` | `subscriptions.write` | `subscription_id`, optional `user_id`, optional `name`, optional `billing_mode` (`stacked` default/`fixed`) | Compatibility/import path; fails with `409` if it already exists. |
| `subscriptions.activate_quota` | `subscriptions.write` | `subscription_id`, `bytes` (0 = unlimited), `expires_at` (Unix seconds; 0/omitted = never), `priority` (default 10), `burnable` (default false), `schedule` (advanced JSON) | Stacks a quota on a stacked-billing subscription. Fixed-billing users reject stacking with `409`; use `subscriptions.update_quota`. Expiry is absolute; `priority` `0` is highest. |
| `subscriptions.update_quota` | `subscriptions.write` | `subscription_id`, optional `bytes` (0 = unlimited), optional `expires_at` (Unix seconds; 0 = never) | Mutates fixed-billing quota #0 in place (creating it when absent), preserving used bytes. Rejects stacked subscriptions (`409`) and burned quota #0. |
| `subscriptions.set_billing_mode` | `subscriptions.write` | `subscription_id`, `billing_mode` (`stacked`/`fixed`) | Switches billing mode. Switching to fixed requires an empty quota set or only quota #0; switching to stacked keeps the quota list. |
| `subscriptions.burn_quota` | `subscriptions.write` | `subscription_id`, `quota_id` | Danger; forfeits the quota. |
| `subscriptions.assign` | `subscriptions.write` | `node_id` (ULID), `subscription_id` | Idempotent. Missing subscription is `404`. |
| `subscriptions.set_assignments` | `subscriptions.write` | `subscription_id`, `node_ids` (JSON array of ULIDs) | Queues the authoritative node set as a fleet job. An empty array removes all assignments. |
| `subscriptions.unassign` | `subscriptions.write` | `node_id` (ULID), `subscription_id` | Returns `unassigned: true/false`. |
| `subscriptions.batch_activate_quota` | `subscriptions.write` | `subscriptions`, quota fields | Adds the same quota to every selected stacked-billing subscription atomically; fixed-billing selections reject the batch. |
| `subscriptions.batch_assign` / `batch_unassign` | `subscriptions.write` | `subscriptions`, `node_id` (ULID) | Assigns or removes the whole selection from one node. |
| `subscriptions.batch_create` | `subscriptions.write` | `users` (JSON array, 1–1000 objects) | Creates users atomically. Each object accepts optional `name` and optional `billing_mode` (`stacked` default/`fixed`); the caller becomes `managed_by`. |
| `subscriptions.batch_delete` | `subscriptions.write` | `subscriptions` (JSON array, 1–1000 ids) | Danger; deletes users and cascades assignments, credentials, routes, notifications, and page overrides in one transaction. |
| `subscriptions.batch_apply_template` | `subscriptions.write` | `subscriptions`, `template_id` | Applies the same provisioning template to every selected user atomically, including Access Group, default quota, routes, generated credentials, and auto-assignment to serving nodes. Fixed-billing users with an existing quota reject a quota-bearing template (`409`). |
| `subscriptions.access` | `subscriptions.read` | `subscription_id` | Stable fwmark, Access Group, quotas, allowed inbounds/outbounds, and route plan. Safe. |
| `subscriptions.apply_template` | `subscriptions.write` | `subscription_id`, `template_id` | Applies a provisioning template. Rejects a different Access Group; stacked billing re-applies the same Access Group by stacking its default quota, while fixed billing rejects a quota-bearing template once quota #0 exists. Returns the subscription URL. |
| `subscriptions.set_access_group` | `subscriptions.write` | `subscription_id`, `access_group_id` | Sets the subscription's single Access Group and reconciles credentials, assignments, and routes. |
| `subscriptions.rotate_token` | `subscriptions.write` | `subscription_id` | Rotates the subscription bearer token and returns the new public URL. The old URL is invalid immediately. |
| `subscriptions.set_route` | `subscriptions.write` | `subscription_id`, `outbound_id`, `inbound_id` (advanced) | Selects the route; omitted `inbound_id` is the subscription-wide default. The outbound and optional inbound must already be allowed. |
| `vouchers.products.list` | `subscriptions.read` | — | List voucher `(provider_id, product_id)` mappings to Access Groups and quota plans. Safe. |
| `vouchers.redemptions.list` | `subscriptions.read` | optional `provider_id`, `subscription_id`, `limit` (1–200), `cursor` | List redeemed voucher orders newest first without returning voucher tokens. Own-data admins see only redemptions for subscriptions they manage. Safe. |
| `vouchers.products.set` | `vouchers.write` | `provider_id`, `product_id`, `access_group_id`, optional `quota_bytes`, optional `validity_seconds` | Map a voucher product to the Access Group and quota plan it may bootstrap or top up. `quota_bytes = 0` means unlimited data; omit for legacy token-carried quota only. `validity_seconds` is measured from redemption; 0/omitted means never. |
| `vouchers.products.delete` | `vouchers.write` | `provider_id`, `product_id` | Remove a voucher product mapping. |
| `vouchers.redeem` | `vouchers.write` | `token` (secret), optional `subscription_token` (secret) | Admin-only and previewable. Omit `subscription_token` to bootstrap (stacked billing); provide it to top up a stacked subscription. Fixed-billing subscriptions reject top-ups (`409`). Atomic and single-use; rejects mismatched Access Groups. Failed attempts are rate limited per admin and actor IP. |
| `nodes.list` | `nodes.read` | — | Safe. |
| `nodes.set_address` | `nodes.write` | `node_id`, `address` | Public host clients dial in generated configs. Empty clears it. |
| `nodes.provision` | `nodes.write` | `node_id` (ULID), `token` (secret), `cert_fingerprint` (64 hex) | Rotates token/cert and clears revocation. |
| `nodes.enroll` | `nodes.write` | `name`, `address`, `dns_names` | Issues a certificate from the panel CA, registers the node, and writes a one-time bundle under `certs/issued/node-<id>/`. The result contains paths and the fingerprint, never the token or key. |
| `nodes.sync` | `nodes.write` | `node_id` (ULID) | Queues a full assignment/snapshot replay for one node. |
| `nodes.update` | `nodes.write` | `node_id` (ULID) | Queue a dashboard-triggered update for an online node advertising `+update1`. The node downloads, verifies, stages, and restarts itself; progress is reported on the session and visible in `nodes.list`. |
| `inbounds.list` | `nodes.read` | — | Panel-owned inbounds with protocol, enabled state, assigned nodes, and user counts. Safe. |
| `inbounds.get` | `nodes.write` | `inbound_id` | One inbound with its settings, assigned nodes, and per-user credentials. Safe. |
| `inbounds.import` | `nodes.write` | `inbound_id` (advanced), `name`, `protocol` (`wireguard`/`amneziawg`/`openvpn`/`shadowsocks`/`hysteria2`/`trojan`/`vless`/`vmess`/`socks`/`http`/`mixed`/`l2tp`/`l2tp-ipsec`/`ikev2`), `settings` (JSON), `node_ids` (JSON), `users` (JSON), `enabled` | Creates or fully replaces an inbound and its user credentials, then syncs assigned nodes. |
| `inbounds.import` (Shadowsocks WS) | `nodes.write` | Same fields; set `settings.transport = "websocket"` and `settings.ws = {host, path, upstream_port, client_port, tls}` | Runs a loopback `shadowsocks-go` listener behind a public `v2ray-plugin` WebSocket transport. Generated links use SIP003 `plugin=v2ray-plugin;...` options. |
| `inbounds.import` (Xray) | `nodes.write` | `protocol` is `vless` or `vmess`; settings include `port`, `network` (`tcp`/`raw`/`ws`/`httpupgrade`/`grpc`/`gun`/`xhttp`/`splithttp`/`xdrive`/`quic`/`kcp`/`h2`/`h3`), `security` (`none`/`tls`/`reality`), optional `flow`, `client_host`/`client_port`, `tls`, `reality`, transport objects, `finalmask`, legacy `fragment`/`noise`, `mux`, and `sockopt`; users carry `credentials.uuid`. TLS supports fingerprint, ECH, pinned certificate SHA-256, peer-name verification, cipher suites, and ALPN. REALITY supports `mldsa65Seed`/`mldsa65Verify` pairs. VLESS supports `encryption`/`decryption`. | Runs Xray per VLESS/VMess inbound with all supported transports, TLS/REALITY, FinalMask, and XHTTP extra/download/XMUX options. REALITY keys and short IDs are generated when omitted. |
| `inbounds.import` (Xray engine override) | `nodes.write` | Set `settings.engine = "xray"` on `trojan`, `shadowsocks`, `socks`, `http`, or `mixed`; the same Xray transport/security fields apply. Trojan credentials use `password`, Shadowsocks uses `method`/`server_psk` plus per-user `u_psk`, and proxy credentials use `username`/`password` for `auth = "userpass"`. Legacy Trojan/Shadowsocks `transport = "websocket"` + `ws` settings are normalized to Xray WS/TLS. | Routes those inbounds through the generic Xray core while keeping each protocol's existing native core as the default. |
| `inbounds.assign` | `nodes.write` | `inbound_id`, `node_ids` (JSON) | Replaces the nodes that receive the inbound. |
| `inbounds.set_enabled` | `nodes.write` | `inbound_id`, `enabled` | Enables/disables the inbound on all assigned nodes without deleting credentials. |
| `inbounds.delete` | `nodes.write` | `inbound_id` | Danger; removes the inbound and credentials from assigned nodes. |
| `outbounds.list` | `nodes.read` | — | Panel-owned egress targets with protocol, enabled state, and assigned nodes. Safe. |
| `outbounds.get` | `nodes.write` | `outbound_id` | One outbound with its settings and assigned nodes. Safe. |
| `outbounds.import` | `nodes.write` | `outbound_id` (advanced), `name`, `protocol` (`direct`/`wireguard`/`amneziawg`/`openvpn`/`l2tp`), `settings` (JSON), `node_ids` (JSON), `enabled` | Creates or fully replaces an egress target. |
| `outbounds.assign` | `nodes.write` | `outbound_id`, `node_ids` (JSON) | Replaces the nodes that receive the outbound. |
| `outbounds.set_enabled` | `nodes.write` | `outbound_id`, `enabled` | Enables/disables the outbound on assigned nodes. |
| `outbounds.delete` | `nodes.write` | `outbound_id` | Danger; removes the outbound and subscription routes that use it. |
| `access_groups.list` | `subscriptions.read` | — | Reusable access definitions with inbounds and outbounds. Safe. |
| `access_groups.get` | `subscriptions.read` | `access_group_id` | One access group and its access sets. Safe. |
| `access_groups.import` | `subscriptions.write` | `access_group_id` (advanced), `name`, `description`, `inbound_ids` (JSON), `outbound_ids` (JSON), `enabled` | Creates or fully replaces an access group. |
| `access_groups.set_access` | `subscriptions.write` | `access_group_id`, `inbound_ids` (JSON), `outbound_ids` (JSON) | Replaces the group's access sets. |
| `access_groups.delete` | `subscriptions.write` | `access_group_id` | Danger; only unused groups can be deleted. |
| `provisioning_templates.list` | `subscriptions.read` | — | Provisioning presets with an access group and default quota terms. Safe. |
| `provisioning_templates.get` | `subscriptions.read` | `template_id` | One provisioning template. Safe. |
| `provisioning_templates.import` | `subscriptions.write` | `template_id` (advanced), `access_group_id`, `name`, `description`, `quota_bytes`, `validity_seconds`, `burnable`, `enabled` | Creates or fully replaces a provisioning template. Omit `quota_bytes` for access-only; `0` means unlimited. `validity_seconds` is relative to application; 0/omitted means never. |
| `provisioning_templates.delete` | `subscriptions.write` | `template_id` | Danger; new subscriptions can no longer be provisioned from it. Existing subscriptions keep their Access Group. |
| `nodes.revoke` | `nodes.write` | `node_id` (ULID), `revoked` (default true) | Danger. Missing node is `404`. |
| `nodes.drain` | `nodes.write`, `system.write` | `deadline_seconds` (default 30, 1–3600), `reason` (`upgrade`/`shutdown`/`maintenance`) | Danger. `503` if no control server is attached. |
| `routing.graph` | `system.read` | — | User→node assignment topology with live billing/node counters. Safe. |
| `account.settings.get` | — | — | Signed-in account password-change time and MFA state. Safe. |
| `account.password.change` | — | `current_password`, `new_password` | Changes the signed-in account password. |
| `api_keys.list` | `api_keys.read` | optional `admin_id`, optional `include_revoked` | Lists key metadata for yourself or, as the owner, another admin. Safe. |
| `api_keys.create` | `api_keys.create` | optional `admin_id`, `name`, optional `description`, `expires_in_days` (default 90, 0 = never), `inherit_permissions`, optional `permissions` and `own_permissions` | Creates a key. Custom scopes cannot exceed the owning admin's permissions. Raw key shown once. |
| `api_keys.update` | `api_keys.update` | `key_id`, optional `name`, `description`, `expires_in_days`, `permissions_mode` (`keep`/`inherit`/`custom`), optional `permissions`/`own_permissions`, optional `revoked` | Renames, re-scopes, expires, revokes, or restores a key. |
| `api_keys.delete` | `api_keys.delete` | `key_id` | Permanently deletes a key. |
| `panel.admins.list` | `panel.admins.read` | — | List panel admins and their exact scopes. Safe. |
| `panel.admins.create` | `panel.admins.read`, `panel.admins.write` | `username`, `password`, `permissions` (JSON array of all-data scopes), optional `own_permissions` (JSON array of own-data subscription scopes) | Creates a scoped admin. The grantor can only assign scopes it holds. |
| `panel.admins.update` | `panel.admins.read`, `panel.admins.write` | `admin_id`, optional `permissions`, optional `own_permissions`, optional `disabled` | Replaces scopes or disables an admin. The owner and more-privileged admins are protected. |
| `panel.admins.password.reset` | `panel.admins.read`, `panel.admins.write` | `admin_id`, `new_password` | Resets an admin password and revokes every key and session for the account. |
| `panel.admins.delete` | `panel.admins.read`, `panel.admins.write` | `admin_id` | Deletes an admin account and its keys. The owner is protected. |
| `subscription.settings.get` | `subscriptions.templates.read` | — | Default template, page settings, and all templates. Safe. |
| `subscription.settings.update` | `subscriptions.templates.read`, `subscriptions.templates.write` | optional `default_template_id`, optional `settings` (JSON object) | Sets the admin-wide default. Empty template id selects the built-in page. |
| `subscription.templates.create` | `subscriptions.templates.read`, `subscriptions.templates.write` | `name`, optional `description`, `content` (HTML/Jinja), optional `enabled` | Creates a page template. |
| `subscription.templates.update` | `subscriptions.templates.read`, `subscriptions.templates.write` | `template_id`, optional `name`, `description`, `content`, `enabled` | Changes a page template. |
| `subscription.templates.delete` | `subscriptions.templates.read`, `subscriptions.templates.write` | `template_id` | Danger; assignments fall back to the default or built-in page. |
| `subscription.overrides.get` | `subscriptions.templates.read` | `user_id` | User override plus the effective template and settings. Safe. |
| `subscription.overrides.update` | `subscriptions.templates.read`, `subscriptions.templates.write` | `user_id`, optional `template_id`, optional `settings` (JSON object) | Overrides the default for one user. Empty template id inherits the default. |
| `subscription.overrides.delete` | `subscriptions.templates.read`, `subscriptions.templates.write` | `user_id` | Removes the user's override. |
| `subscription.templates.preview` | `subscriptions.templates.read` | optional `template_id` or `content`, optional `settings` | Renders sample subscription data to HTML. Safe. |

### 4.2 Example

```bash
curl -sS http://127.0.0.1:54330/api/v1/actions/subscriptions.activate_quota \
  -H "Authorization: Bearer $SHEED_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"subscription_id":1,"bytes":10737418240,"expires_at":0}'
```

```json
{
  "subscription_id": 1,
  "quota_id": 0,
  "control_version": 2,
  "summary": {
    "subscription_id": 1,
    "billing_mode": "stacked",
    "control_version": 2,
    "active_quota_id": 0,
    "remaining_bytes": 10737418240,
    "quotas": 1,
    "last_event_at": 1797253182
  }
}
```

### 4.3 Error shape

Every API error uses the same envelope:

```json
{
  "error": {
    "code": "bad_request",
    "message": "`bytes` is required"
  }
}
```

| Status | Typical code |
|---|---|
| `400` | `bad_request` |
| `401` | `unauthorized` |
| `403` | `forbidden` |
| `404` | `not_found` |
| `409` | `conflict` |
| `500` | `internal` |
| `503` | `unavailable` |

### 4.4 Jobs

Fleet-facing work is durable. `subscriptions.set_assignments` and
`nodes.sync` enqueue jobs instead of relying on a best-effort push.

A job records:

- `kind` and JSON `payload`;
- `status` (`pending`, `applied`, `failed`);
- `attempts`, `replay_count`, `error`, and JSON `result`;
- `requested_by` and created/started/finished/updated timestamps;
- an ordered `job_logs` stream (`info`, `warn`, `error`) with JSON context.

The worker claims one pending job at a time with
`FOR UPDATE SKIP LOCKED`, applies the kind-specific effect, notifies the
fleet, and commits the status change and log rows together. A crash rolls the
whole transaction back, leaving the job pending for the next worker.

Replay is explicit: `jobs.replay` resets an `applied` or `failed` job to
`pending`, clears its result/error, increments `replay_count`, appends a
`Job replayed` log, and wakes the worker. Pending jobs cannot be replayed.
Replaying an assignment job re-applies the desired node set; replaying a node
sync re-sends every assignment and snapshot to the node.

The web shell has no separate Jobs page. Job logs are part of the **Logs**
journal; opening a job log, or an action log whose result contains a job id,
shows the full job lifecycle as an interactive flow graph with per-step time,
duration, status, node metrics, a hover data-preview popover, a click-through detail
modal carrying payload/result/error, and a Replay button.
The overview page still shows pending/failed counts.

### 4.5 Previews

Actions with `previewable: true` accept a non-mutating preview request:

```bash
curl -sS http://127.0.0.1:54330/api/v1/actions/subscriptions.activate_quota/preview \
  -H "Authorization: Bearer $SHEED_TOKEN" \
  -H "content-type: application/json" \
  -d '{"subscription_id": 1, "bytes": 5368709120, "expires_at": 0}'
```

The response is a preview document, not the action result:

```json
{
  "dry_run": true,
  "action_id": "subscriptions.activate_quota",
  "summary": "A new data quota will be activated as quota #1.",
  "description": "User #1 will have 2 quota(s) after activation.",
  "changes": [
    { "field": "quotas", "before": 1, "after": 2 }
  ],
  "warnings": [],
  "details": { "subscription_id": 1, "quota_id": 1 }
}
```

Previews are available for quota activation, burn/void, assignment changes,
node provision/revoke/sync, job replay, and API-token creation. A preview never writes the ledger, assignments, jobs,
or tokens. The web action modal shows a **Preview** button for these actions
and renders the summary, description, changes, warnings, and details before
the operator runs the action.

### 4.6 Journal and observability

`journal.list` is the observability feed. Entries have `source`, `source_id`,
`level`, `message`, JSON `context`, `actor`, `request_id`, `actor_ip`,
`user_agent`, `auth_method`, `client_type`, `client_version`, `status`,
`duration_ms`, `error_code`, and a tamper-evident `prev_hash`/`entry_hash` pair.

Sources:

- `job` — `Job queued`, `Job started`, `Job applied`/`Job failed`, `Job replayed`.
  Job rows carry the requester as `actor` and the originating request id.
- `action` — `Action started`, `Action completed`/`Action failed`, and
  `Action previewed`, including duration, status, and error code.
- `security` — login success/failure, missing/invalid bearer tokens, permission
  denials, API-token creation, and node authentication failures.
- `system` — API start, node connect/disconnect/session replacement, assignment
  changes, node sync replay, drain start, actor failure/stop.
- `schedule` — subscription time events applied by the control ticker.
- `backup` — `system.backup` start/completion/failure.
- `node` — structured diagnostics forwarded by `sheed-node`.
- `alert` — rule firings from the background alert evaluator.

Every HTTP request gets an `x-request-id` (honoring an inbound header) and the
response echoes it. Requests also carry `x-forwarded-for`/`x-real-ip`,
`user-agent`, and `x-sheed-client`/`x-sheed-client-version`. The browser sends
`x-sheed-client: web`; the CLI sends `cli`; automation can send `api`. When the
header is absent the server classifies the user agent (`browser`, `cli`, or
`api`).

The API persists this attribution in `request_contexts`, keyed by request id.
Actions, previews, security rows, jobs, subscription notifications, assignment
notifications, `Assign`/`Unassign`/`Snapshot` control messages, and node logs
share the request id, so an operator can correlate one request through the
journal, the job lifecycle, the control dispatch, and the node-side effect.

Billing mutations run inside a scoped store request context. The subscription
notification carries `id:version:request_id`, and the control actor attaches
that id to every resulting `Snapshot`. Direct assignment actions record their
request id in `control_requests` in the same transaction. `jobs.get` returns the
system/node trace as `trace`, and both the job lifecycle graph and the action
log modal render `Control dispatch`/`Snapshot dispatch` and node steps after the
action or job steps.

Journal rows are append-only at the database level: `UPDATE`/`DELETE` raise an
exception unless the retention worker sets the transaction-local maintenance
flag. Each row hashes its canonical fields plus the previous row hash. Existing
pre-migration rows keep `NULL` hashes and form a legacy prefix.
`journal.verify` recomputes the chain and reports the first broken id.

Retention runs every six hours (`SHEED_JOURNAL_RETENTION_DAYS`, default 30;
`0` disables). Rows older than the window are copied to `journal_archive` and
then removed from the hot table. `journal.prune` runs the same path on demand.

`GET /metrics` exposes Prometheus text: process uptime, action outcomes,
auth failures/logins, request-duration sum/count, journal rows by source,
journal errors, jobs by status, and online/offline node gauges. Set
`SHEED_METRICS_TOKEN` to require a bearer token.

The alert evaluator runs every `SHEED_ALERT_INTERVAL_SECS` (default 30) and
fires at most once per five minutes per rule:

- repeated security failures in five minutes,
- failed jobs in ten minutes,
- jobs stuck pending for ten minutes,
- nodes not seen for two minutes,

Each firing writes an `alert` journal entry and, when
`SHEED_ALERT_WEBHOOK` is set, POSTs a JSON payload to that URL.

The web **Logs** page exposes source/level/actor/time filters, search, per-source
counts, cursor pagination with **Load older**, live refresh, JSONL/CSV export,
and a detail modal that shows request, actor, IP, user agent, client
type/version, status, duration, and chain hash before the lifecycle graph. The
log table also shows the client type/version per entry.

Node diagnostics are written as JSON Lines to `<instance>/logs/node.jsonl` and
forwarded to the master as `NodeLog` control messages, which the master writes
with `source = 'node'`.

### 4.7 Idempotency

Mutating actions accept an `Idempotency-Key` header (up to 128 characters).
The first request executes and caches its response or error. A retry with the
same key returns the cached result. Reusing a key for a different action returns
`409`. Keys are pruned with the journal retention window.

---

### 4.8 Bulk migration and deletion

The batch actions accept **1–1000 ids or users per request** and run in one
Postgres transaction. A failure in any row rolls back the whole batch. For a
14k-user migration, chunk the work into 1000-user requests and use the
`Idempotency-Key` header so a retry after a network failure returns the original
result instead of creating duplicates.

Typical migration flow:

1. `subscriptions.batch_create` with a `users` array of `{name}` (optionally `billing_mode`).
2. `subscriptions.batch_apply_template` per template, with the returned ids.
3. `subscriptions.batch_delete` for cleanup.

The repository includes a CSV importer that performs the chunking and
idempotency-key handling:

```bash
SHEED_API_URL=http://127.0.0.1:54999 \
SHEED_TOKEN_FILE=/srv/sheed/panel/secrets/api.token \
scripts/import-sheed-users.py users.csv --template-id <template-id>
```

CSV columns are `name` (required) and `template_id` (optional per-row
override). Use `--dry-run` to validate the file
without writing.

## 5. Owner and admin permission scopes

Panel accounts are either the single `owner` or `admin` accounts. Admins are
panel logins with an explicit `permissions` JSON array of scopes; there are no
fixed permission bundles. Subscription users are a separate concept: they are
customer accounts managed through the `subscriptions.*` scopes and cannot sign
in to the panel.

| Scope | Allows |
|---|---|
| `subscriptions.read` | Read subscription users, access groups, quotas, assignments, and access |
| `subscriptions.write` | Manage subscription users, quotas, access groups, and provisioning templates |
| `vouchers.write` | Redeem vouchers |
| `nodes.read` | Read nodes, inbounds, outbounds, assignments, and routing |
| `nodes.write` | Manage nodes, inbounds, outbounds, assignments, and routing |
| `system.read` | Read server status and routing graph data |
| `system.write` | Journal checkpoints/pruning, notifications, alerts, and node drain |
| `backups.write` | Run database backups without other system mutations |
| `audit.read` | Read the journal, archives, checkpoints, alerts, and notification history |
| `auth.write` | Manage the signed-in admin's MFA |
| `api_keys.read` | Read API-key metadata for your own account; the owner may read any admin's keys |
| `api_keys.create` | Create API keys for your own account; the owner may create keys for any admin |
| `api_keys.update` | Rename, re-scope, expire, or revoke keys you may manage |
| `api_keys.delete` | Permanently delete keys you may manage |
| `panel.admins.read` | Read panel admins and key metadata |
| `panel.admins.write` | Create, scope, disable, reset, and delete panel admins |
| `subscriptions.templates.read` | Read subscription page templates, settings, and overrides |
| `subscriptions.templates.write` | Manage subscription page templates, defaults, and overrides |

An action is visible and executable only when the principal holds **all** of its
listed permissions. The manifest filters actions and empty navigation groups.

### Voucher exposure model

Voucher product mappings remain admin-only (`vouchers.write`) and the existing
`vouchers.redeem` action stays available to `vouchers.write` administrators as
a previewable diagnostic surface. End users redeem vouchers through
`POST /api/v1/vouchers/redeem` with `{"token": "<voucher token>"}`:

* With no `Authorization` header the request bootstraps a new unowned
  subscription and returns `outcome`, `subscription_id`, and
  `subscription_url`.
* An `Authorization: Bearer <subscription token>` header authenticates an
  existing subscription user by the same private token served at `/sub/{token}`
  and tops up that subscription. Unknown or malformed subscription tokens get a
  uniform `401 unauthorized` response.
* Every voucher failure — malformed/expired/unknown vouchers, unmapped or
  disabled products, Access Group mismatches, and vouchers already redeemed by
  another target — returns the same `400 voucher_rejected` error envelope, so
  the public endpoint cannot be used to enumerate voucher state or targets.
  Only an idempotent replay of the same target returns success.
* A successful response is `{"outcome": "bootstrapped" | "topped_up" |
  "already_redeemed", "subscription_id": ..., "subscription_url": ...}`.
  Malformed bodies return the same uniform voucher rejection envelope.

The public endpoint uses a separate audit contract: every outcome writes a
hash-chained journal entry with `source = "voucher"` and `source_id =
"public.redeem"` carrying the request id, actor/ip metadata, outcome,
subscription id on success, and error code on failure, but never the voucher
token, subscription token, or their digests. `Idempotency-Key` is scoped to the
authenticated subscription or anonymous bootstrap and hashed with the voucher
token before entering the shared idempotency table, so public replays cannot
collide with admin action keys or expose another caller's response.

Both admin and public voucher admission reserve attempts atomically before
executing through shared Postgres `voucher_rate_limits` rows locked in hashed
key order, plus the per-process limiter. Admin attempts are keyed by admin
account and actor IP; public attempts by actor IP and, when present, a digest
of the presented subscription token. Defaults are 20 attempts per 300 seconds
with a 300-second block, configurable with `SHEED_VOUCHER_MAX_ATTEMPTS`,
`SHEED_VOUCHER_WINDOW_SECS`, and `SHEED_VOUCHER_BLOCK_SECS`. Atomic admission
caps concurrent bursts across panel processes instead of allowing every
request to pass a pre-check before failures are recorded. Successful attempts
clear the counters.

The authoritative admin order history is exposed through
`vouchers.redemptions.list` without voucher tokens; own-data admins only see
redemptions whose target subscription they manage. `redemptions` stores only
the SHA-256 `token_hash` for new claims, so the raw 64-byte voucher token never
leaves the database through list responses, journals, node control messages,
or replica snapshots, and database backups must still be protected as secret
material. Legacy raw-token rows are hashed and cleared by normal startup and
can be tended explicitly with `sheed-panel -C <instance> backfill-redemptions
[--json]`, which reports the number of rows migrated. Admin redemption
notifications remain journaled through the action audit trail with the caller,
request id, outcome, and redacted input. Diagnostics for administrators remain
intentionally distinct so operators can distinguish invalid tokens, unmapped
products, disabled/mismatched Access Groups, and replay outcomes.

Subscription scopes can be granted as **all-data** or **own-data**. An admin
with `subscriptions.read` in `own_permissions` sees only subscription users
whose `managed_by` is that admin; `subscriptions.write` in `own_permissions`
applies the same restriction to mutations. All-data grants are stored in
`permissions` and take precedence. Existing subscriptions are owned by the
owner; subscriptions created through `subscriptions.create`,
`subscriptions.create_empty`, or a voucher bootstrap are assigned to the
creating or redeeming admin. A subscription with no manager is owner-only:
own-scoped admins cannot list, fetch, or mutate it. Only
`subscriptions.read` and `subscriptions.write` are ownable in this phase;
subscription page templates and admin-wide settings remain all-data.

The capability check and the data-range check live in one policy module. Every
subscription action declares the target fields the policy knows
(`subscription_id`, `subscriptions`, or `user_id`), and the
authorization contract test fails when a new subscription action appears without
one. Authorization denials and changes to panel-admin scopes or API-key scopes
are journaled as explicit security events.

The owner has `*`, is unique, and cannot be disabled, deleted, or password-reset
through panel actions. An admin holding both `panel.admins.read` and
`panel.admins.write` can create and manage other admins, but only while granting
scopes it already holds and only for accounts whose scopes are a subset of its
own. This prevents privilege escalation. Admins are created and updated with
`panel.admins.create` and `panel.admins.update`; there is no role selector.

The two arrays are a transitional encoding of structured `{scope, range}`
grants. The durable model is one grant list per principal so all-data, own-data,
and future `group:<id>` ranges compose without "all wins if present in both
lists" ambiguity. That representation will land with user groups; until then,
all action authorization reads go through the policy module so the migration
does not need to touch individual handlers.

### 5.1 Subscription page templates

The public `/sub/{token}` URL serves the built-in SolidJS page unless
an admin selects a custom template. The effective page is resolved in this
order:

1. The user's override (`subscription_user_pages`).
2. The admin-wide default (`subscription_page_settings`).
3. The built-in page.

Settings are merged in the same order. Per-user JSON keys override matching
default keys recursively; arrays and scalars replace the inherited value.

Templates are HTML with Jinja-compatible syntax and are rendered server-side.
They receive these top-level values:

| Value | Meaning |
|---|---|
| `name` | Subscription/user display name, when set |
| `subscription_id`, `user_id` | Subscription and parent user ids |
| `access_group_id`, `access_group_name` | Access Group that governs the subscription |
| `subscription_url` | Canonical subscription URL |
| `total_bytes`, `remaining_bytes`, `used_bytes`, `expires_at`, `active` | Aggregated quota summary (live panel render only); `total_bytes`/`remaining_bytes` are null for unlimited data |
| `quotas` | Stacked quota views for the subscription (live panel render only; empty on replicas) |
| `profiles` | Reachable endpoints grouped by egress and node (live panel render only; empty on replicas) |
| `observations` | Bounded usage and source-IP access windows (live panel render only; `null` on replicas) |
| `settings` | Default settings merged with the user's settings |
| `page_template` | Selected template metadata (`id`, `name`) |
| `live_data` | `true` on the live panel render; `false` on replicas |
| `replica` | `true` on replica nodes |
| `projection_version` | Replica projection contract version (`2` on current replicas; `0` on live panel renders) |
| `voucher_state` | `false` by explicit contract: voucher state remains panel-only |

Common settings are `title`, `subtitle`, `brand_name`, `eyebrow`,
`support_url`, and `custom_css`. The built-in page applies `title`,
`brand_name`, `eyebrow`, `subtitle`, and `custom_css`; custom templates can use
any keys they need.

```html
<!doctype html>
<html>
  <head><title>{{ settings.title }}</title></head>
  <body>
    <h1>{{ settings.title }}</h1>
    <p>{{ name }}</p>
    {% for profile in profiles %}
      <section>
        <h2>{{ profile.display_name }}</h2>
        {% for endpoint in profile.endpoints %}
          <span>{{ endpoint.address }}</span>
        {% endfor %}
      </section>
    {% endfor %}
  </body>
</html>
```

Replica nodes negotiate the versioned `+replica2` projection contract. It
explicitly carries `live_data: false`, `profiles: false`, and
`voucher_state: false`: replicas cache only public page metadata, settings, and
templates. Live quota/usage state, entitlement-derived profiles/credentials, and
voucher state remain panel-only. Older `+replica1` nodes keep receiving the
legacy v1 projection format. Snapshot encoding aborts as soon as compressed
output would exceed the snapshot ceiling instead of materializing an oversized
payload first.

Rendering, template validation, and previews share bounded blocking workers,
truthful fuel limits, and a wall-clock timeout; previews run through the same
bounded render path as public subscription pages.

The panel renders the template source, it does not compile JSX. A JSX template
must be prebuilt to HTML/JavaScript before storing it; the resulting HTML can use
the same Jinja variables. JavaScript in the rendered document runs with a
sandboxed, opaque origin, so it cannot read panel storage or call authenticated
panel APIs. Only admins with both `subscriptions.templates.read` and
`subscriptions.templates.write` can change
templates or defaults. Previews use sample subscription data and render static
HTML; scripts run only on the live subscription page.

### 5.2 API keys

API keys are bound to one panel admin (or the owner). The four management
scopes are independent: `api_keys.read`, `api_keys.create`, `api_keys.update`,
and `api_keys.delete`. Admins can manage their own keys; only the owner can
target another admin.

A key either inherits the owning admin's current permissions or stores a custom
scope set. Custom all-data and own-data scopes are validated against the owning
admin at create/update time, and authentication intersects stored key scopes
with the admin's current permissions and ranges. Reducing an admin's permissions therefore immediately reduces every
key that admin owns, including inherited keys. The raw key is returned once and
only its SHA-256 hash is stored.

`permissions_mode` on update is explicit: `keep` leaves scopes unchanged,
`inherit` switches to the admin's current permissions, and `custom` requires a
non-empty `permissions` array. Use `revoked` to disable a key without deleting
its metadata.

---

## 6. `sheed-panel` CLI

`sheed-panel` is the primary CLI. It is directory-scoped (`-C`), can control a local
or remote instance, and can serve one. See [`instances.md`](instances.md) for
the full instance model.

```bash
cargo build --bins

# Local instance (starts the API separately with `serve`).
sheed-panel -C /tmp/sheed1 setup --username root   # local DB; no HTTP setup
sheed-panel -C /tmp/sheed1 actions
sheed-panel -C /tmp/sheed1 show subscriptions.activate_quota
sheed-panel -C /tmp/sheed1 manifest

# Typed fields are parsed from the manifest.
sheed-panel -C /tmp/sheed1 run subscriptions.create --yes
sheed-panel -C /tmp/sheed1 run subscriptions.activate_quota \
  --field subscription_id=1 --field bytes=10737418240 --yes

# Or send a full JSON object.
sheed-panel -C /tmp/sheed1 run nodes.provision --json \
  '{"node_id":"01J...","token":"...","cert_fingerprint":"..."}' --yes

# Remote instance, authenticating per command.
sheed --api-url https://panel.example.com \
  --user root --password '...' status
```

Credential and URL resolution:

- `-C` selects the instance; its `api.public_url` or `api.listen` supplies the
  URL, and `secrets/api.token` supplies the cached token.
- `--api-url` / `SHEED_API_URL` overrides the URL.
- `--token` / `SHEED_TOKEN` overrides the cached token.
- `--user` / `SHEED_USER` performs a login when no token is supplied; the
  password comes from `--password` / `SHEED_PASSWORD` or a TTY prompt.
- `setup` and `login` save the token to the instance by default when a config
  exists; `--save-token FILE` chooses another path.

Common command behavior:

- Required fields with no value are prompted only on a TTY; otherwise the
  command fails with the missing field list.
- Confirmation dialogs come from the action's `confirm` block. `--yes` skips
  them; non-TTY runs fail unless `--yes` is passed.
- `--json` accepts a JSON object; repeated `--field name=value` overrides win.
- Tokens and secrets are never echoed by the CLI's own output.

---

## 7. Web shell

The same API process serves the shell:

```
GET /            index.html
GET /app.js      manifest-driven UI
GET /style.css   styling
```

The shell is a SolidJS application (source in `web/src`,
built into `web/dist` and embedded in the Rust binary).

1. calls `GET /api/v1/setup`; if no owner exists, it shows the CLI command
   to create one (there is no browser setup form);
2. otherwise uses a token from `localStorage` (or shows login);
3. fetches `/api/v1/manifest` and builds navigation and forms from it;
4. renders a shared header plus one bottom-nav item per category;
5. uses one History API route per category (`/`, `/subscriptions`, `/nodes`,
   `/vouchers`, `/logs`, `/access`) and serves the SPA shell for non-API GETs;
6. keeps listings on the category page; subscription details open in one
   scrollable modal with remaining, observed evidence, assigned nodes, Access Group, stacked
   maintenance menus. `…` menus open a new
   action modal on top; closing it returns to the subscription modal. Node
   assignment uses a multi-select dropdown with a tick button. Saving queues
   an assignment job; the panel polls `jobs.get` until the fleet applies it;
7. shows one primary category action (for example Create subscription) and a
   quiet `…` menu for secondary operations;
8. supports checkbox multi-select with batch actions in the `…` menu (quota,
   assign, unassign, apply template, delete) for up to 1,000 selected
   subscriptions;
9. renders field types, choices, defaults, advanced sections, and confirmation
   modals from the manifest;
10. reports success as a localized summary with a human-readable JSON viewer
    and a raw-JSON toggle, and offers a five-second `Undo` toast for reversible
    mutations;
11. opens confirmation-required actions as a separate stacked confirmation
    modal with a danger explanation; Escape and backdrop clicks only close the
    top modal, and the toast layer stays above every modal;
12. shows a Routing page with the subscription→node assignment topology as an
    interactive flow graph with pan/zoom, fit, and live billing/node counters;
13. renders job lifecycles as an interactive flow graph from the requester
    trigger/request through queued/started/applied/failed, with pan/zoom, fit,
    per-step time/duration/status, the selected log step highlighted, a hover
    data-preview popover, and a click-through detail modal;
14. renders non-job action logs as Trigger/request → Input → Action →
    Proposed result/Result/Error flows, including dry-run preview changes and
    action metrics; the static card shows identity/status/timing, hover shows
    the node data fields, and click opens the full detail modal;
15. shows a Logs page over the unified journal with source/level filters,
    search, counts, and a structured context modal;
16. opens the related job lifecycle inline when a job log or a job-producing
    action log is opened, including node metrics, per-step payload/result/error
    details, and Replay;
17. offers Preview for manifest actions marked `previewable`, rendering the
    dry-run summary, description, changes, and warnings before execution;
18. renders log contexts, job payloads/results, and subscription snapshots with
    the same human-readable JSON viewer;
19. posts to each action's manifest-provided `path`.

It never embeds a hardcoded action list. Data loads throw on failure and clear
old data instead of showing mock or stale values. If the token expires, it
clears the stored token and returns to login.

The account menu exposes theme (dark, black, light) and locale (English,
Persian/RTL) choices, plus sign-out. Both are persisted in `localStorage`.
Locales are declared in `web/src/i18n.ts` as `LOCALES` entries with a code,
native name, `ltr`/`rtl` direction, an embedded SVG flag data URL, and a
locale-keyed message table. Adding a locale means adding one entry and its
message keys, not pairing English strings with translations.

### Realtime invalidation

Mutating actions publish an invalidation event. The browser reloads the current
view after receiving one.

```http
POST /api/v1/events/ticket          Bearer auth; returns a 60-second ticket
GET  /api/v1/events?ticket=...&since=...       WebSocket
GET  /api/v1/events/poll?ticket=...&since=...  HTTP long-poll (25s hold)
```

`GET /api/v1/live/metrics` and `/api/v1/live/metrics/ws` require `nodes.read`
or `system.read`; tickets carry that scope.

WebSocket is the default transport. If it fails, the browser falls back to
long-polling while probing WebSocket in the background with backoff. Three
probes that stay open long enough switch the main transport back to WebSocket.
Tickets are short-lived and are separate from panel bearer tokens, so tokens
never appear in a URL.

---

## 8. Known gaps

- **Idempotency is opt-in.** Mutating actions replay only when the client sends
  an `Idempotency-Key`; clients that omit it can still repeat a mutation.
- **Undo is client-side compensation.** It runs the inverse action
  (assign↔unassign, void a new quota, restore revocation) and
  can fail if state changed since the original action. It is not a server-side
  transactional rollback.
- **Previews cover the main fleet-facing actions.** Batch actions and voucher
  redemption do not expose a dry-run preview yet.
- **Backups require `pg_dump` on the master host.** `system.backup` records a
  clear failure in the journal when the binary is missing or the dump fails.
- **Journal retention archives but does not natively partition.** The hot table
  is trimmed on a schedule and old rows are kept in `journal_archive`; a
  partition-by-month deployment remains an operational option for very large
  installations.
- **The routing graph is the current assignment topology.** Kernel firewall
  rules, multi-hop relays, and packet-level counters are not modeled yet; the
  `FlowGraph` component is ready to render them when nodes report that data.
- **Panel admin management is scope-gated.** Admins with `panel.admins.*` can
  manage less-privileged admins; only the owner can grant arbitrary scopes and
  there is still one owner account per instance.
- **Subscription page templates are admin-authored HTML.** They are rendered
  server-side with Jinja-compatible syntax, autoescaping by default, and only
  receive the subscription view plus settings. JSX must be prebuilt to HTML;
  the panel does not execute template JavaScript.
- **No CSRF concern for the web shell** because it uses bearer tokens from
  `localStorage`, not cookies. Put the public edge behind HTTPS and do not
  expose the loopback listener.
- **Realtime events are process-local.** A blue/green pair does not share the
  in-memory event hub yet; a browser connected to the old process may miss an
  invalidation published by the new one. Reloading the view is always safe.
  Postgres `LISTEN/NOTIFY` can be added to bridge this later.

`sheed-panel serve` is the runnable master. The panel service also remains usable as a
library for embedding the same API and control actor.

---

## 9. Tests

- `src/api.rs`: manifest validation, defaults, permissions.
- `tests/store.rs`: owner setup, login, token auth/revocation,
  node and subscription summaries, subscription search/cursor pagination.
- `tests/panel_batch.rs`: atomic batch create, template apply,
  delete, own-scope enforcement, and rollback behavior.
- `tests/panel_api.rs`: CLI-seeded owner, manifest filtering,
  action execution, preview dry-runs, journal filters, routing topology,
  bearer auth, empty/invalid bodies, missing resources, subscription
  search/pagination, event ticket + long-poll backlog, readiness, static shell.
- `src/client.rs`: typed field parsing, defaults, missing-field behavior.
- `src/panel`: config/path resolution, init idempotence and key retention,
  API URL derivation, systemd unit rendering, URL redaction, and CLI instance
  tests.
- `tests/panel_cli.rs`: panel CLI `init`, `config`, `service unit`,
  and `run` against a wiremock manifest, including missing-field behavior.

---

## Compatibility facades

The native sheed API always lives under `/api/v1/*`. Two frozen compatibility
layers are mounted by default on the same listener and share one user mapping,
so sellers only change the bot's panel URL to add `/mb` or `/pg`; subscriptions
continue to use the domain root `/sub/<token>` base.

* Marzban v0.8.4 facade: `https://<panel>/mb` -> endpoints under `/mb/api/...`;
  normative contract [`marzban-compat-contract.json`](marzban-compat-contract.json),
  docs [`marzban-compat.md`](marzban-compat.md).
* PasarGuard v5.6.0 facade: `https://<panel>/pg` -> endpoints under
  `/pg/api/...`; normative contract
  [`pasarguard-compat-contract.json`](pasarguard-compat-contract.json), docs
  [`pasarguard-compat.md`](pasarguard-compat.md), plus `GET /pg/openapi.json`
  for base-path discovery. The old root `/api/...` compatibility paths are
  removed.

Both facades map one username to one fixed-billing sheed subscription through
the shared `pasarguard_users` mapping (migrations `0062_marzban_compat.sql`,
`0063_pasarguard_compat.sql`, and `0064_dual_compat_prefixes.sql`), so a user
created through `/mb` is visible through `/pg` and vice versa. Both map quota
`#0` in place while preserving used bytes, return absolute
`https://<panel>/sub/<token>` subscription URLs, and keep access governed by
the subscription's single sheed Access Group.

* `POST /mb/api/admin/token` and `POST /pg/api/admin/token` accept
  `application/x-www-form-urlencoded` `username` and `password` (plus optional
  `totp_code`) and return `{"access_token": "...", "token_type": "bearer"}`;
  tokens work on `/api/v1/*` and both facades. The PasarGuard facade also
  accepts an existing sheed API key via `X-Api-Key` (or `Authorization: ApiKey`).
* Marzban `inbounds` tags select the subscription's Access Group, and
  `GET /mb/api/inbounds` exposes enabled sheed Access Groups as synthetic
  inbounds. PasarGuard exposes stable numeric group IDs via `GET /pg/api/groups`
  and accepts at most one enabled group per user.
* PasarGuard user endpoints cover create/get/list/simple-list/modify/delete by
  username and numeric ID, disabled toggle, reset, revoke, active-next,
  set-owner, usage, sub-update history, per-user subscription rendering, HWID
  stubs, expired cleanup, and bulk actions. Marzban covers user CRUD, reset,
  revoke, active-next, set-owner, usage, expired cleanup, and read-only
  system/inbounds/core metadata.
* Public `/sub/<token>/links` returns plain newline-separated share links;
  `/xray`, `/links_base64`, `/wireguard`, `/openvpn`, and `/link` mirror
  supported native formats. `subscription_url` is generated from the panel
  origin plus `api.sub_base_path` (default `sub/`), independent of the panel
  base path in `api.public_url` and never prefixed with `/mb` or `/pg`.
* Compatibility errors use `{"detail": "..."}` with each facade's status
  codes. Admin writes, per-admin limits, custom roles, user templates, group
  mutations, nodes, hosts, cores, settings, and API-key management are outside
  these frozen contracts; disabled/on-hold status is stored and returned but
  not yet projected into node enforcement, and calendar resets are not
  scheduled. See the individual compatibility documents for limits and
  mappings.

## Public subscription endpoint

`GET /sub/{token}` is the default public subscription-content route. The base
path is configurable with `api.sub_base_path` (default `sub/`) and is resolved
against the panel origin independently of `api.public_url`'s panel path; for
example `api.public_url = "https://panel.example/panel"` and
`api.sub_base_path = "links/"` produce
`https://panel.example/links/<token>`. The default `/sub/<token>` route remains
an alias when a custom base path is configured. the only other
public mutation route is voucher redemption at `POST /api/v1/vouchers/redeem`
described in the voucher exposure model above. The complete path token is the
bearer secret. Tokens are opaque strings and may contain URL path
characters such as `/` or query-like characters such as `?`; generated URLs
percent-encode characters that would otherwise be parsed as query or fragment
delimiters. Empty path segments and `.`/`..` segments are rejected so clients
and reverse proxies cannot normalize a token URL outside `/sub/`. Old
`/sub/{package_id}/{token}` paths work as data-only aliases when stored in
`subscriptions.subscription_token`.

* A valid token returns the subscription's Access Group access, quotas,
  profiles, and canonical subscription URL. Stacked billing may expose several
  quotas; fixed billing exposes only mutable quota #0.
* Quotas belong directly to the subscription; each has byte capacity (or unlimited data), an absolute Unix expiry (or never), and optional window/priority/burnable settings. Stacked billing top-ups add to the same list with no queued clock-start delay; fixed billing mutates quota #0 in place and rejects stacking.
* An unknown token and a rotated or cleared token all return the same `404`, so
  the route cannot be used to enumerate subscriptions.
* New tokens are generated when a subscription is first assigned an Access Group
  and rotated with `subscriptions.rotate_token`; migration
  `0050_remove_packages.sql` preserves old URL paths as slash-containing token
  aliases.

Without a format and with no matching user-agent rule, browser requests
(`Accept: text/html`) receive the HTML subscription page. Other requests receive
`xray` when a selected inbound needs an Xray-only config (Shadowsocks WebSocket
or a custom template), otherwise `base64`. Use `?format=json` for the full
subscription descriptor. `?format=wireguard` returns a WireGuard profile instead:

Built-in default user-agent rules mark Xray-core clients that do not parse
SIP003 `plugin` queries from `ss://` links (v2rayNG, v2RayTun, V2Box, Happ,
Streisand, and Ktor) as `xray`-preferred, `base64` for clients that implement
`v2ray-plugin` (v2rayN, Hiddify, NekoBox, Karing, Shadowrocket, sing-box, and
Clash/Mihomo), `hybrid` for Bamdad, and `html` for Mozilla browsers. An
Xray-preferred user-agent rule is adaptive: those clients receive Xray JSON
only when the selected inbounds actually need an Xray-only config (such as
Shadowsocks WebSocket or a custom template); otherwise they receive standard
`base64` share links, so VLESS/Trojan WebSocket TLS subscriptions import as
normal links. An admin `user_agent_rules` list replaces the built-in policy;
storing an empty array disables it. An explicit `?format=` parameter always
overrides user-agent selection for every client.

* One `[Interface]` per subscription, because it shares one client keypair
  across its WireGuard inbounds.
* One `[Peer]` per subscription WireGuard inbound and node that has an address,
  using the server public key derived from the inbound's private key.
* AmneziaWG inbounds add their `Jc`, `Jmin`, `Jmax`, `S1`, `S2`, and `H1`-`H4`
  obfuscation parameters to `[Interface]`, so the same URL works for the
  AmneziaWG client.
* `404` when the subscription has no provisioned WireGuard/AmneziaWG inbound or
  no serving node has an address.

`?format=base64` returns a v2ray-style subscription: the base64 of one share
link per subscription inbound and public node, separated by newlines. It is the
complete all-URI format and includes every link type below. The legacy
`?format=links` alias maps to `base64`. WireGuard inbounds produce:

```text
wireguard://<client-private-key>@<host>:<port>?publickey=<server-public-key>&address=<client-address>&mtu=<mtu>[&presharedkey=…][&keepalive=…]#<name>
```

Shadowsocks inbounds produce SIP022 `ss://` links with the method, identity key,
and user key in the userinfo:

```text
ss://<method>:<identity-key>:<user-key>@<host>:<port>#<name>
```

WebSocket Shadowsocks inbounds add a SIP003 plugin query:

```text
ss://…@test.m2x.ir:443?plugin=v2ray-plugin%3Btls%3Bhost%3Dtest.m2x.ir%3Bpath%3D%2Fapi%2Fv1%2Fstream%3Bmux%3D0#<name>
```

Xray VLESS and VMess inbounds produce `vless://` and `vmess://` links with the
configured transport (TCP, WebSocket, HTTPUpgrade, gRPC, XHTTP, QUIC, KCP, H2,
or H3), TLS/REALITY parameters, and `fm`/`fragment` packet-shaping options.
Trojan and proxy inbounds with `engine = "xray"` produce their normal
`trojan://`, `socks5://`, and `http://` links using the same Xray transport and
TLS/REALITY parameters. Shadowsocks with `engine = "xray"` produces an `ss://`
link for plain TCP or `v2ray-plugin` WebSocket links when no client-only
FinalMask/dialer or advanced TLS options are present; other Xray-only
transports and options are available through `?format=xray`. Server-only
`filter` FinalMask layers stay on the node and are stripped from links and
client configs. Xray outbounds are emitted with the current flat `settings`
schema used by Xray v26+. `reality.private_key` is stored on the panel; the
public key is derived for links and client configs.

Hysteria 2 inbounds produce `hysteria2://<user>:<password>@<host>:<port>/?...#<name>`
with `sni`, `insecure`, and salamander `obfs` parameters from the settings.

AmneziaWG inbounds produce an `awg://` link using the same fields as
`wireguard://`, plus the lower-case obfuscation parameters that Hiddify reads:

```text
awg://<client-private-key>@<host>:<port>?publickey=<server-public-key>&address=<client-address>&mtu=<mtu>[&presharedkey=…][&keepalive=…]&jc=…&jmin=…&jmax=…&s1=…&s2=…&h1=…&h2=…&h3=…&h4=…#<name>
```

OpenVPN inbounds produce an `ovpn://` link containing the complete generated
profile in base64. The profile keeps its inline CA, client certificate, key,
and `tls-crypt` blocks, and `auth-user-pass` modes add `user` and `pass` query
parameters:

```text
ovpn://<base64-of-complete-.ovpn>[?user=…&pass=…][#<name>]
```

The legacy `?format=v2rayng` alias maps to `xray`. The legacy
`?format=custom-outbound` endpoint remains accepted for older URLs, but it is
no longer part of the supported format set. Use `xray` for Xray JSON and
`base64` for share links.

`?format=xray` returns an array of complete Xray JSON configs, one per subscription
inbound and public node. It generates standard Xray outbounds for Shadowsocks,
Trojan WebSocket, VLESS, VMess, WireGuard, SOCKS5, and HTTP inbounds; other
protocols can supply their own config. VLESS/VMess outbounds and any inbound
using `engine = "xray"` use the flat Xray `settings` schema and carry the same
transport, TLS/REALITY, FinalMask, legacy fragment/noise dialer, mux, and XHTTP
extra/download parameters as the node and share link. Legacy fragment/noise
settings add a `freedom` dialer outbound tagged `dialer` and a matching
`sockopt.dialerProxy`. WireGuard peers use the client key, server public key,
preshared key, keepalive, MTU, and shared-port client address from the subscription.
This is the format for clients that import full Xray profiles, such as Happ,
Streisand, and Ktor.

`?format=hybrid` is the adaptive mixed format for clients that understand both
Xray profiles and non-Xray links. It returns the hybrid JSON only when at least
one selected inbound needs an Xray-only config: a Shadowsocks WebSocket inbound,
an inbound with `subscription_xray_template`, or an engine-Xray transport/option
the share-link formats cannot represent. If every selected inbound has a
complete share link, `hybrid` returns `base64` instead, so clients such as
Bamdad get the smaller all-URI response unless Xray JSON is actually required.

```json
{
  "xray": [ ...complete Xray configs... ],
  "links": [ "awg://...", "ovpn://..." ]
}
```

The `links` array only contains protocols Xray cannot express. Normal
WireGuard is already in the `xray` array, and Shadowsocks/Trojan links are
available through `base64`. Use a user-agent rule to return `hybrid` only to
compatible clients. The legacy `?format=bundle` alias maps to `hybrid`.

### Subscription display names

Share links and Xray/hybrid profile remarks use:

```text
<egress flag><node flag> [<plan>] <city><superscript>
```

Examples:

```text
🇩🇪 [Eco] Frankfurt
🇮🇷🇩🇪 [Pro] Frankfurt¹
🇮🇷🇩🇪 [Pro] Frankfurt²
```

Flags come from the routed outbound country and the node country, deduplicated
when they match. The plan is the Access Group name and the city is the last segment
of the node display name. Names that repeat within one response receive
Unicode superscripts. Config/profile filenames are unchanged.

### Subscription metadata headers

Admins can enable and customize common client metadata headers through
`settings.response_headers`:

```json
{
  "subscription_userinfo": true,
  "profile_title": "My VPN",
  "profile_web_page_url": true,
  "profile_update_interval": 12,
  "inject_body_comments": true
}
```

The response then includes:

* `Subscription-Userinfo` — `upload=0; download=<used>; total=<total>; expire=<unix>`,
  aggregated across the subscription's non-burned quotas. `total=0` means
  unlimited and `expire=0` means no expiry.
* `Profile-Title` — sent as-is when ASCII; non-ASCII values become
  `base64:<utf-8-base64>` as expected by Hiddify and similar clients.
* `Profile-Web-Page-Url` — the actual subscription URL.
* `Profile-Update-Interval` — hours, 1–168.

Empty values disable the corresponding header. The headers are attached to
client config responses (`base64`, `xray`, `hybrid`, WireGuard, OpenVPN, and
link/profile outputs), not to the HTML page or `?format=json` descriptor.
The same keys can be set in a per-user override; the effective settings are
merged before rendering.

When `inject_body_comments` is enabled, the same enabled values are prepended
to the `base64` link body as `#subscription-userinfo:`, `#profile-title:`,
`#profile-web-page-url:` and `#profile-update-interval:` lines before
encoding.

Observation evidence is exposed as `observations` in the public subscription
JSON and in `subscriptions.get`; see [`observability.md`](observability.md).
The object carries bounded `quota_usage_windows` (`started_at`, `ended_at`,
`bytes`) and `ip_access_windows` (`protocol`, `ip`, `version`, `started_at`,
`ended_at`, `bytes`, plus `node_id` in the management response) within the
configured retention window. Values are direct observations from node reports
and supported protocol cores; the panel does not pair subscription fetches to
inbound sessions or infer identity. Header-based client telemetry is not used
for access decisions.

An inbound can replace its generated config with a full template in
`settings.subscription_xray_template` (a JSON object or JSON-encoded string).
Templates support `{{address}}`, `{{port}}`, `{{remark}}`, `{{protocol}}`,
`{{inbound_id}}`, `{{node_id}}`, `{{node_name}}`, `{{subscription_id}}`, the
WebSocket keys `{{host}}`, `{{path}}`, `{{sni}}`, `{{client_port}}`, and
`{{tls}}`, plus every user credential key such as `{{username}}`,
`{{password}}`, and `{{u_psk}}`. An exact placeholder keeps the value's JSON
type; embedded placeholders use its text form.

The generated proxy outbound is inserted into the template by default. Use a
`{ "tag": "proxy" }` object in `outbounds` as the insertion point; if no proxy
tag exists it is prepended. Set
`settings.subscription_xray_inject_outbound` to `false` when the template
already contains its complete outbound. The response is `404` when no subscription
inbound has a public node and either a generated outbound or a template.

The client private key is the URL userinfo and `publickey` is derived from the
inbound's server private key. The name combines the inbound name with the node
display name. Nodes without an advertised address are skipped, and the endpoint
returns `404` when no subscription inbound has a share link.

`?format=openvpn` returns an `.ovpn` profile: the panel CA, `remote` pointing at
the node address, and the credentials selected by the inbound's `auth_mode`:

* `user_pass` — `auth-user-pass` plus `setenv CLIENT_CERT 0`; the generated
  username and password appear in leading comments.
* `cert` — `<cert>`/`<key>` and no `auth-user-pass`.
* `both` — `<cert>`/`<key>` plus `auth-user-pass`.
* `none` — no `auth-user-pass`, with `setenv CLIENT_CERT 0`.

`setenv CLIENT_CERT 0` stops OpenVPN Connect from prompting for a certificate
when the profile does not embed one.

`?format=auto` picks the first renderable format: WireGuard profile, then an
OpenVPN profile. The subscription modal copies the bare URL, the v2rayNG link
list, a WireGuard profile, and an OpenVPN profile.
