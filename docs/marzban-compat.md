# Marzban v0.8.4 compatibility facade

<!-- marzban-contract: 90c4af378a1a2b87f06f4a65bf44f3d103093b29827634d9a70bfb4448e0baf1 -->

Status: **frozen**. The facade in `src/panel/api/marzban` implements a bounded
subset of the Marzban v0.8.4 HTTP API and does not silently track newer Marzban
releases. It is mounted by default at the `/mb` base prefix, so bots configured
with `url_panel = https://panel.example/mb` call
`https://panel.example/mb/api/...`. The machine-readable contract is
[`marzban-compat-contract.json`](marzban-compat-contract.json); its hash is
pinned above and enforced by `tests/marzban_compat_contract.rs`.

The sheed native API remains always available at `/api/v1/*`. The PasarGuard
facade is mounted separately at `/pg`; see
[`pasarguard-compat.md`](pasarguard-compat.md).

## 1. Version pin

* Upstream contract: `Marzban 0.8.4` (`MARZBAN_CONTRACT_VERSION`).
* Facade identifier: `sheed-marzban-compat-v1` (`FACADE_VERSION`).
* Base prefix: `/mb`.
* Refresh after a deliberate review with
  `UPDATE_MARZBAN_CONTRACT=1 cargo test --test marzban_compat_contract`.

## 2. Authentication

`POST /mb/api/admin/token` accepts `application/x-www-form-urlencoded` fields
`username`, `password`, and optional `totp_code` (for panel accounts with MFA
enabled). It issues a normal sheed panel bearer token in the Marzban response
shape:

```json
{ "access_token": "<token>", "token_type": "bearer" }
```

The same token works on the native `/api/v1/*` API, on the PasarGuard `/pg`
facade, and vice versa. All other Marzban facade endpoints require
`Authorization: Bearer <token>`. Invalid credentials or tokens return `401`
with `{"detail": "..."}`. Accounts with `permissions: ["*"]` or the owner role
map to Marzban `is_sudo: true`; admins with only own-data subscription scopes
see and modify only users whose subscription `managed_by` is their panel
account. Permission checks still require `subscriptions.read` /
`subscriptions.write`.

All facade errors use the Marzban shape:

```json
{ "detail": "human-readable message" }
```

Schema validation errors use HTTP `422`, business conflicts `409`, forbidden
scope/ownership `403`, and missing users `404`.

## 3. User-to-subscription mapping

The Marzban and PasarGuard facades share one compatibility user mapping table
(`pasarguard_users`; migrations `0062_marzban_compat.sql`,
`0063_pasarguard_compat.sql`, and `0064_dual_compat_prefixes.sql`). A username
created through one facade is therefore visible through the other, so sellers
can switch a bot from `/mb` to `/pg` without losing its users.

* `username` maps one-to-one to a `subscriptions` row created in `fixed`
  billing mode (quota `#0` only).
* `expire` maps to quota `#0`'s absolute expiry (`0`/omitted input means never;
  response is `null` for never).
* `data_limit` maps to quota `#0`'s byte limit (`0`/omitted input means
  unlimited; response is `null` for unlimited).
* `PUT /mb/api/user/{username}` mutates quota `#0` in place through
  `Subscription::set_fixed_quota`, preserving `used_bytes`; lowering the limit
  below used bytes exhausts quota `#0` (`status: limited`). A burned fixed quota
  rejects edits with `409`.
* `status` in response is derived: stored `disabled`/`on_hold` wins, otherwise
  an elapsed expiry returns `expired`, an exhausted quota returns `limited`,
  and the rest return `active`.
* `GET /mb/api/inbounds` exposes every enabled sheed Access Group as a synthetic
  Marzban inbound under each supported proxy protocol (`vmess`, `vless`,
  `trojan`, `shadowsocks`). The stable `tag` is the Access Group ID; each entry
  has `network: "tcp"`, `tls: "none"`, and `port: 443`.
* User `inbounds` tags select the Access Group: non-empty tags across the
  requested protocols must resolve to one enabled group (`access_group_id`, or
  a unique group name as an alias). Creation/update then assigns the
  subscription's single Access Group and reconciles credentials, assignments,
  and routes through the native store path. Unknown or disabled tags return
  `422`; tags spanning two Access Groups return `409`. An empty selection
  leaves the existing Access Group unchanged (and unset on creation).
  Marzban's per-protocol inbound metadata is stored in
  `pasarguard_users.marzban_inbounds`; users created through PasarGuard derive
  their inbound view from the authoritative Access Group.
* `proxies` share the stored `proxy_settings` metadata with PasarGuard and are
  projected to the Marzban proxy protocol shape (`vmess`, `vless`, `trojan`,
  `shadowsocks`). `links` is always `[]`, and `subscription_url` is the native
  sheed subscription URL built from the panel origin plus `api.sub_base_path`
  (default `sub/`), not `/mb` or `/pg`.
* `data_limit_reset_strategy` is stored and returned, but automatic calendar
  resets are not scheduled by this facade; use the explicit reset endpoints.
* `on_hold_timeout`, `on_hold_expire_duration`, `next_plan`,
  `auto_delete_in_days`, `note`, and `admin` are stored/returned with the
  v0.8.4 shapes. Datetimes use ISO 8601 UTC without a timezone suffix.
* `POST /mb/api/user/{username}/reset` zeroes quota `#0` usage and overage and
  accumulates `lifetime_used_traffic`; it also clears `next_plan`.
* `POST /mb/api/user/{username}/revoke_sub` rotates the sheed subscription token
  and the stored proxy credentials.
* `DELETE /mb/api/user/{username}` deletes the mapped subscription and its
  dependent rows; subscriptions with voucher redemption history still follow
  the native `409` retention rule.
* `GET /mb/api/user/{username}/usage` and `GET /mb/api/users/usage` return a
  single `Master` pseudo-node row carrying the current used traffic; date range
  parameters are validated but historical per-node buckets are not exposed by
  this frozen facade.

## 4. Supported endpoint subset

The complete list and schemas are in
[`marzban-compat-contract.json`](marzban-compat-contract.json). Supported
families:

* `POST /mb/api/admin/token` and `GET /mb/api/admin`;
* user create/get/list/modify/delete, reset, revoke subscription, usage,
  expired list/delete, set-owner, and active-next under `/mb/api/...`;
* read-only `system`, `inbounds`, and `core` metadata under `/mb/api/...`.

Marzban admin CRUD, nodes, hosts, core configuration/logs, and user-template
endpoints are intentionally outside this frozen facade. Unknown routes return
`404`; use the native sheed API or the facade contract above for supported
operations.

`GET /mb/api/inbounds` lists enabled sheed Access Groups as synthetic inbounds
under all four supported Marzban proxy protocol keys; group selection in user
creation/update maps directly to the subscription's single Access Group.
`GET /mb/api/core` reports the sheed core version and compatibility metadata.
`GET /mb/api/system` reports real host memory/CPU-core data and compatibility
user status counts, with bandwidth fields reserved at `0`.

## 5. Compatibility limits

* Marzban 0.8.4 endpoints are mounted under `/mb/api/...`; the legacy root
  `/api/...` compatibility paths are removed. Native sheed routes live at
  `/api/v1/...` and PasarGuard routes at `/pg/api/...`.
* User quota semantics are intentionally stricter than stacked sheed
  subscriptions: facade users must stay in fixed billing mode. Switching one
  to stacked billing through the native API makes facade quota updates reject
  with `409`.
* Unknown JSON object fields are ignored, matching Pydantic's default model
  behavior in Marzban 0.8.4.
* The facade stores proxy metadata only; sheed node access and rendered links
  are governed by the mapped Access Group.
