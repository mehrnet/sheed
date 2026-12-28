# Marzban v0.8.4 compatibility facade

<!-- marzban-contract: d6275e1976ee19df40776512e09b2a5e4fdda52250b65bc3aad9615f44337101 -->

Status: **frozen**. The facade in `src/panel/api/marzban` implements a bounded
subset of the Marzban v0.8.4 HTTP API and does not silently track newer Marzban
releases. The machine-readable contract is
[`marzban-compat-contract.json`](marzban-compat-contract.json); its hash is
pinned above and enforced by `tests/marzban_compat_contract.rs`.

## 1. Version pin

* Upstream contract: `Marzban 0.8.4` (`MARZBAN_CONTRACT_VERSION`).
* Facade identifier: `sheed-marzban-compat-v1` (`FACADE_VERSION`).
* Refresh after a deliberate review with
  `UPDATE_MARZBAN_CONTRACT=1 cargo test --test marzban_compat_contract`.

## 2. Authentication

`POST /api/admin/token` accepts `application/x-www-form-urlencoded` fields
`username`, `password`, and optional `totp_code` (for panel accounts with MFA
enabled). It issues a normal sheed panel bearer token in the Marzban response
shape:

```json
{ "access_token": "<token>", "token_type": "bearer" }
```

The same token works on the native `/api/v1/*` API (and vice versa). All other
facade endpoints require `Authorization: Bearer <token>`. Invalid credentials
or tokens return `401` with `{"detail": "..."}`. Accounts with
`permissions: ["*"]` or the owner role map to Marzban `is_sudo: true`; admins
with only own-data subscription scopes see and modify only users whose
subscription `managed_by` is their panel account. Permission checks still
require `subscriptions.read` / `subscriptions.write`.

All facade errors use the Marzban shape:

```json
{ "detail": "human-readable message" }
```

Schema validation errors use HTTP `422`, business conflicts `409`, forbidden
scope/ownership `403`, and missing users `404`.

## 3. User-to-subscription mapping

Migration `0062_marzban_compat.sql` adds `marzban_users`:

* `username` maps one-to-one to a `subscriptions` row created in `fixed`
  billing mode (quota `#0` only).
* `expire` maps to quota `#0`'s absolute expiry (`0`/omitted input means never;
  response is `null` for never).
* `data_limit` maps to quota `#0`'s byte limit (`0`/omitted input means
  unlimited; response is `null` for unlimited).
* `PUT /api/user/{username}` mutates quota `#0` in place through
  `Subscription::set_fixed_quota`, preserving `used_bytes`; lowering the limit
  below used bytes exhausts quota `#0` (`status: limited`). A burned fixed quota
  rejects edits with `409`.
* `status` in response is derived: stored `disabled`/`on_hold` wins, otherwise
  an elapsed expiry returns `expired`, an exhausted quota returns `limited`,
  and the rest return `active`.
* `GET /api/inbounds` exposes every enabled sheed Access Group as a synthetic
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
* `proxies` and `inbounds` values are still stored as JSON for API
  compatibility and echoed back; `proxies` is opaque adapter metadata.
  `links` is always `[]`, and `subscription_url` is the native sheed
  `/sub/<token>` URL.
* `data_limit_reset_strategy` is stored and returned, but automatic calendar
  resets are not scheduled by this facade; use the explicit reset endpoints.
* `on_hold_timeout`, `on_hold_expire_duration`, `next_plan`,
  `auto_delete_in_days`, `note`, and `admin` are stored/returned with the
  v0.8.4 shapes. Datetimes use ISO 8601 UTC without a timezone suffix.
* `POST /api/user/{username}/reset` zeroes quota `#0` usage and overage and
  accumulates `lifetime_used_traffic`; it also clears `next_plan`.
* `POST /api/user/{username}/revoke_sub` rotates the sheed subscription token
  and the stored proxy credentials (`id` for VMess/VLESS, `password` for
  Trojan/Shadowsocks).
* `DELETE /api/user/{username}` deletes the mapped subscription and its
  dependent rows; subscriptions with voucher redemption history still follow
  the native `409` retention rule.
* `GET /api/user/{username}/usage` and `GET /api/users/usage` return a single
  `Master` pseudo-node row carrying the current used traffic; date range
  parameters are validated but historical per-node buckets are not exposed by
  this frozen facade.

## 4. Supported endpoint subset

The complete list and schemas are in
[`marzban-compat-contract.json`](marzban-compat-contract.json). Supported
families:

* admin token and current admin;
* user create/get/list/modify/delete, reset, revoke subscription, usage,
  expired list/delete, set-owner, and active-next;
* read-only `system`, `inbounds`, and `core` metadata.

Marzban admin CRUD, nodes, hosts, core configuration/logs, and user-template
endpoints are intentionally outside this frozen facade. Unknown routes return
`404` in the normal sheed error envelope; use the native sheed API or the
facade contract above for supported operations.

`GET /api/inbounds` lists enabled sheed Access Groups as synthetic inbounds
under all four supported Marzban proxy protocol keys; group selection in user
creation/update maps directly to the subscription's single Access Group.
`GET /api/core` reports the sheed core version and compatibility metadata.
`GET /api/system` reports real host memory/CPU-core data and compatibility/user
status counts, with bandwidth fields reserved at `0`.

## 5. Compatibility limits

* User quota semantics are intentionally stricter than stacked sheed
  subscriptions: facade users must stay in fixed billing mode. Switching one
  to stacked billing through the native API makes facade quota updates reject
  with `409`.
* Unknown JSON object fields are ignored, matching Pydantic's default model
  behavior in Marzban 0.8.4.
* The facade stores opaque proxy settings only; it does not generate Xray
  configs or per-protocol links.
