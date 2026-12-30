# PasarGuard v5.6.0 compatibility facade

<!-- pasarguard-contract: aa3c4994739d7477c46c6619d644bc8cb6880b797b1c1c702b084208f47ab58d -->

Status: **frozen**. The facade in `src/panel/api/pasarguard` implements a bounded
subset of the PasarGuard v5.6.0 HTTP API used by current seller bots (including
Mirza's PasarGuard mode, PasarguardBot, Faoxima, and PGClockBot). It does not
silently track newer PasarGuard releases. The machine-readable contract is
[`pasarguard-compat-contract.json`](pasarguard-compat-contract.json); its hash
is pinned above and enforced by `tests/pasarguard_compat_contract.rs`.

The panel also exposes a frozen Marzban 0.8.4 compatibility facade at `/mb`
(see [`marzban-compat.md`](marzban-compat.md)); both facades share the same
username-to-subscription mapping. The sheed native API always stays available at
`/api/v1/*`, and the old root `/api/...` compatibility paths are removed.

## 1. Version pin

* Upstream contract: `PasarGuard 5.6.0` (`PASARGUARD_CONTRACT_VERSION`).
* Facade identifier: `sheed-pasarguard-compat-v1` (`FACADE_VERSION`).
* Base prefix: `/pg`. Clients append `/api/...`, so endpoints live under
  `/pg/api/...`. `GET /pg/openapi.json` provides a minimal PasarGuard marker for
  base-path discovery by PGClockBot.
* Refresh after a deliberate review with
  `UPDATE_PASARGUARD_CONTRACT=1 cargo test --test pasarguard_compat_contract`.

## 2. Authentication

`POST /pg/api/admin/token` accepts `application/x-www-form-urlencoded` fields
`username`, `password`, optional `grant_type`, and optional `totp_code` (for
sheed accounts with MFA enabled). It issues a normal sheed panel bearer token in
the PasarGuard shape:

```json
{ "access_token": "<token>", "token_type": "bearer" }
```

The same token works on the native `/api/v1/*` API and vice versa. All other
facade endpoints accept either `Authorization: Bearer <token>` or an API key via
`X-Api-Key: <key>` (or `Authorization: ApiKey <key>`). API keys are existing
sheed panel API keys and remain bounded by their key and owning-admin scopes.
Invalid credentials or tokens return `401` with `{"detail": "..."}`. Facade
errors use the PasarGuard shape; validation errors use `422`, conflicts `409`,
forbidden scope/ownership `403`, and missing resources `404`.

## 3. Mapping

* **Users:** a PasarGuard `username` maps one-to-one to a fixed-billing sheed
  subscription. The subscription ID is the PasarGuard numeric user `id`. The one
  visible quota is quota `#0`; `data_limit` maps to byte capacity (`0`/null input
  means unlimited, response `null`), and `expire` maps to absolute expiry
  (`0`/null input means never, response is an ISO 8601 UTC datetime or `null`).
  Updates mutate quota `#0` in place and preserve used bytes. A burned fixed
  quota rejects edits with `409`.
* **Shared mapping:** Marzban and PasarGuard share one compatibility mapping
  table, so usernames/users created through `/mb` are visible through `/pg`
  and vice versa. Marzban-specific inbound tags are stored alongside the shared
  proxy metadata; PasarGuard group IDs come from the authoritative Access Group
  mapping.
* **Statuses:** responses use PasarGuard statuses `active`, `disabled`,
  `limited`, `expired`, and `on_hold`. Stored `disabled`/`on_hold` wins; an
  elapsed expiry returns `expired`; an exhausted quota returns `limited`.
* **Groups:** every sheed Access Group gets a stable numeric PasarGuard group ID.
  `GET /pg/api/groups` exposes `{id, name, inbound_tags, is_disabled, total_users}`;
  `inbound_tags` are the Access Group's sheed inbound IDs. `GET /pg/api/groups/simple`
  returns `{id, name}` pairs. User `group_ids` must contain at most one enabled
  group; sheed subscriptions own exactly one Access Group. Multiple distinct
  groups return `409`; unknown or disabled groups return `422`; an absent, null,
  or empty list leaves the current Access Group unchanged (and unset on create).
* **Inbounds:** `GET /pg/api/inbounds` returns a `list[str]` of sheed inbound IDs;
  `GET /pg/api/inbounds/details` returns PasarGuard inbound summary objects.
* **Proxy settings:** `proxy_settings` is stored as JSON metadata and echoed.
  Sheed node access and rendered links are governed by the mapped Access Group,
  not by Xray proxies. `proxy_settings` is not used to generate Xray configs.
* **Subscription URLs:** `subscription_url` is the native sheed `/sub/<token>`
  rooted at the panel origin plus `api.sub_base_path` (default `sub/`).
  PasarGuard client suffixes are accepted on public subscription URLs:
  `/sub/<token>/links` returns plain newline-separated share links (used by
  Mirza and Faoxima and as a fallback by other bots), while `/links_base64`,
  `/xray`, `/wireguard`, `/openvpn`, and `/link` mirror supported native
  formats. Unsupported formats return `404` so bots can fall back to `/links`.
* **Subscription update history:** subscription fetches update a bounded
  per-user-agent log exposed by `GET /pg/api/user/{username}/sub_update` (and
  `by-username`/`by-id` aliases) as `{updates: [...], count: n}` with
  `created_at`, `user_agent`, `ip`, and `hwid`.
* **Reset strategy:** `data_limit_reset_strategy` is stored and returned, but
  automatic `day`/`week`/`month`/`year` resets are not scheduled by this facade;
  use explicit reset endpoints.
* **Metadata:** `on_hold_timeout`, `on_hold_expire_duration`, `next_plan`,
  `auto_delete_in_days`, `note`, `hwid_limit`, and `admin` are stored/returned
  in PasarGuard shapes. `hwid_limit` metadata is stored but hardware tracking is
  not implemented; HWID endpoints return empty lists.
* **Reset/revoke/delete:** `POST /pg/api/user/{username}/reset` zeroes quota `#0`
  usage and overage and accumulates lifetime usage. `POST .../revoke_sub`
  rotates the sheed subscription token and stored proxy metadata. `DELETE`
  deletes the mapped subscription and dependent rows; voucher-redemption history
  still follows the native `409` retention rule. For Mirza compatibility delete
  returns HTTP `200` with `{"detail": "User successfully deleted"}` rather than
  an empty `204`.
* **Admins and roles:** `GET /pg/api/admin` returns PasarGuard admin details with a
  synthetic role derived from the sheed admin's scopes. `GET /pg/api/admins` and
  `/pg/api/admins/simple` expose ownership and traffic totals. Built-in roles are
  read-only: `owner` (1), `administrator` (2), and `operator` (3, own-data
  subscription scopes).

## 4. Supported endpoint subset

The complete list and schemas are in
[`pasarguard-compat-contract.json`](pasarguard-compat-contract.json). Supported
families:

* admin token, current admin, admin listing, and built-in role reads;
* user create/get/list/simple-list/modify/delete by username and numeric ID,
  disabled toggle, reset, revoke subscription, active-next, set-owner, usage,
  sub-update history, per-user subscription rendering, and HWID read/reset stubs;
* expired user listing/deletion and bulk delete/reset/disable/enable/revoke/set-owner;
* read-only system, system users, system resources, inbounds, inbound details,
  groups, group list/simple, and group detail metadata.

## 5. Compatibility limits

* Marzban 0.8.4 endpoint paths live under `/mb/api/...`, not `/pg`; the old
  root `/api/...` compatibility paths are removed. Native sheed routes remain
  under `/api/v1/...`.
* User quota semantics are stricter than stacked sheed subscriptions: facade
  users must stay in fixed billing mode. Switching one to stacked through the
  native API makes facade quota updates reject with `409`.
* A subscription has one Access Group, so multi-group PasarGuard selections are
  rejected rather than partially applied.
* `disabled` and `on_hold` are currently compatibility metadata and response
  statuses; they are not yet projected into node traffic enforcement. Calendar
  reset strategies and on-hold activation timers are not scheduled.
* Per-admin quota and user-count limits, admin writes, custom admin roles,
  user templates/from_template, groups mutations, nodes, hosts, cores, settings,
  and API-key management endpoints are intentionally outside this frozen facade
  and return `404`. Use the native sheed API for those operations.
* Unknown JSON object fields are ignored, matching Pydantic's default model
  behavior in PasarGuard 5.6.0.
