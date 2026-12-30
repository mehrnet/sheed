//! Frozen PasarGuard v5.6.0 compatibility contract.
//!
//! The compatibility facade is intentionally pinned to one upstream contract
//! version supported by current seller bots (including Mirza PasarGuard mode,
//! PasarguardBot, Faoxima, and PGClockBot). Changing the endpoint or schema
//! snapshot requires an explicit review; the contract will not silently track
//! newer PasarGuard releases.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const PASARGUARD_CONTRACT_VERSION: &str = "5.6.0";
pub const FACADE_VERSION: &str = "sheed-pasarguard-compat-v1";

pub const ENDPOINTS: &[(&str, &str, &str, &str)] = &[
    (
        "POST",
        "/pg/api/admin/token",
        "public",
        "Authenticate a panel admin and issue a PasarGuard-compatible bearer token.",
    ),
    (
        "GET",
        "/pg/openapi.json",
        "public",
        "Minimal OpenAPI marker used by PasarGuard clients to discover the /pg base path.",
    ),
    (
        "GET",
        "/pg/api/admin",
        "bearer/apikey",
        "Read the current PasarGuard-compatible admin object.",
    ),
    (
        "GET",
        "/pg/api/admins",
        "bearer/apikey",
        "List panel admins with ownership and traffic metrics.",
    ),
    (
        "GET",
        "/pg/api/admins/simple",
        "bearer/apikey",
        "List panel admins as id and username pairs.",
    ),
    (
        "GET",
        "/pg/api/admin-roles",
        "bearer/apikey",
        "List built-in compatibility admin roles.",
    ),
    (
        "GET",
        "/pg/api/admin-roles/simple",
        "bearer/apikey",
        "List built-in compatibility admin roles as id, name, and owner flag.",
    ),
    (
        "GET",
        "/pg/api/admin-role/{role_id}",
        "bearer/apikey",
        "Read one built-in compatibility admin role.",
    ),
    (
        "GET",
        "/pg/api/system",
        "bearer/apikey",
        "Read system resources and compatibility user counts.",
    ),
    (
        "GET",
        "/pg/api/system/users",
        "bearer/apikey",
        "Read compatibility user status counts and bandwidth fields.",
    ),
    (
        "GET",
        "/pg/api/system/resources",
        "bearer/apikey",
        "Read compatibility host resource statistics.",
    ),
    (
        "GET",
        "/pg/api/inbounds",
        "bearer/apikey",
        "List sheed inbound tags exposed to PasarGuard clients.",
    ),
    (
        "GET",
        "/pg/api/inbounds/details",
        "bearer/apikey",
        "List sheed inbound metadata as PasarGuard inbound summaries.",
    ),
    (
        "GET",
        "/pg/api/groups",
        "bearer/apikey",
        "List sheed Access Groups as PasarGuard groups with stable numeric IDs.",
    ),
    (
        "GET",
        "/pg/api/groups/simple",
        "bearer/apikey",
        "List sheed Access Groups as PasarGuard id and name pairs.",
    ),
    (
        "GET",
        "/pg/api/group/{group_id}",
        "bearer/apikey",
        "Read one PasarGuard group mapped to a sheed Access Group.",
    ),
    (
        "POST",
        "/pg/api/user",
        "bearer/apikey",
        "Create a fixed-billing subscription from a PasarGuard user payload.",
    ),
    (
        "GET",
        "/pg/api/user/{username}",
        "bearer/apikey",
        "Read one compatibility user by username.",
    ),
    (
        "PUT",
        "/pg/api/user/{username}",
        "bearer/apikey",
        "Modify one compatibility user and update fixed quota #0 in place.",
    ),
    (
        "DELETE",
        "/pg/api/user/{username}",
        "bearer/apikey",
        "Delete one compatibility user and its subscription.",
    ),
    (
        "GET",
        "/pg/api/user/by-username/{username}",
        "bearer/apikey",
        "Read one compatibility user by username.",
    ),
    (
        "PUT",
        "/pg/api/user/by-username/{username}",
        "bearer/apikey",
        "Modify one compatibility user by username.",
    ),
    (
        "DELETE",
        "/pg/api/user/by-username/{username}",
        "bearer/apikey",
        "Delete one compatibility user by username.",
    ),
    (
        "GET",
        "/pg/api/user/by-id/{user_id}",
        "bearer/apikey",
        "Read one compatibility user by numeric ID.",
    ),
    (
        "PUT",
        "/pg/api/user/by-id/{user_id}",
        "bearer/apikey",
        "Modify one compatibility user by numeric ID.",
    ),
    (
        "DELETE",
        "/pg/api/user/by-id/{user_id}",
        "bearer/apikey",
        "Delete one compatibility user by numeric ID.",
    ),
    (
        "PUT",
        "/pg/api/user/{username}/disabled",
        "bearer/apikey",
        "Enable or disable one compatibility user by username.",
    ),
    (
        "PUT",
        "/pg/api/user/by-username/{username}/disabled",
        "bearer/apikey",
        "Enable or disable one compatibility user by username.",
    ),
    (
        "PUT",
        "/pg/api/user/by-id/{user_id}/disabled",
        "bearer/apikey",
        "Enable or disable one compatibility user by ID.",
    ),
    (
        "POST",
        "/pg/api/user/{username}/reset",
        "bearer/apikey",
        "Reset usage for one compatibility user by username.",
    ),
    (
        "POST",
        "/pg/api/user/by-username/{username}/reset",
        "bearer/apikey",
        "Reset usage for one compatibility user by username.",
    ),
    (
        "POST",
        "/pg/api/user/by-id/{user_id}/reset",
        "bearer/apikey",
        "Reset usage for one compatibility user by ID.",
    ),
    (
        "POST",
        "/pg/api/user/{username}/revoke_sub",
        "bearer/apikey",
        "Rotate subscription token and proxy metadata for one compatibility user.",
    ),
    (
        "POST",
        "/pg/api/user/by-username/{username}/revoke_sub",
        "bearer/apikey",
        "Rotate subscription credentials by username.",
    ),
    (
        "POST",
        "/pg/api/user/by-id/{user_id}/revoke_sub",
        "bearer/apikey",
        "Rotate subscription credentials by ID.",
    ),
    (
        "POST",
        "/pg/api/user/{username}/active_next",
        "bearer/apikey",
        "Activate the stored next plan for one compatibility user.",
    ),
    (
        "POST",
        "/pg/api/user/by-username/{username}/active_next",
        "bearer/apikey",
        "Activate the stored next plan by username.",
    ),
    (
        "POST",
        "/pg/api/user/by-id/{user_id}/active_next",
        "bearer/apikey",
        "Activate the stored next plan by ID.",
    ),
    (
        "PUT",
        "/pg/api/user/{username}/set_owner",
        "bearer/apikey",
        "Assign one compatibility user to another panel admin.",
    ),
    (
        "PUT",
        "/pg/api/user/by-username/{username}/set_owner",
        "bearer/apikey",
        "Assign one compatibility user to another panel admin.",
    ),
    (
        "PUT",
        "/pg/api/user/by-id/{user_id}/set_owner",
        "bearer/apikey",
        "Assign one compatibility user to another panel admin by ID.",
    ),
    (
        "GET",
        "/pg/api/user/{username}/usage",
        "bearer/apikey",
        "Read compatibility usage statistics for one user.",
    ),
    (
        "GET",
        "/pg/api/user/by-username/{username}/usage",
        "bearer/apikey",
        "Read compatibility usage statistics by username.",
    ),
    (
        "GET",
        "/pg/api/user/by-id/{user_id}/usage",
        "bearer/apikey",
        "Read compatibility usage statistics by ID.",
    ),
    (
        "GET",
        "/pg/api/user/{username}/sub_update",
        "bearer/apikey",
        "List subscription fetch history for one compatibility user.",
    ),
    (
        "GET",
        "/pg/api/user/by-username/{username}/sub_update",
        "bearer/apikey",
        "List subscription fetch history by username.",
    ),
    (
        "GET",
        "/pg/api/user/by-id/{user_id}/sub_update",
        "bearer/apikey",
        "List subscription fetch history by ID.",
    ),
    (
        "GET",
        "/pg/api/user/{user_id}/subscription/{client_type}",
        "bearer/apikey",
        "Render a user's subscription in a supported PasarGuard client format.",
    ),
    (
        "GET",
        "/pg/api/user/{user_id}/hwids",
        "bearer/apikey",
        "Read compatibility HWID entries for one user.",
    ),
    (
        "POST",
        "/pg/api/user/{user_id}/hwids/reset",
        "bearer/apikey",
        "Reset compatibility HWID entries for one user.",
    ),
    (
        "GET",
        "/pg/api/users",
        "bearer/apikey",
        "List compatibility users with PasarGuard filters and sorting.",
    ),
    (
        "GET",
        "/pg/api/users/simple",
        "bearer/apikey",
        "List compatibility users as id and username pairs.",
    ),
    (
        "POST",
        "/pg/api/users/reset",
        "bearer/apikey",
        "Reset usage for every compatibility user.",
    ),
    (
        "GET",
        "/pg/api/users/usage",
        "bearer/apikey",
        "Read aggregate compatibility usage.",
    ),
    (
        "GET",
        "/pg/api/users/expired",
        "bearer/apikey",
        "List expired or otherwise cleaned-up compatibility usernames.",
    ),
    (
        "DELETE",
        "/pg/api/users/expired",
        "bearer/apikey",
        "Delete expired or otherwise cleaned-up compatibility users.",
    ),
    (
        "POST",
        "/pg/api/users/bulk/delete",
        "bearer/apikey",
        "Delete selected compatibility users by numeric ID.",
    ),
    (
        "POST",
        "/pg/api/users/bulk/reset",
        "bearer/apikey",
        "Reset usage for selected compatibility users by numeric ID.",
    ),
    (
        "POST",
        "/pg/api/users/bulk/disable",
        "bearer/apikey",
        "Disable selected compatibility users by numeric ID.",
    ),
    (
        "POST",
        "/pg/api/users/bulk/enable",
        "bearer/apikey",
        "Enable selected compatibility users by numeric ID.",
    ),
    (
        "POST",
        "/pg/api/users/bulk/revoke_sub",
        "bearer/apikey",
        "Rotate selected compatibility user subscriptions by numeric ID.",
    ),
    (
        "PUT",
        "/pg/api/users/bulk/set_owner",
        "bearer/apikey",
        "Assign selected compatibility users to another panel admin.",
    ),
];

/// Deterministic compatibility contract snapshot.
pub fn contract() -> Value {
    let mut endpoints = ENDPOINTS
        .iter()
        .map(|(method, path, auth, description)| {
            json!({
                "method": method,
                "path": path,
                "auth": auth,
                "description": description,
            })
        })
        .collect::<Vec<_>>();
    endpoints.sort_by(|left, right| {
        let left_key = format!(
            "{} {}",
            left["method"].as_str().unwrap_or_default(),
            left["path"].as_str().unwrap_or_default()
        );
        let right_key = format!(
            "{} {}",
            right["method"].as_str().unwrap_or_default(),
            right["path"].as_str().unwrap_or_default()
        );
        left_key.cmp(&right_key)
    });
    json!({
        "contract_version": PASARGUARD_CONTRACT_VERSION,
        "facade": FACADE_VERSION,
        "base_path": "/pg",
        "endpoints": endpoints,
        "mappings": mappings(),
        "schemas": schemas(),
    })
}

fn mappings() -> Value {
    json!({
        "authentication": {
            "token": "POST /pg/api/admin/token issues a normal sheed panel bearer token in PasarGuard's Token shape.",
            "api_key": "X-Api-Key (or Authorization: ApiKey <key>) accepts an existing sheed panel API key and intersects its scopes with the owning admin."
        },
        "group": {
            "identity": "Each sheed Access Group receives a stable numeric pasarguard group ID on first observation.",
            "listing": "GET /pg/api/groups lists mapped Access Groups with inbound_tags from the group's sheed inbound IDs; GET /pg/api/groups/simple lists id and name.",
            "selection": "A non-empty user group_ids list resolves to one enabled Access Group. Unknown or disabled group IDs are rejected with 422; selections spanning multiple Access Groups are rejected with 409 because a sheed subscription owns one Access Group.",
            "empty_selection": "Absent, null, or empty group_ids leaves the existing Access Group unchanged (and unset on creation)."
        },
        "user": {
            "identity": "username maps 1:1 to one fixed-billing sheed subscription; the subscription ID is the PasarGuard user id.",
            "quota": "data_limit and expire map to quota #0 capacity and absolute expiry. 0/null input means unlimited/never; responses use null for unlimited/never.",
            "proxy_settings": "Stored as opaque adapter metadata; sheed node access and rendered links are governed by the mapped Access Group.",
            "subscription": "subscription_url is the native sheed /sub/<token> URL. /sub/<token>/links returns plain newline-separated share links for seller bots; /sub/<token>/xray, /links_base64, /wireguard, /openvpn, and /link mirror supported native formats.",
            "sub_update": "Subscription fetches update a bounded per-user-agent log exposed by sub_update; offset and limit paginate newest first.",
            "status": "Stored active/disabled/on_hold plus derived expired and limited match PasarGuard response statuses. Disabled and on_hold rows are not yet projected into node enforcement.",
            "reset_strategy": "data_limit_reset_strategy is stored and returned; calendar resets are not scheduled by this facade.",
            "templates": "User templates and from_template routes are intentionally outside this facade."
        },
        "admin": {
            "roles": "Built-in roles map to sheed permissions: owner (1), administrator (2, all-data scopes), operator (3, own-data subscription scopes). Custom admin role CRUD and admin writes are outside this facade.",
            "limits": "Per-admin quota and user-count limits are not yet enforced by this facade."
        }
    })
}

fn schemas() -> Value {
    json!({
        "Token": {
            "access_token": "string",
            "token_type": "string"
        },
        "GroupResponse": {
            "id": "integer",
            "name": "string",
            "inbound_tags": "array<string>",
            "is_disabled": "boolean",
            "total_users": "integer"
        },
        "InboundSummary": {
            "tag": "string",
            "protocol": "string",
            "network": "string|null",
            "security": "string|null",
            "fingerprint": "string|null"
        },
        "RoleLimits": {
            "max_users": "integer|null",
            "data_limit_min": "integer|null",
            "data_limit_max": "integer|null",
            "expire_min": "integer|null",
            "expire_max": "integer|null",
            "min_hwid_per_user": "integer|null",
            "max_hwid_per_user": "integer|null",
            "on_hold_timeout_min": "integer|null",
            "on_hold_timeout_max": "integer|null"
        },
        "AdminDetails": {
            "id": "integer",
            "username": "string",
            "is_disabled": "boolean",
            "is_limited": "boolean",
            "status": "enum(active,disabled,limited)",
            "total_users": "integer",
            "used_traffic": "integer",
            "data_limit": "integer|null",
            "lifetime_used_traffic": "integer",
            "role": "AdminRoleData",
            "permission_overrides": "RoleLimits|null"
        },
        "AdminRoleData": {
            "id": "integer",
            "name": "string",
            "is_owner": "boolean",
            "permissions": "object",
            "limits": "RoleLimits",
            "features": "object",
            "access": "object",
            "hwid": "object",
            "disabled_when_limited": "boolean",
            "disconnect_users_when_limited": "boolean",
            "disconnect_users_when_disabled": "boolean"
        },
        "UserCreate": {
            "username": "string",
            "proxy_settings": "map<proxy_type, object>|null",
            "expire": "datetime|integer|null (0 means never)",
            "data_limit": "integer|null (0 means unlimited)",
            "data_limit_reset_strategy": "enum(no_reset,day,week,month,year)",
            "status": "enum(active,on_hold)",
            "note": "string|null",
            "on_hold_timeout": "datetime|integer|null",
            "on_hold_expire_duration": "integer|null",
            "group_ids": "array<integer>",
            "auto_delete_in_days": "integer|null",
            "hwid_limit": "integer|null",
            "next_plan": "NextPlan|null"
        },
        "UserModify": {
            "proxy_settings": "map<proxy_type, object>|null",
            "expire": "datetime|integer|null",
            "data_limit": "integer|null",
            "data_limit_reset_strategy": "enum(no_reset,day,week,month,year)",
            "status": "enum(active,disabled,on_hold)",
            "note": "string|null",
            "on_hold_timeout": "datetime|integer|null",
            "on_hold_expire_duration": "integer|null",
            "group_ids": "array<integer>|null",
            "auto_delete_in_days": "integer|null",
            "hwid_limit": "integer|null",
            "next_plan": "NextPlan|null"
        },
        "NextPlan": {
            "user_template_id": "integer|null",
            "data_limit": "integer|null",
            "expire": "integer|null",
            "add_remaining_traffic": "boolean"
        },
        "UserResponse": {
            "id": "integer",
            "username": "string",
            "proxy_settings": "map<proxy_type, object>",
            "expire": "datetime|null",
            "data_limit": "integer|null",
            "data_limit_reset_strategy": "enum(no_reset,day,week,month,year)",
            "note": "string|null",
            "on_hold_expire_duration": "integer|null",
            "on_hold_timeout": "datetime|null",
            "group_ids": "array<integer>",
            "auto_delete_in_days": "integer|null",
            "hwid_limit": "integer|null",
            "next_plan": "NextPlan|null",
            "status": "enum(active,disabled,limited,expired,on_hold)",
            "used_traffic": "integer",
            "lifetime_used_traffic": "integer",
            "created_at": "datetime",
            "edit_at": "datetime",
            "online_at": "datetime|null",
            "subscription_url": "string",
            "admin": "AdminBase|null",
            "hwid_count": "integer"
        },
        "UsersResponse": {
            "users": "array<UserResponse>",
            "total": "integer"
        },
        "UsersSimpleResponse": {
            "users": "array<{id: integer, username: string}>",
            "total": "integer"
        },
        "SubscriptionUpdate": {
            "created_at": "datetime",
            "user_agent": "string",
            "ip": "string|null",
            "hwid": "string|null"
        },
        "SubscriptionUpdateList": {
            "updates": "array<SubscriptionUpdate>",
            "count": "integer"
        },
        "SystemStats": {
            "version": "string",
            "uptime_seconds": "integer",
            "mem_total": "integer",
            "mem_used": "integer",
            "disk_total": "integer|null",
            "disk_used": "integer|null",
            "cpu_cores": "integer",
            "cpu_usage": "number",
            "total_user": "integer",
            "online_users": "integer",
            "active_users": "integer",
            "on_hold_users": "integer",
            "disabled_users": "integer",
            "expired_users": "integer",
            "limited_users": "integer",
            "incoming_bandwidth": "integer",
            "outgoing_bandwidth": "integer"
        },
        "UserUsageStatsList": {
            "period": "string",
            "start": "datetime",
            "end": "datetime",
            "stats": "map<node_id, array<{period_start: datetime, total_traffic: integer}>>"
        },
        "BulkUsersActionResponse": {
            "users": "array<string>",
            "count": "integer"
        },
        "Detail": {
            "detail": "string"
        },
        "Error": {
            "detail": "string"
        }
    })
}

pub fn canonical_json() -> String {
    serde_json::to_string(&contract()).expect("PasarGuard contract is JSON serializable")
}

pub fn hash() -> String {
    let digest = Sha256::digest(canonical_json().as_bytes());
    hex::encode(digest)
}
