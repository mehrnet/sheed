//! Frozen Marzban v0.8.4 compatibility contract.
//!
//! The compatibility facade is intentionally pinned to one upstream contract
//! version. Changing the endpoint or schema snapshot requires an explicit
//! review; the contract will not silently track newer Marzban releases.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const MARZBAN_CONTRACT_VERSION: &str = "0.8.4";
pub const FACADE_VERSION: &str = "sheed-marzban-compat-v1";

pub const ENDPOINTS: &[(&str, &str, &str, &str)] = &[
    (
        "POST",
        "/mb/api/admin/token",
        "public",
        "Authenticate a panel admin and issue a Marzban-compatible bearer token.",
    ),
    (
        "GET",
        "/mb/api/admin",
        "bearer",
        "Read the current Marzban-compatible admin object.",
    ),
    (
        "GET",
        "/mb/api/system",
        "bearer",
        "Read system and compatibility user counts.",
    ),
    (
        "GET",
        "/mb/api/inbounds",
        "bearer",
        "List enabled sheed access groups as synthetic Marzban inbounds.",
    ),
    (
        "GET",
        "/mb/api/core",
        "bearer",
        "Read compatibility core status.",
    ),
    (
        "POST",
        "/mb/api/user",
        "bearer",
        "Create a fixed-billing subscription from a Marzban user payload.",
    ),
    (
        "GET",
        "/mb/api/user/{username}",
        "bearer",
        "Read one compatibility user.",
    ),
    (
        "PUT",
        "/mb/api/user/{username}",
        "bearer",
        "Modify one compatibility user and update fixed quota #0 in place.",
    ),
    (
        "DELETE",
        "/mb/api/user/{username}",
        "bearer",
        "Delete one compatibility user and its subscription.",
    ),
    (
        "POST",
        "/mb/api/user/{username}/reset",
        "bearer",
        "Reset usage for one compatibility user.",
    ),
    (
        "POST",
        "/mb/api/user/{username}/revoke_sub",
        "bearer",
        "Rotate subscription credentials and token for one compatibility user.",
    ),
    (
        "POST",
        "/mb/api/user/{username}/active-next",
        "bearer",
        "Activate the stored next plan for one compatibility user.",
    ),
    (
        "PUT",
        "/mb/api/user/{username}/set-owner",
        "bearer",
        "Assign one compatibility user to another panel admin.",
    ),
    (
        "GET",
        "/mb/api/user/{username}/usage",
        "bearer",
        "Read compatibility usage for one user.",
    ),
    (
        "GET",
        "/mb/api/users",
        "bearer",
        "List compatibility users with Marzban filters and sorting.",
    ),
    (
        "POST",
        "/mb/api/users/reset",
        "bearer",
        "Reset usage for every compatibility user.",
    ),
    (
        "GET",
        "/mb/api/users/usage",
        "bearer",
        "Read aggregate compatibility usage.",
    ),
    (
        "GET",
        "/mb/api/users/expired",
        "bearer",
        "List expired or limited compatibility usernames.",
    ),
    (
        "DELETE",
        "/mb/api/users/expired",
        "bearer",
        "Delete expired or limited compatibility users.",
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
        "contract_version": MARZBAN_CONTRACT_VERSION,
        "facade": FACADE_VERSION,
        "base_path": "/mb",
        "endpoints": endpoints,
        "mappings": mappings(),
        "schemas": schemas(),
    })
}

fn mappings() -> Value {
    json!({
        "access_group_inbound": {
            "tag": "access_group_id; a unique enabled group name is also accepted as a selector alias",
            "protocols": ["vmess", "vless", "trojan", "shadowsocks"],
            "listing": "GET /mb/api/inbounds lists every enabled access group under each supported Marzban protocol with the access_group_id as tag.",
            "selection": "Selected non-empty user inbounds tags must all resolve to one enabled access group; the subscription access group is then set and credentials/routes are reconciled. Unknown or disabled tags are rejected with 422 and selections spanning multiple access groups are rejected with 409.",
            "empty_selection": "When no tags are selected, the access group is left unset or unchanged."
        },
        "user": {
            "identity": "username maps 1:1 to one fixed-billing sheed subscription and one mutable quota #0.",
            "quota": "data_limit/expire map to quota #0 capacity and absolute expiry; 0/null input means unlimited/never and responses use null.",
            "proxies": "Stored as opaque adapter metadata; sheed node access is governed by the mapped Access Group."
        }
    })
}

fn schemas() -> Value {
    json!({
        "Token": {
            "access_token": "string",
            "token_type": "string"
        },
        "Admin": {
            "username": "string",
            "is_sudo": "boolean",
            "telegram_id": "integer|null",
            "discord_webhook": "string|null",
            "users_usage": "integer|null"
        },
        "UserCreate": {
            "username": "string",
            "proxies": "map<proxy_type, object>",
            "inbounds": "map<proxy_type, array<string>>",
            "expire": "integer|null",
            "data_limit": "integer|null",
            "data_limit_reset_strategy": "enum(no_reset,day,week,month,year)",
            "status": "enum(active,on_hold)",
            "note": "string|null",
            "on_hold_timeout": "datetime|null",
            "on_hold_expire_duration": "integer|null",
            "next_plan": "NextPlan|null",
            "auto_delete_in_days": "integer|null"
        },
        "UserModify": {
            "proxies": "map<proxy_type, object>",
            "inbounds": "map<proxy_type, array<string>>",
            "expire": "integer|null",
            "data_limit": "integer|null",
            "data_limit_reset_strategy": "enum(no_reset,day,week,month,year)",
            "status": "enum(active,disabled,on_hold)",
            "note": "string|null",
            "on_hold_timeout": "datetime|null",
            "on_hold_expire_duration": "integer|null",
            "next_plan": "NextPlan|null",
            "auto_delete_in_days": "integer|null"
        },
        "NextPlan": {
            "data_limit": "integer|null",
            "expire": "integer|null",
            "add_remaining_traffic": "boolean",
            "fire_on_either": "boolean"
        },
        "UserResponse": {
            "username": "string",
            "proxies": "map<proxy_type, object>",
            "inbounds": "map<proxy_type, array<string>>",
            "expire": "integer|null",
            "data_limit": "integer|null",
            "data_limit_reset_strategy": "string",
            "status": "enum(active,disabled,limited,expired,on_hold)",
            "used_traffic": "integer",
            "lifetime_used_traffic": "integer",
            "created_at": "datetime",
            "note": "string|null",
            "sub_updated_at": "datetime|null",
            "sub_last_user_agent": "string|null",
            "online_at": "datetime|null",
            "on_hold_expire_duration": "integer|null",
            "on_hold_timeout": "datetime|null",
            "auto_delete_in_days": "integer|null",
            "next_plan": "NextPlan|null",
            "links": "array<string>",
            "subscription_url": "string",
            "excluded_inbounds": "map<proxy_type, array<string>>",
            "admin": "Admin|null"
        },
        "UsersResponse": {
            "users": "array<UserResponse>",
            "total": "integer"
        },
        "UserUsageResponse": {
            "node_id": "integer|null",
            "node_name": "string",
            "used_traffic": "integer"
        },
        "UserUsagesResponse": {
            "username": "string",
            "usages": "array<UserUsageResponse>"
        },
        "UsersUsagesResponse": {
            "usages": "array<UserUsageResponse>"
        },
        "SystemStats": {
            "version": "string",
            "mem_total": "integer",
            "mem_used": "integer",
            "cpu_cores": "integer",
            "cpu_usage": "number",
            "total_user": "integer",
            "online_users": "integer",
            "users_active": "integer",
            "users_on_hold": "integer",
            "users_disabled": "integer",
            "users_expired": "integer",
            "users_limited": "integer",
            "incoming_bandwidth": "integer",
            "outgoing_bandwidth": "integer",
            "incoming_bandwidth_speed": "integer",
            "outgoing_bandwidth_speed": "integer"
        },
        "CoreStats": {
            "version": "string",
            "started": "boolean",
            "logs_websocket": "string"
        },
        "ProxyInbound": {
            "tag": "string",
            "protocol": "enum(vmess,vless,trojan,shadowsocks)",
            "network": "string",
            "tls": "string",
            "port": "integer|string"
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
    serde_json::to_string(&contract()).expect("Marzban contract is JSON serializable")
}

pub fn hash() -> String {
    let digest = Sha256::digest(canonical_json().as_bytes());
    hex::encode(digest)
}
