//! PasarGuard admin authentication, current-admin, admin-list, and built-in role endpoints.

use std::collections::BTreeSet;

use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use serde_json::{Value, json};

use super::model::{iso, used_traffic};
use super::{
    PasarguardError, authenticate_pasarguard, can_read_all, is_owner, parse_form, parse_query,
    query_first, query_list, require_permission, store_error,
};
use crate::panel::api::{ApiState, RequestMeta};
use crate::store::{PanelAdminSummary, PasarguardUserRecord};

fn empty_limits() -> Value {
    json!({
        "max_users": null,
        "data_limit_min": null,
        "data_limit_max": null,
        "expire_min": null,
        "expire_max": null,
        "min_hwid_per_user": null,
        "max_hwid_per_user": null,
        "on_hold_timeout_min": null,
        "on_hold_timeout_max": null,
    })
}

fn role_features() -> Value {
    json!({
        "can_use_reset_strategy": true,
        "can_use_next_plan": true,
    })
}

fn role_access() -> Value {
    json!({
        "require_template": false,
        "allowed_template_ids": null,
        "allowed_group_ids": null,
    })
}

fn role_hwid(mode: &str) -> Value {
    json!({
        "mode": mode,
        "enabled": true,
        "forced": false,
        "require_hwid_for_manual_sub": false,
        "fallback_limit": null,
        "min_limit": null,
        "max_limit": null,
    })
}

fn scope_value(all: bool, own: bool) -> Value {
    if all {
        Value::Bool(true)
    } else if own {
        json!({ "scope": 1 })
    } else {
        Value::Null
    }
}

fn owner_permissions() -> Value {
    json!({
        "users": {
            "create": true,
            "read": { "scope": 2 },
            "read_simple": { "scope": 2 },
            "update": { "scope": 2 },
            "delete": { "scope": 2 },
            "reset_usage": { "scope": 2 },
            "revoke_sub": { "scope": 2 },
            "set_owner": true,
            "activate_next_plan": { "scope": 2 },
        },
        "admins": {
            "create": true,
            "read": true,
            "read_simple": true,
            "update": true,
            "delete": true,
            "reset_usage": true,
        },
        "nodes": {
            "create": true,
            "read": true,
            "read_simple": true,
            "update": true,
            "delete": true,
            "reconnect": true,
            "update_core": true,
            "logs": true,
            "stats": true,
        },
        "groups": {
            "create": true,
            "read": true,
            "read_simple": true,
            "update": true,
            "delete": true,
        },
        "hosts": { "create": true, "read": true, "update": true },
        "templates": {
            "create": true,
            "read": true,
            "read_simple": true,
            "update": true,
            "delete": true,
        },
        "client_templates": {
            "create": true,
            "read": true,
            "read_simple": true,
            "update": true,
            "delete": true,
        },
        "cores": {
            "create": true,
            "read": true,
            "read_simple": true,
            "update": true,
            "delete": true,
        },
        "settings": { "read": true, "read_general": true, "update": true },
        "system": { "read": true },
        "hwids": { "read": true, "delete": true },
        "admin_roles": {
            "create": true,
            "read": true,
            "read_simple": true,
            "update": true,
            "delete": true,
        },
        "api_keys": { "create": true },
    })
}

fn derived_permissions(permissions: &[String], own_permissions: &[String]) -> Value {
    let all = |scope: &str| {
        permissions
            .iter()
            .any(|value| value == "*" || value == scope)
    };
    let own = |scope: &str| own_permissions.iter().any(|value| value == scope);
    let read_all = all("subscriptions.read");
    let read_own = own("subscriptions.read");
    let write_all = all("subscriptions.write");
    let write_own = own("subscriptions.write");
    let admins_read = all("panel.admins.read");
    let admins_write = all("panel.admins.write");
    let nodes_read = all("nodes.read");
    let nodes_write = all("nodes.write");
    let templates_read = all("subscriptions.templates.read") || all("subscriptions.read");
    let templates_write = all("subscriptions.templates.write") || all("subscriptions.write");
    json!({
        "users": {
            "create": scope_value(write_all, write_own),
            "read": scope_value(read_all, read_own),
            "read_simple": scope_value(read_all, read_own),
            "update": scope_value(write_all, write_own),
            "delete": scope_value(write_all, write_own),
            "reset_usage": scope_value(write_all, write_own),
            "revoke_sub": scope_value(write_all, write_own),
            "set_owner": if write_all { Value::Bool(true) } else { Value::Null },
            "activate_next_plan": scope_value(write_all, write_own),
        },
        "admins": {
            "create": if admins_write { Value::Bool(true) } else { Value::Null },
            "read": if admins_read { Value::Bool(true) } else { Value::Null },
            "read_simple": if admins_read { Value::Bool(true) } else { Value::Null },
            "update": if admins_write { Value::Bool(true) } else { Value::Null },
            "delete": if admins_write { Value::Bool(true) } else { Value::Null },
            "reset_usage": if admins_write { Value::Bool(true) } else { Value::Null },
        },
        "nodes": {
            "create": if nodes_write { Value::Bool(true) } else { Value::Null },
            "read": if nodes_read { Value::Bool(true) } else { Value::Null },
            "read_simple": if nodes_read { Value::Bool(true) } else { Value::Null },
            "update": if nodes_write { Value::Bool(true) } else { Value::Null },
            "delete": if nodes_write { Value::Bool(true) } else { Value::Null },
            "reconnect": if nodes_write { Value::Bool(true) } else { Value::Null },
            "update_core": if nodes_write { Value::Bool(true) } else { Value::Null },
            "logs": if nodes_read { Value::Bool(true) } else { Value::Null },
            "stats": if nodes_read { Value::Bool(true) } else { Value::Null },
        },
        "groups": {
            "create": if write_all { Value::Bool(true) } else { Value::Null },
            "read": if read_all { Value::Bool(true) } else { Value::Null },
            "read_simple": scope_value(read_all, read_own),
            "update": if write_all { Value::Bool(true) } else { Value::Null },
            "delete": if write_all { Value::Bool(true) } else { Value::Null },
        },
        "hosts": { "create": null, "read": null, "update": null },
        "templates": {
            "create": if templates_write { Value::Bool(true) } else { Value::Null },
            "read": if templates_read { Value::Bool(true) } else { Value::Null },
            "read_simple": if templates_read { Value::Bool(true) } else { Value::Null },
            "update": if templates_write { Value::Bool(true) } else { Value::Null },
            "delete": if templates_write { Value::Bool(true) } else { Value::Null },
        },
        "client_templates": {
            "create": null,
            "read": null,
            "read_simple": null,
            "update": null,
            "delete": null,
        },
        "cores": {
            "create": null,
            "read": if nodes_read { Value::Bool(true) } else { Value::Null },
            "read_simple": if nodes_read { Value::Bool(true) } else { Value::Null },
            "update": null,
            "delete": null,
        },
        "settings": { "read": null, "read_general": true, "update": null },
        "system": { "read": true },
        "hwids": { "read": true, "delete": true },
        "admin_roles": {
            "create": if admins_write { Value::Bool(true) } else { Value::Null },
            "read": if admins_read { Value::Bool(true) } else { Value::Null },
            "read_simple": if admins_read { Value::Bool(true) } else { Value::Null },
            "update": if admins_write { Value::Bool(true) } else { Value::Null },
            "delete": if admins_write { Value::Bool(true) } else { Value::Null },
        },
        "api_keys": { "create": false },
    })
}

fn derived_role(permissions: &[String], own_permissions: &[String]) -> Value {
    let all_write = permissions
        .iter()
        .any(|value| value == "*" || value == "subscriptions.write");
    let (id, name) = if all_write {
        (2, "administrator")
    } else {
        (3, "operator")
    };
    json!({
        "id": id,
        "name": name,
        "is_owner": false,
        "permissions": derived_permissions(permissions, own_permissions),
        "limits": empty_limits(),
        "features": role_features(),
        "access": role_access(),
        "hwid": role_hwid("use_global"),
        "disabled_when_limited": false,
        "disconnect_users_when_limited": true,
        "disconnect_users_when_disabled": true,
    })
}

fn owner_role() -> Value {
    json!({
        "id": 1,
        "name": "owner",
        "is_owner": true,
        "permissions": owner_permissions(),
        "limits": empty_limits(),
        "features": role_features(),
        "access": role_access(),
        "hwid": role_hwid("use_global"),
        "disabled_when_limited": false,
        "disconnect_users_when_limited": true,
        "disconnect_users_when_disabled": true,
    })
}

fn built_in_roles() -> Vec<Value> {
    let administrator = derived_role(&["*".to_owned()], &[]);
    let operator_permissions = derived_permissions(
        &[],
        &[
            "subscriptions.read".to_owned(),
            "subscriptions.write".to_owned(),
        ],
    );
    let operator = json!({
        "id": 3,
        "name": "operator",
        "is_owner": false,
        "permissions": operator_permissions,
        "limits": empty_limits(),
        "features": role_features(),
        "access": role_access(),
        "hwid": role_hwid("use_global"),
        "disabled_when_limited": false,
        "disconnect_users_when_limited": true,
        "disconnect_users_when_disabled": true,
    });
    let mut admin = administrator;
    admin["id"] = json!(2);
    admin["name"] = json!("administrator");
    admin["is_owner"] = json!(false);
    vec![owner_role(), admin, operator]
}

fn role_response(role: &Value) -> Value {
    let mut out = role.clone();
    if let Some(object) = out.as_object_mut() {
        object.insert("created_at".into(), json!(iso(0)));
    }
    out
}

fn admin_usage(records: &[PasarguardUserRecord], admin_id: u64) -> (u64, u64, u64) {
    let mut total = 0u64;
    let mut used = 0u64;
    let mut lifetime = 0u64;
    for record in records
        .iter()
        .filter(|record| record.managed_by == Some(admin_id))
    {
        total = total.saturating_add(1);
        let traffic = used_traffic(record);
        used = used.saturating_add(traffic);
        lifetime = lifetime.saturating_add(record.reset_used_traffic.saturating_add(traffic));
    }
    (total, used, lifetime)
}

fn admin_details(
    admin: &PanelAdminSummary,
    permissions: &[String],
    own_permissions: &[String],
    records: &[PasarguardUserRecord],
) -> Value {
    let owner = admin.role == "owner"
        || permissions.iter().any(|value| value == "*")
        || admin.permissions.iter().any(|value| value == "*");
    let role = if owner {
        owner_role()
    } else {
        derived_role(permissions, own_permissions)
    };
    let (total_users, used, lifetime) = admin_usage(records, admin.admin_id);
    json!({
        "id": admin.admin_id,
        "username": &admin.username,
        "is_disabled": admin.disabled,
        "is_limited": false,
        "telegram_id": null,
        "discord_webhook": null,
        "sub_domain": null,
        "profile_title": null,
        "support_url": null,
        "notification_enable": null,
        "total_users": total_users,
        "used_traffic": used,
        "data_limit": null,
        "status": if admin.disabled { "disabled" } else { "active" },
        "sub_template": null,
        "lifetime_used_traffic": lifetime,
        "note": null,
        "role": role,
        "permission_overrides": null,
        "custom_variables": [],
    })
}

pub(crate) async fn admin_token(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    body: Bytes,
) -> Result<axum::Json<Value>, PasarguardError> {
    let fields = parse_form(&body)?;
    let username = fields.get("username").map(String::as_str).unwrap_or("");
    let password = fields.get("password").map(String::as_str).unwrap_or("");
    if username.is_empty() || password.is_empty() {
        return Err(PasarguardError::unprocessable(
            "username and password are required",
        ));
    }
    let totp_code = fields.get("totp_code").map(String::as_str);
    let response =
        super::super::login::authenticate_credentials(&state, &meta, username, password, totp_code)
            .await
            .map_err(|failure| {
                if failure.status == StatusCode::UNAUTHORIZED {
                    PasarguardError::unauthorized("Incorrect username or password")
                } else if failure.status == StatusCode::FORBIDDEN {
                    PasarguardError::forbidden("your account has been disabled")
                } else {
                    PasarguardError::new(failure.status, failure.message)
                }
            })?;
    Ok(axum::Json(json!({
        "access_token": response.token,
        "token_type": "bearer",
    })))
}

pub(crate) async fn get_current_admin(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    let admin = state
        .store
        .panel_admin_by_username(&principal.username)
        .await
        .map_err(store_error)?
        .ok_or_else(|| PasarguardError::unauthorized("Could not validate credentials"))?;
    let records = state
        .store
        .list_pasarguard_users()
        .await
        .map_err(store_error)?;
    Ok(axum::Json(admin_details(
        &admin,
        &principal.permissions,
        &principal.own_permissions,
        &records,
    )))
}

fn admin_status(admin: &PanelAdminSummary) -> &'static str {
    if admin.disabled { "disabled" } else { "active" }
}

pub(crate) async fn list_admins(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "panel.admins.read")?;
    if !can_read_all(&principal) && !principal.can_all("panel.admins.read") && !is_owner(&principal)
    {
        return Err(PasarguardError::forbidden("You're not allowed"));
    }
    let query = parse_query(uri.query())?;
    let ids: BTreeSet<u64> = query_list(&query, "ids")
        .into_iter()
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| PasarguardError::unprocessable("ids must be integers"))
        })
        .collect::<Result<_, _>>()?;
    let usernames: BTreeSet<String> = query_list(&query, "usernames").into_iter().collect();
    let username = query_first(&query, "username").unwrap_or("").to_lowercase();
    let records = state
        .store
        .list_pasarguard_users()
        .await
        .map_err(store_error)?;
    let mut admins = state.store.list_panel_admins().await.map_err(store_error)?;
    if !is_owner(&principal) {
        admins.retain(|admin| admin.role != "owner");
    }
    admins.retain(|admin| {
        (ids.is_empty() || ids.contains(&admin.admin_id))
            && (usernames.is_empty() || usernames.contains(&admin.username))
            && (username.is_empty() || admin.username.to_lowercase().contains(&username))
    });
    if let Some(sort) = query_first(&query, "sort").filter(|value| !value.is_empty()) {
        let sort = sort.to_owned();
        admins.sort_by(|left, right| match sort.as_str() {
            "-username" => right.username.cmp(&left.username),
            "created_at" => left.created_at.cmp(&right.created_at),
            "-created_at" => right.created_at.cmp(&left.created_at),
            _ => left.username.cmp(&right.username),
        });
    } else {
        admins.sort_by_key(|admin| admin.admin_id);
    }
    let active = admins
        .iter()
        .filter(|admin| admin_status(admin) == "active")
        .count();
    let disabled = admins
        .iter()
        .filter(|admin| admin_status(admin) == "disabled")
        .count();
    let total = admins.len();
    let offset = parse_offset(&query, "offset")?.unwrap_or(0);
    let limit = parse_offset(&query, "limit")?;
    let admins = admins
        .into_iter()
        .skip(offset)
        .take(limit.unwrap_or(usize::MAX))
        .map(|admin| admin_details(&admin, &admin.permissions, &admin.own_permissions, &records))
        .collect::<Vec<_>>();
    Ok(axum::Json(json!({
        "admins": admins,
        "total": total,
        "active": active,
        "disabled": disabled,
        "limited": 0,
    })))
}

pub(crate) async fn list_admins_simple(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    if !is_owner(&principal) && !principal.can_all("panel.admins.read") {
        return Err(PasarguardError::forbidden("You're not allowed"));
    }
    let query = parse_query(uri.query())?;
    let ids: BTreeSet<u64> = query_list(&query, "ids")
        .into_iter()
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| PasarguardError::unprocessable("ids must be integers"))
        })
        .collect::<Result<_, _>>()?;
    let usernames: BTreeSet<String> = query_list(&query, "usernames").into_iter().collect();
    let search = query_first(&query, "search").unwrap_or("").to_lowercase();
    let mut admins = state.store.list_panel_admins().await.map_err(store_error)?;
    if !is_owner(&principal) {
        admins.retain(|admin| admin.role != "owner");
    }
    admins.retain(|admin| {
        (ids.is_empty() || ids.contains(&admin.admin_id))
            && (usernames.is_empty() || usernames.contains(&admin.username))
            && (search.is_empty() || admin.username.to_lowercase().contains(&search))
    });
    admins.sort_by_key(|admin| admin.admin_id);
    let total = admins.len();
    let offset = parse_offset(&query, "offset")?.unwrap_or(0);
    let limit = parse_offset(&query, "limit")?;
    let admins = admins
        .into_iter()
        .skip(offset)
        .take(limit.unwrap_or(usize::MAX))
        .map(|admin| json!({ "id": admin.admin_id, "username": admin.username }))
        .collect::<Vec<_>>();
    Ok(axum::Json(json!({ "admins": admins, "total": total })))
}

pub(crate) async fn list_roles(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
) -> Result<axum::Json<Value>, PasarguardError> {
    let _principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    let query = parse_query(uri.query())?;
    let search = query_first(&query, "search").unwrap_or("").to_lowercase();
    let mut roles = built_in_roles()
        .into_iter()
        .filter(|role| {
            search.is_empty()
                || role["name"]
                    .as_str()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(&search)
        })
        .collect::<Vec<_>>();
    let total = roles.len();
    let offset = parse_offset(&query, "offset")?.unwrap_or(0);
    let limit = parse_offset(&query, "limit")?;
    roles = roles
        .into_iter()
        .skip(offset)
        .take(limit.unwrap_or(usize::MAX))
        .collect();
    Ok(axum::Json(json!({
        "roles": roles.iter().map(role_response).collect::<Vec<_>>(),
        "total": total,
    })))
}

pub(crate) async fn list_roles_simple(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<axum::Json<Value>, PasarguardError> {
    let _principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    let roles = built_in_roles()
        .into_iter()
        .map(|role| {
            json!({
                "id": role["id"],
                "name": role["name"],
                "is_owner": role["is_owner"],
            })
        })
        .collect::<Vec<_>>();
    Ok(axum::Json(json!({ "roles": roles, "total": roles.len() })))
}

pub(crate) async fn get_role(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(role_id): Path<i64>,
) -> Result<axum::Json<Value>, PasarguardError> {
    let _principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    built_in_roles()
        .into_iter()
        .find(|role| role["id"].as_i64() == Some(role_id))
        .map(|role| role_response(&role))
        .map(axum::Json)
        .ok_or_else(|| PasarguardError::not_found("Role not found"))
}

fn parse_offset(query: &[(String, String)], name: &str) -> Result<Option<usize>, PasarguardError> {
    let Some(value) = query_first(query, name) else {
        return Ok(None);
    };
    if value.is_empty() {
        return Ok(None);
    }
    value.parse::<usize>().map(Some).map_err(|_| {
        PasarguardError::unprocessable(format!("{name} must be a non-negative integer"))
    })
}
