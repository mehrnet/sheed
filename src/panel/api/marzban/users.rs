//! Marzban user CRUD, reset, revoke, usage, and expiry endpoints.

use std::cmp::Ordering;

use axum::body::Bytes;
use axum::extract::{Extension, OriginalUri, Path, State};
use axum::http::HeaderMap;
use serde_json::{Value, json};

use crate::billing::Subscription;
use crate::store::{NewPasarguardUser, PasarguardUserRecord, PasarguardUserUpdate};

use super::model;
use super::{
    MarzbanError, assign_access_group, authenticate_marzban, can_read_all, can_read_record,
    can_write_record, json_object, now, parse_query, query_all, query_first, require_permission,
    require_sudo, resolve_access_group, store_error,
};
use crate::panel::api::{ApiState, RequestMeta};

fn subscription_token() -> String {
    format!("{}{}", crate::id::new(), crate::id::new())
}

async fn load_user(state: &ApiState, username: &str) -> Result<PasarguardUserRecord, MarzbanError> {
    state
        .store
        .pasarguard_user(username)
        .await
        .map_err(store_error)?
        .ok_or_else(|| MarzbanError::not_found("User not found"))
}

fn ensure_read(
    principal: &crate::api::Principal,
    record: &PasarguardUserRecord,
) -> Result<(), MarzbanError> {
    if can_read_record(principal, record) {
        Ok(())
    } else {
        Err(MarzbanError::forbidden("You're not allowed"))
    }
}

fn ensure_write(
    principal: &crate::api::Principal,
    record: &PasarguardUserRecord,
) -> Result<(), MarzbanError> {
    if can_write_record(principal, record) {
        Ok(())
    } else {
        Err(MarzbanError::forbidden("You're not allowed"))
    }
}

async fn visible_records(
    state: &ApiState,
    principal: &crate::api::Principal,
) -> Result<Vec<PasarguardUserRecord>, MarzbanError> {
    let records = state
        .store
        .list_pasarguard_users()
        .await
        .map_err(store_error)?;
    Ok(records
        .into_iter()
        .filter(|record| can_read_record(principal, record))
        .collect())
}

pub(crate) async fn create_user(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let object = json_object(&body)?;
    let parsed = model::parse_user_create(&object)?;
    let access_group_id = resolve_access_group(&state, Some(&parsed.inbounds)).await?;
    let now = now();
    let id = state
        .store
        .next_subscription_id()
        .await
        .map_err(store_error)?;
    let mut subscription = Subscription::new(id);
    subscription
        .set_fixed_quota(Some(parsed.data_limit), Some(parsed.expire), now)
        .map_err(|error| store_error(error.into()))?;
    let record = state
        .store
        .create_pasarguard_user(NewPasarguardUser {
            username: parsed.username,
            subscription,
            subscription_token: subscription_token(),
            manager_id: principal.user_id,
            status: parsed.status,
            data_limit_reset_strategy: parsed.data_limit_reset_strategy,
            note: parsed.note,
            proxy_settings: parsed.proxies,
            marzban_inbounds: Some(parsed.inbounds),
            on_hold_timeout: parsed.on_hold_timeout,
            on_hold_expire_duration: parsed.on_hold_expire_duration,
            next_plan: parsed.next_plan,
            auto_delete_in_days: parsed.auto_delete_in_days,
            hwid_limit: None,
            created_at: now,
        })
        .await
        .map_err(store_error)?;
    let record = if let Some(access_group_id) = access_group_id.as_deref() {
        if let Err(error) =
            assign_access_group(&state, record.persisted.id, access_group_id, now).await
        {
            let _ = state
                .store
                .batch_delete_subscriptions(&[record.persisted.id], now)
                .await;
            return Err(error);
        }
        load_user(&state, &record.username).await?
    } else {
        record
    };
    Ok(axum::Json(model::user_response(
        &state.subscription_base_url(),
        &record,
        now,
    )))
}

pub(crate) async fn get_user(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.read")?;
    let record = load_user(&state, &username).await?;
    ensure_read(&principal, &record)?;
    Ok(axum::Json(model::user_response(
        &state.subscription_base_url(),
        &record,
        now(),
    )))
}

pub(crate) async fn get_users(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.read")?;
    let query = parse_query(uri.query())?;
    let now = now();
    let mut records = visible_records(&state, &principal).await?;
    if !can_read_all(&principal) {
        records.retain(|record| record.managed_by == Some(principal.user_id));
    }
    let usernames: std::collections::BTreeSet<&str> =
        query_all(&query, "username").into_iter().collect();
    if !usernames.is_empty() {
        records.retain(|record| usernames.contains(record.username.as_str()));
    }
    let admins: std::collections::BTreeSet<&str> = query_all(&query, "admin").into_iter().collect();
    if !admins.is_empty() {
        records.retain(|record| {
            record
                .manager_username
                .as_deref()
                .is_some_and(|name| admins.contains(name))
        });
    }
    if let Some(search) = query_first(&query, "search").filter(|value| !value.is_empty()) {
        let needle = search.to_lowercase();
        records.retain(|record| {
            record.username.to_lowercase().contains(&needle)
                || record
                    .note
                    .as_deref()
                    .is_some_and(|note| note.to_lowercase().contains(&needle))
        });
    }
    if let Some(status) = query_first(&query, "status").filter(|value| !value.is_empty()) {
        if !matches!(
            status,
            "active" | "disabled" | "limited" | "expired" | "on_hold"
        ) {
            return Err(MarzbanError::unprocessable("status is invalid"));
        }
        records.retain(|record| model::effective_status(record, now) == status);
    }
    if let Some(sort) = query_first(&query, "sort").filter(|value| !value.is_empty()) {
        apply_sort(&mut records, sort, now)?;
    }
    let total = records.len();
    let offset = parse_offset(&query, "offset")?.unwrap_or(0);
    let limit = parse_offset(&query, "limit")?;
    let page = records
        .into_iter()
        .skip(offset)
        .take(limit.unwrap_or(usize::MAX))
        .map(|record| model::user_response(&state.subscription_base_url(), &record, now))
        .collect::<Vec<_>>();
    Ok(axum::Json(json!({ "users": page, "total": total })))
}

fn parse_offset(query: &[(String, String)], name: &str) -> Result<Option<usize>, MarzbanError> {
    let Some(value) = query_first(query, name) else {
        return Ok(None);
    };
    value
        .parse::<usize>()
        .map(Some)
        .map_err(|_| MarzbanError::unprocessable(format!("{name} must be a non-negative integer")))
}

fn apply_sort(
    records: &mut [PasarguardUserRecord],
    sort: &str,
    now: u64,
) -> Result<(), MarzbanError> {
    let options = sort
        .split(',')
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if options.is_empty() {
        return Ok(());
    }
    for option in &options {
        let field = option.strip_prefix('-').unwrap_or(option);
        if !matches!(
            field,
            "username" | "used_traffic" | "data_limit" | "expire" | "created_at"
        ) {
            return Err(MarzbanError::bad_request(format!(
                "\"{option}\" is not a valid sort option"
            )));
        }
    }
    let keys = options
        .iter()
        .map(|option| {
            let descending = option.starts_with('-');
            let field = option.strip_prefix('-').unwrap_or(option).to_owned();
            (field, descending)
        })
        .collect::<Vec<_>>();
    records.sort_by(|left, right| {
        for (field, descending) in &keys {
            let order = compare_field(left, right, field, now);
            if order != Ordering::Equal {
                return if *descending { order.reverse() } else { order };
            }
        }
        Ordering::Equal
    });
    Ok(())
}

fn compare_field(
    left: &PasarguardUserRecord,
    right: &PasarguardUserRecord,
    field: &str,
    _now: u64,
) -> Ordering {
    match field {
        "username" => left.username.cmp(&right.username),
        "used_traffic" => model::used_traffic(left).cmp(&model::used_traffic(right)),
        "data_limit" => model::quota_bytes(left).cmp(&model::quota_bytes(right)),
        "expire" => model::quota_expiry(left).cmp(&model::quota_expiry(right)),
        "created_at" => left.created_at.cmp(&right.created_at),
        _ => Ordering::Equal,
    }
}

pub(crate) async fn modify_user(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(username): Path<String>,
    body: Bytes,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let record = load_user(&state, &username).await?;
    ensure_write(&principal, &record)?;
    let object = json_object(&body)?;
    let modify = model::parse_user_modify(&object)?;
    let requested_group = resolve_access_group(&state, modify.inbounds.as_ref()).await?;
    let update = model::build_update(&record, modify)?;
    let now = now();
    let Some(updated) = state
        .store
        .update_pasarguard_user(&username, update, now)
        .await
        .map_err(store_error)?
    else {
        return Err(MarzbanError::not_found("User not found"));
    };
    let updated = if let Some(group_id) = requested_group
        && record.access_group_id.as_deref() != Some(group_id.as_str())
    {
        assign_access_group(&state, updated.persisted.id, &group_id, now).await?;
        load_user(&state, &username).await?
    } else {
        updated
    };
    Ok(axum::Json(model::user_response(
        &state.subscription_base_url(),
        &updated,
        now,
    )))
}

pub(crate) async fn delete_user(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let record = load_user(&state, &username).await?;
    ensure_write(&principal, &record)?;
    state
        .store
        .batch_delete_subscriptions(&[record.persisted.id], now())
        .await
        .map_err(store_error)?;
    Ok(axum::Json(json!({ "detail": "User successfully deleted" })))
}

pub(crate) async fn reset_user_usage(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let record = load_user(&state, &username).await?;
    ensure_write(&principal, &record)?;
    let now = now();
    let Some(updated) = state
        .store
        .reset_pasarguard_user_usage(&username, now)
        .await
        .map_err(store_error)?
    else {
        return Err(MarzbanError::not_found("User not found"));
    };
    Ok(axum::Json(model::user_response(
        &state.subscription_base_url(),
        &updated,
        now,
    )))
}

pub(crate) async fn reset_all_users_usage(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    require_sudo(&principal)?;
    let records = state
        .store
        .list_pasarguard_users()
        .await
        .map_err(store_error)?;
    let now = now();
    for record in records {
        state
            .store
            .reset_pasarguard_user_usage(&record.username, now)
            .await
            .map_err(store_error)?;
    }
    Ok(axum::Json(json!({ "detail": "Users successfully reset." })))
}

pub(crate) async fn revoke_user_subscription(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let record = load_user(&state, &username).await?;
    ensure_write(&principal, &record)?;
    let now = now();
    let update = PasarguardUserUpdate {
        status: record.status.clone(),
        data_limit_reset_strategy: record.data_limit_reset_strategy.clone(),
        note: record.note.clone(),
        proxy_settings: model::revoke_proxies(&record.proxy_settings),
        marzban_inbounds: record.marzban_inbounds.clone(),
        on_hold_timeout: record.on_hold_timeout,
        on_hold_expire_duration: record.on_hold_expire_duration,
        next_plan: record.next_plan.clone(),
        auto_delete_in_days: record.auto_delete_in_days,
        hwid_limit: record.hwid_limit,
        quota_bytes: None,
        quota_expires_at: None,
    };
    state
        .store
        .update_pasarguard_user(&username, update, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| MarzbanError::not_found("User not found"))?;
    state
        .store
        .rotate_subscription_token(record.persisted.id, &subscription_token(), now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| MarzbanError::not_found("User not found"))?;
    let updated = load_user(&state, &username).await?;
    Ok(axum::Json(model::user_response(
        &state.subscription_base_url(),
        &updated,
        now,
    )))
}

pub(crate) async fn get_user_usage(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(username): Path<String>,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.read")?;
    let query = parse_query(uri.query())?;
    validate_usage_range(&query)?;
    let record = load_user(&state, &username).await?;
    ensure_read(&principal, &record)?;
    let used = model::used_traffic(&record);
    Ok(axum::Json(json!({
        "username": username,
        "usages": [{ "node_id": null, "node_name": "Master", "used_traffic": used }],
    })))
}

fn validate_usage_range(query: &[(String, String)]) -> Result<(), MarzbanError> {
    let mut start = None;
    let mut end = None;
    if let Some(value) = query_first(query, "start").filter(|value| !value.is_empty()) {
        start = Some(
            model::parse_datetime_str(value)
                .map_err(|_| MarzbanError::bad_request("Invalid date range or format"))?,
        );
    }
    if let Some(value) = query_first(query, "end").filter(|value| !value.is_empty()) {
        end = Some(
            model::parse_datetime_str(value)
                .map_err(|_| MarzbanError::bad_request("Invalid date range or format"))?,
        );
    }
    if let (Some(start), Some(end)) = (start, end)
        && end < start
    {
        return Err(MarzbanError::bad_request(
            "Start date must be before end date",
        ));
    }
    Ok(())
}

pub(crate) async fn get_users_usage(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.read")?;
    let query = parse_query(uri.query())?;
    validate_usage_range(&query)?;
    let records = visible_records(&state, &principal).await?;
    let total = records
        .iter()
        .map(model::used_traffic)
        .fold(0u64, u64::saturating_add);
    Ok(axum::Json(json!({
        "usages": [{ "node_id": null, "node_name": "Master", "used_traffic": total }],
    })))
}

fn expired_records(
    records: Vec<PasarguardUserRecord>,
    query: &[(String, String)],
    now: u64,
) -> Result<Vec<PasarguardUserRecord>, MarzbanError> {
    let after = query_first(query, "expired_after")
        .filter(|value| !value.is_empty())
        .map(|value| {
            model::parse_datetime_str(value)
                .map_err(|_| MarzbanError::bad_request("Invalid date range or format"))
        })
        .transpose()?
        .unwrap_or(0);
    let before = query_first(query, "expired_before")
        .filter(|value| !value.is_empty())
        .map(|value| {
            model::parse_datetime_str(value)
                .map_err(|_| MarzbanError::bad_request("Invalid date range or format"))
        })
        .transpose()?
        .unwrap_or(now);
    if before < after {
        return Err(MarzbanError::bad_request(
            "Start date must be before end date",
        ));
    }
    Ok(records
        .into_iter()
        .filter(|record| {
            matches!(model::effective_status(record, now), "expired" | "limited")
                && model::quota_expiry(record)
                    .is_some_and(|expire| after <= expire && expire <= before)
        })
        .collect())
}

pub(crate) async fn get_expired_users(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.read")?;
    let query = parse_query(uri.query())?;
    let records = visible_records(&state, &principal).await?;
    let usernames = expired_records(records, &query, now())?
        .into_iter()
        .map(|record| record.username)
        .collect::<Vec<_>>();
    Ok(axum::Json(json!(usernames)))
}

pub(crate) async fn delete_expired_users(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let query = parse_query(uri.query())?;
    let records = visible_records(&state, &principal).await?;
    let expired = expired_records(records, &query, now())?;
    if expired.is_empty() {
        return Err(MarzbanError::not_found(
            "No expired users found in the specified date range",
        ));
    }
    let usernames = expired
        .iter()
        .map(|record| record.username.clone())
        .collect::<Vec<_>>();
    let ids = expired
        .iter()
        .map(|record| record.persisted.id)
        .collect::<Vec<_>>();
    state
        .store
        .batch_delete_subscriptions(&ids, now())
        .await
        .map_err(store_error)?;
    Ok(axum::Json(json!(usernames)))
}

pub(crate) async fn set_user_owner(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(username): Path<String>,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    require_sudo(&principal)?;
    let query = parse_query(uri.query())?;
    let admin_username = query_first(&query, "admin_username")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| MarzbanError::unprocessable("admin_username is required"))?;
    let admin = state
        .store
        .panel_admin_by_username(admin_username)
        .await
        .map_err(store_error)?
        .ok_or_else(|| MarzbanError::not_found("Admin not found"))?;
    if load_user(&state, &username).await.is_err() {
        return Err(MarzbanError::not_found("User not found"));
    }
    let now = now();
    state
        .store
        .set_pasarguard_user_owner(&username, admin.admin_id, now)
        .await
        .map_err(store_error)?;
    let updated = load_user(&state, &username).await?;
    Ok(axum::Json(model::user_response(
        &state.subscription_base_url(),
        &updated,
        now,
    )))
}

pub(crate) async fn activate_next_plan(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let record = load_user(&state, &username).await?;
    ensure_write(&principal, &record)?;
    let Some(next_plan) = record.next_plan.as_ref().and_then(Value::as_object) else {
        return Err(MarzbanError::not_found("User doesn't have next plan"));
    };
    let next_limit = next_plan
        .get("data_limit")
        .and_then(Value::as_u64)
        .filter(|value| *value > 0);
    let next_expire = next_plan
        .get("expire")
        .and_then(Value::as_u64)
        .filter(|value| *value > 0);
    let add_remaining = next_plan
        .get("add_remaining_traffic")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let used = model::used_traffic(&record);
    let remaining = model::quota_bytes(&record)
        .map(|limit| limit.saturating_sub(used.min(limit)))
        .unwrap_or(0);
    let new_limit = next_limit.map(|limit| {
        if add_remaining {
            limit
        } else {
            limit.saturating_add(remaining)
        }
    });
    let now = now();
    let reset = state
        .store
        .reset_pasarguard_user_usage(&username, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| MarzbanError::not_found("User not found"))?;
    let update = PasarguardUserUpdate {
        status: "active".into(),
        data_limit_reset_strategy: reset.data_limit_reset_strategy.clone(),
        note: reset.note.clone(),
        proxy_settings: reset.proxy_settings.clone(),
        marzban_inbounds: reset.marzban_inbounds.clone(),
        on_hold_timeout: reset.on_hold_timeout,
        on_hold_expire_duration: reset.on_hold_expire_duration,
        next_plan: None,
        auto_delete_in_days: reset.auto_delete_in_days,
        hwid_limit: reset.hwid_limit,
        quota_bytes: Some(new_limit),
        quota_expires_at: Some(next_expire),
    };
    let updated = state
        .store
        .update_pasarguard_user(&username, update, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| MarzbanError::not_found("User not found"))?;
    Ok(axum::Json(model::user_response(
        &state.subscription_base_url(),
        &updated,
        now,
    )))
}
