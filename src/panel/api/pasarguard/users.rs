//! PasarGuard user CRUD, quota, usage, subscription-update, and bulk endpoints.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap};

use axum::body::Bytes;
use axum::extract::{Extension, OriginalUri, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::billing::Subscription;
use crate::store::{NewPasarguardUser, PasarguardUserRecord, PasarguardUserUpdate};

use super::model;
use super::{
    PasarguardError, assign_access_group, authenticate_pasarguard, can_read_all, can_read_record,
    can_write_all, can_write_record, group_ids_for, is_owner, json_object, now, parse_query,
    query_first, query_list, require_permission, resolve_group_ids, store_error,
};
use crate::panel::api::{ApiState, RequestMeta};

#[derive(Debug, Clone)]
enum UserLookup {
    Username(String),
    Id(u64),
}

fn lookup_target(params: &HashMap<String, String>) -> Result<UserLookup, PasarguardError> {
    if let Some(username) = params.get("username").filter(|value| !value.is_empty()) {
        return Ok(UserLookup::Username(username.clone()));
    }
    if let Some(id) = params.get("user_id") {
        let id = id
            .parse::<u64>()
            .map_err(|_| PasarguardError::unprocessable("user_id must be an integer"))?;
        return Ok(UserLookup::Id(id));
    }
    Err(PasarguardError::unprocessable("user identifier is missing"))
}

fn subscription_token() -> String {
    format!("{}{}", crate::id::new(), crate::id::new())
}

async fn load_record(
    state: &ApiState,
    lookup: &UserLookup,
) -> Result<PasarguardUserRecord, PasarguardError> {
    let record = match lookup {
        UserLookup::Username(username) => state
            .store
            .pasarguard_user(username)
            .await
            .map_err(store_error)?,
        UserLookup::Id(id) => state
            .store
            .pasarguard_user_by_id(*id)
            .await
            .map_err(store_error)?,
    };
    record.ok_or_else(|| PasarguardError::not_found("User not found"))
}

fn lookup_from_record(record: &PasarguardUserRecord) -> UserLookup {
    UserLookup::Username(record.username.clone())
}

fn ensure_read(
    principal: &crate::api::Principal,
    record: &PasarguardUserRecord,
) -> Result<(), PasarguardError> {
    if can_read_record(principal, record) {
        Ok(())
    } else {
        Err(PasarguardError::forbidden("You're not allowed"))
    }
}

fn ensure_write(
    principal: &crate::api::Principal,
    record: &PasarguardUserRecord,
) -> Result<(), PasarguardError> {
    if can_write_record(principal, record) {
        Ok(())
    } else {
        Err(PasarguardError::forbidden("You're not allowed"))
    }
}

async fn visible_records(
    state: &ApiState,
    principal: &crate::api::Principal,
) -> Result<Vec<PasarguardUserRecord>, PasarguardError> {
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

async fn user_response(
    state: &ApiState,
    record: &PasarguardUserRecord,
    now: u64,
) -> Result<Value, PasarguardError> {
    let groups = state
        .store
        .list_pasarguard_groups(now)
        .await
        .map_err(store_error)?;
    Ok(model::user_response(
        &state.subscription_base_url(),
        record,
        &group_ids_for(record, &groups),
        now,
    ))
}

async fn set_status(
    state: &ApiState,
    record: &PasarguardUserRecord,
    status: &str,
    now: u64,
) -> Result<PasarguardUserRecord, PasarguardError> {
    let update = PasarguardUserUpdate {
        status: status.to_owned(),
        data_limit_reset_strategy: record.data_limit_reset_strategy.clone(),
        note: record.note.clone(),
        proxy_settings: record.proxy_settings.clone(),
        marzban_inbounds: record.marzban_inbounds.clone(),
        on_hold_timeout: if status == "active" {
            None
        } else {
            record.on_hold_timeout
        },
        on_hold_expire_duration: if status == "active" {
            None
        } else {
            record.on_hold_expire_duration
        },
        next_plan: record.next_plan.clone(),
        auto_delete_in_days: record.auto_delete_in_days,
        hwid_limit: record.hwid_limit,
        quota_bytes: None,
        quota_expires_at: if status == "on_hold" {
            Some(None)
        } else {
            None
        },
    };
    state
        .store
        .update_pasarguard_user(&record.username, update, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| PasarguardError::not_found("User not found"))
}

async fn revoke_record(
    state: &ApiState,
    record: &PasarguardUserRecord,
    now: u64,
) -> Result<PasarguardUserRecord, PasarguardError> {
    let update = PasarguardUserUpdate {
        status: record.status.clone(),
        data_limit_reset_strategy: record.data_limit_reset_strategy.clone(),
        note: record.note.clone(),
        proxy_settings: model::revoke_proxy_settings(&record.proxy_settings),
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
        .update_pasarguard_user(&record.username, update, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| PasarguardError::not_found("User not found"))?;
    state
        .store
        .rotate_subscription_token(record.persisted.id, &subscription_token(), now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| PasarguardError::not_found("User not found"))?;
    load_record(state, &lookup_from_record(record)).await
}

pub(crate) async fn create_user(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, axum::Json<Value>), PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let object = json_object(&body)?;
    let parsed = model::parse_user_create(&object)?;
    let now = now();
    let requested_group = resolve_group_ids(&state, &parsed.group_ids, now).await?;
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
            proxy_settings: parsed.proxy_settings,
            marzban_inbounds: None,
            on_hold_timeout: parsed.on_hold_timeout,
            on_hold_expire_duration: parsed.on_hold_expire_duration,
            next_plan: parsed.next_plan,
            auto_delete_in_days: parsed.auto_delete_in_days,
            hwid_limit: parsed.hwid_limit,
            created_at: now,
        })
        .await
        .map_err(store_error)?;
    let record = if let Some(group) = requested_group {
        if let Err(error) =
            assign_access_group(&state, record.persisted.id, &group.access_group_id, now).await
        {
            let _ = state
                .store
                .batch_delete_subscriptions(&[record.persisted.id], now)
                .await;
            return Err(error);
        }
        load_record(&state, &lookup_from_record(&record)).await?
    } else {
        record
    };
    Ok((
        StatusCode::CREATED,
        axum::Json(user_response(&state, &record, now).await?),
    ))
}

pub(crate) async fn get_user(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.read")?;
    let lookup = lookup_target(&params)?;
    let record = load_record(&state, &lookup).await?;
    ensure_read(&principal, &record)?;
    let now = now();
    Ok(axum::Json(user_response(&state, &record, now).await?))
}

pub(crate) async fn get_users(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.read")?;
    let query = parse_query(uri.query())?;
    let now = now();
    let mut records = visible_records(&state, &principal).await?;
    if !can_read_all(&principal) {
        records.retain(|record| record.managed_by == Some(principal.user_id));
    }
    let ids: BTreeSet<u64> = query_list(&query, "ids")
        .into_iter()
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| PasarguardError::unprocessable("ids must be integers"))
        })
        .collect::<Result<_, _>>()?;
    if !ids.is_empty() {
        records.retain(|record| ids.contains(&record.persisted.id));
    }
    let usernames: BTreeSet<String> = query_list(&query, "username")
        .into_iter()
        .chain(query_list(&query, "usernames"))
        .collect();
    if !usernames.is_empty() {
        records.retain(|record| usernames.contains(&record.username));
    }
    let admins: BTreeSet<String> = query_list(&query, "admin").into_iter().collect();
    if !admins.is_empty() {
        records.retain(|record| {
            record
                .manager_username
                .as_deref()
                .is_some_and(|name| admins.contains(name))
        });
    }
    let admin_ids: BTreeSet<u64> = query_list(&query, "admin_ids")
        .into_iter()
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| PasarguardError::unprocessable("admin_ids must be integers"))
        })
        .collect::<Result<_, _>>()?;
    if !admin_ids.is_empty() {
        records.retain(|record| record.managed_by.is_some_and(|id| admin_ids.contains(&id)));
    }
    let group_ids: BTreeSet<i64> = query_list(&query, "group")
        .into_iter()
        .map(|value| {
            value
                .parse::<i64>()
                .map_err(|_| PasarguardError::unprocessable("group must be integers"))
        })
        .collect::<Result<_, _>>()?;
    let groups = state
        .store
        .list_pasarguard_groups(now)
        .await
        .map_err(store_error)?;
    if !group_ids.is_empty() {
        let allowed_groups: BTreeSet<&str> = groups
            .iter()
            .filter(|group| group_ids.contains(&group.group_id))
            .map(|group| group.access_group_id.as_str())
            .collect();
        records.retain(|record| {
            record
                .access_group_id
                .as_deref()
                .is_some_and(|group| allowed_groups.contains(group))
        });
    }
    if query_first(&query, "no_group").is_some_and(parse_bool) {
        records.retain(|record| record.access_group_id.is_none());
    }
    if let Some(search) = query_first(&query, "search").filter(|value| !value.is_empty()) {
        let needle = search.to_lowercase();
        records.retain(|record| {
            record.username.to_lowercase().contains(&needle)
                || record.persisted.id.to_string().contains(&needle)
                || record
                    .note
                    .as_deref()
                    .is_some_and(|note| note.to_lowercase().contains(&needle))
        });
    }
    let statuses = query_list(&query, "status");
    for status in &statuses {
        if !matches!(
            status.as_str(),
            "active" | "disabled" | "limited" | "expired" | "on_hold"
        ) {
            return Err(PasarguardError::unprocessable("status is invalid"));
        }
    }
    if !statuses.is_empty() {
        records.retain(|record| {
            statuses
                .iter()
                .any(|status| status == model::effective_status(record, now))
        });
    }
    let strategies = query_list(&query, "data_limit_reset_strategy");
    if !strategies.is_empty() {
        records.retain(|record| strategies.contains(&record.data_limit_reset_strategy));
    }
    if let Some(value) = query_first(&query, "data_limit_min").filter(|value| !value.is_empty()) {
        let min = value
            .parse::<u64>()
            .map_err(|_| PasarguardError::unprocessable("data_limit_min must be an integer"))?;
        records.retain(|record| model::quota_bytes(record).is_some_and(|bytes| bytes >= min));
    }
    if let Some(value) = query_first(&query, "data_limit_max").filter(|value| !value.is_empty()) {
        let max = value
            .parse::<u64>()
            .map_err(|_| PasarguardError::unprocessable("data_limit_max must be an integer"))?;
        records.retain(|record| model::quota_bytes(record).is_some_and(|bytes| bytes <= max));
    }
    if query_first(&query, "no_data_limit").is_some_and(parse_bool) {
        records.retain(|record| model::quota_bytes(record).is_none());
    }
    if query_first(&query, "no_expire").is_some_and(parse_bool) {
        records.retain(|record| model::quota_expiry(record).is_none());
    }
    let expire_after = parse_query_datetime(&query, "expire_after")?;
    let expire_before = parse_query_datetime(&query, "expire_before")?;
    if let Some(after) = expire_after {
        records.retain(|record| model::quota_expiry(record).is_some_and(|expiry| expiry >= after));
    }
    if let Some(before) = expire_before {
        records.retain(|record| model::quota_expiry(record).is_some_and(|expiry| expiry <= before));
    }
    let sort = query_list(&query, "sort");
    if !sort.is_empty() {
        apply_sort(&mut records, &sort);
    } else {
        records.sort_by_key(|record| record.persisted.id);
    }
    let total = records.len();
    let offset = parse_offset(&query, "offset")?.unwrap_or(0);
    let limit = parse_offset(&query, "limit")?;
    let page = records
        .into_iter()
        .skip(offset)
        .take(limit.unwrap_or(usize::MAX))
        .map(|record| {
            model::user_response(
                &state.subscription_base_url(),
                &record,
                &group_ids_for(&record, &groups),
                now,
            )
        })
        .collect::<Vec<_>>();
    Ok(axum::Json(json!({ "users": page, "total": total })))
}

pub(crate) async fn get_users_simple(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.read")?;
    let query = parse_query(uri.query())?;
    let mut records = visible_records(&state, &principal).await?;
    if !can_read_all(&principal) {
        records.retain(|record| record.managed_by == Some(principal.user_id));
    }
    let ids: BTreeSet<u64> = query_list(&query, "ids")
        .into_iter()
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| PasarguardError::unprocessable("ids must be integers"))
        })
        .collect::<Result<_, _>>()?;
    if !ids.is_empty() {
        records.retain(|record| ids.contains(&record.persisted.id));
    }
    let usernames: BTreeSet<String> = query_list(&query, "usernames").into_iter().collect();
    if !usernames.is_empty() {
        records.retain(|record| usernames.contains(&record.username));
    }
    if let Some(search) = query_first(&query, "search").filter(|value| !value.is_empty()) {
        let needle = search.to_lowercase();
        records.retain(|record| record.username.to_lowercase().contains(&needle));
    }
    records.sort_by_key(|record| record.persisted.id);
    let total = records.len();
    let offset = parse_offset(&query, "offset")?.unwrap_or(0);
    let limit = parse_offset(&query, "limit")?;
    let users = records
        .into_iter()
        .skip(offset)
        .take(limit.unwrap_or(usize::MAX))
        .map(|record| json!({ "id": record.persisted.id, "username": record.username }))
        .collect::<Vec<_>>();
    Ok(axum::Json(json!({ "users": users, "total": total })))
}

fn parse_bool(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn parse_query_datetime(
    query: &[(String, String)],
    name: &str,
) -> Result<Option<u64>, PasarguardError> {
    let Some(value) = query_first(query, name).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    model::parse_datetime_str(value)
        .map(Some)
        .map_err(|_| PasarguardError::bad_request("Invalid date range or format"))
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

fn apply_sort(records: &mut [PasarguardUserRecord], options: &[String]) {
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
            let order = compare_field(left, right, field);
            if order != Ordering::Equal {
                return if *descending { order.reverse() } else { order };
            }
        }
        left.persisted.id.cmp(&right.persisted.id)
    });
}

fn compare_field(
    left: &PasarguardUserRecord,
    right: &PasarguardUserRecord,
    field: &str,
) -> Ordering {
    match field {
        "username" => left.username.cmp(&right.username),
        "used_traffic" | "lifetime_used_traffic" => {
            model::used_traffic(left).cmp(&model::used_traffic(right))
        }
        "data_limit" => model::quota_bytes(left).cmp(&model::quota_bytes(right)),
        "expire" => model::quota_expiry(left).cmp(&model::quota_expiry(right)),
        "edit_at" => left.updated_at.cmp(&right.updated_at),
        "online_at" | "hwid_count" => Ordering::Equal,
        _ => left.created_at.cmp(&right.created_at),
    }
}

pub(crate) async fn modify_user(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
    body: Bytes,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let lookup = lookup_target(&params)?;
    let record = load_record(&state, &lookup).await?;
    ensure_write(&principal, &record)?;
    let object = json_object(&body)?;
    let modify = model::parse_user_modify(&object)?;
    let now = now();
    let requested_group = if let Some(group_ids) = modify.group_ids.as_ref() {
        resolve_group_ids(&state, group_ids, now).await?
    } else {
        None
    };
    let update = model::build_update(&record, modify)?;
    let Some(updated) = state
        .store
        .update_pasarguard_user(&record.username, update, now)
        .await
        .map_err(store_error)?
    else {
        return Err(PasarguardError::not_found("User not found"));
    };
    let updated = if let Some(group) = requested_group
        && record.access_group_id.as_deref() != Some(group.access_group_id.as_str())
    {
        assign_access_group(&state, updated.persisted.id, &group.access_group_id, now).await?;
        state
            .store
            .clear_pasarguard_marzban_inbounds(&record.username)
            .await
            .map_err(store_error)?;
        load_record(&state, &lookup_from_record(&updated)).await?
    } else {
        updated
    };
    Ok(axum::Json(user_response(&state, &updated, now).await?))
}

pub(crate) async fn delete_user(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let lookup = lookup_target(&params)?;
    let record = load_record(&state, &lookup).await?;
    ensure_write(&principal, &record)?;
    state
        .store
        .batch_delete_subscriptions(&[record.persisted.id], now())
        .await
        .map_err(store_error)?;
    Ok(axum::Json(json!({ "detail": "User successfully deleted" })))
}

pub(crate) async fn set_user_disabled(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
    body: Bytes,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let lookup = lookup_target(&params)?;
    let record = load_record(&state, &lookup).await?;
    ensure_write(&principal, &record)?;
    let object = json_object(&body)?;
    let disabled = object
        .get("disabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| PasarguardError::unprocessable("disabled must be a boolean"))?;
    let now = now();
    let status = if disabled {
        "disabled"
    } else if record.status == "disabled" {
        "active"
    } else {
        record.status.as_str()
    };
    let updated = set_status(&state, &record, status, now).await?;
    Ok(axum::Json(user_response(&state, &updated, now).await?))
}

pub(crate) async fn reset_user_usage(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let lookup = lookup_target(&params)?;
    let record = load_record(&state, &lookup).await?;
    ensure_write(&principal, &record)?;
    let now = now();
    let updated = state
        .store
        .reset_pasarguard_user_usage(&record.username, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| PasarguardError::not_found("User not found"))?;
    Ok(axum::Json(user_response(&state, &updated, now).await?))
}

pub(crate) async fn reset_all_users_usage(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    if !can_write_all(&principal) {
        return Err(PasarguardError::forbidden("You're not allowed"));
    }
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
    Path(params): Path<HashMap<String, String>>,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let lookup = lookup_target(&params)?;
    let record = load_record(&state, &lookup).await?;
    ensure_write(&principal, &record)?;
    let now = now();
    let updated = revoke_record(&state, &record, now).await?;
    Ok(axum::Json(user_response(&state, &updated, now).await?))
}

pub(crate) async fn get_user_usage(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.read")?;
    let lookup = lookup_target(&params)?;
    let record = load_record(&state, &lookup).await?;
    ensure_read(&principal, &record)?;
    let query = parse_query(uri.query())?;
    let now = now();
    Ok(axum::Json(usage_stats_response(
        model::used_traffic(&record),
        &query,
        now,
    )?))
}

pub(crate) async fn get_users_usage(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.read")?;
    let query = parse_query(uri.query())?;
    let now = now();
    let mut records = visible_records(&state, &principal).await?;
    if !can_read_all(&principal) {
        records.retain(|record| record.managed_by == Some(principal.user_id));
    }
    let total = records
        .iter()
        .map(model::used_traffic)
        .fold(0u64, u64::saturating_add);
    Ok(axum::Json(usage_stats_response(total, &query, now)?))
}

fn usage_stats_response(
    used: u64,
    query: &[(String, String)],
    now: u64,
) -> Result<Value, PasarguardError> {
    let end = match query_first(query, "end").filter(|value| !value.is_empty()) {
        Some(value) => model::parse_datetime_str(value)
            .map_err(|_| PasarguardError::bad_request("Invalid date range or format"))?,
        None => now,
    };
    let start = match query_first(query, "start").filter(|value| !value.is_empty()) {
        Some(value) => model::parse_datetime_str(value)
            .map_err(|_| PasarguardError::bad_request("Invalid date range or format"))?,
        None => end.saturating_sub(24 * 3600),
    };
    if end < start {
        return Err(PasarguardError::bad_request(
            "Start date must be before end date",
        ));
    }
    let period = query_first(query, "period").unwrap_or("hour");
    if !matches!(period, "minute" | "hour" | "day" | "month") {
        return Err(PasarguardError::unprocessable("period is invalid"));
    }
    Ok(json!({
        "period": period,
        "start": model::iso(start),
        "end": model::iso(end),
        "stats": {
            "-1": [{ "period_start": model::iso(start), "total_traffic": used }]
        },
    }))
}

pub(crate) async fn get_user_sub_update(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.read")?;
    let lookup = lookup_target(&params)?;
    let record = load_record(&state, &lookup).await?;
    ensure_read(&principal, &record)?;
    let query = parse_query(uri.query())?;
    let offset = parse_offset(&query, "offset")?.unwrap_or(0);
    let limit = parse_offset(&query, "limit")?.unwrap_or(10).clamp(1, 200);
    let (updates, count) = state
        .store
        .list_subscription_updates(record.persisted.id, offset, limit)
        .await
        .map_err(store_error)?;
    let updates = updates
        .into_iter()
        .map(|update| {
            json!({
                "created_at": model::iso(update.created_at),
                "user_agent": update.user_agent,
                "ip": update.ip,
                "hwid": update.hwid,
            })
        })
        .collect::<Vec<_>>();
    Ok(axum::Json(json!({
        "updates": updates,
        "count": count,
    })))
}

pub(crate) async fn get_user_hwids(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.read")?;
    let lookup = lookup_target(&params)?;
    let record = load_record(&state, &lookup).await?;
    ensure_read(&principal, &record)?;
    Ok(axum::Json(json!({ "hwids": [], "count": 0 })))
}

pub(crate) async fn reset_user_hwids(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let lookup = lookup_target(&params)?;
    let record = load_record(&state, &lookup).await?;
    ensure_write(&principal, &record)?;
    Ok(axum::Json(json!({ "hwids": [], "count": 0 })))
}

pub(crate) async fn set_user_owner(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    if !can_write_all(&principal) && !is_owner(&principal) {
        return Err(PasarguardError::forbidden("You're not allowed"));
    }
    let lookup = lookup_target(&params)?;
    let record = load_record(&state, &lookup).await?;
    let query = parse_query(uri.query())?;
    let admin_username = query_first(&query, "admin_username")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| PasarguardError::unprocessable("admin_username is required"))?;
    let admin = state
        .store
        .panel_admin_by_username(admin_username)
        .await
        .map_err(store_error)?
        .ok_or_else(|| PasarguardError::not_found("Admin not found"))?;
    let now = now();
    state
        .store
        .set_pasarguard_user_owner(&record.username, admin.admin_id, now)
        .await
        .map_err(store_error)?;
    let updated = load_record(&state, &lookup_from_record(&record)).await?;
    Ok(axum::Json(user_response(&state, &updated, now).await?))
}

pub(crate) async fn activate_next_plan(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let lookup = lookup_target(&params)?;
    let record = load_record(&state, &lookup).await?;
    ensure_write(&principal, &record)?;
    let Some(next_plan) = record.next_plan.as_ref().and_then(Value::as_object) else {
        return Err(PasarguardError::not_found("User doesn't have next plan"));
    };
    if next_plan
        .get("user_template_id")
        .is_some_and(|value| !value.is_null())
    {
        return Err(PasarguardError::unprocessable(
            "user templates are not supported by this facade",
        ));
    }
    let next_limit = next_plan.get("data_limit").and_then(Value::as_u64);
    let next_expire_duration = next_plan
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
        if add_remaining && limit > 0 {
            limit.saturating_add(remaining)
        } else {
            limit
        }
    });
    let new_limit = new_limit.filter(|value| *value > 0);
    let now = now();
    let new_expire = next_expire_duration.map(|duration| now.saturating_add(duration));
    let reset = state
        .store
        .reset_pasarguard_user_usage(&record.username, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| PasarguardError::not_found("User not found"))?;
    let update = PasarguardUserUpdate {
        status: "active".into(),
        data_limit_reset_strategy: reset.data_limit_reset_strategy.clone(),
        note: reset.note.clone(),
        proxy_settings: reset.proxy_settings.clone(),
        marzban_inbounds: reset.marzban_inbounds.clone(),
        on_hold_timeout: None,
        on_hold_expire_duration: None,
        next_plan: None,
        auto_delete_in_days: reset.auto_delete_in_days,
        hwid_limit: reset.hwid_limit,
        quota_bytes: Some(new_limit),
        quota_expires_at: Some(new_expire),
    };
    let updated = state
        .store
        .update_pasarguard_user(&record.username, update, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| PasarguardError::not_found("User not found"))?;
    Ok(axum::Json(user_response(&state, &updated, now).await?))
}

fn expired_records(
    records: Vec<PasarguardUserRecord>,
    query: &[(String, String)],
    now: u64,
) -> Result<Vec<PasarguardUserRecord>, PasarguardError> {
    let target = query_first(query, "target").unwrap_or("expired");
    if !matches!(
        target,
        "expired" | "limited" | "on_hold" | "disabled" | "inactive"
    ) {
        return Err(PasarguardError::unprocessable("target is invalid"));
    }
    let after = parse_query_datetime(query, "expired_after")?.unwrap_or(0);
    let before = parse_query_datetime(query, "expired_before")?.unwrap_or(now);
    if before < after {
        return Err(PasarguardError::bad_request(
            "Start date must be before end date",
        ));
    }
    Ok(records
        .into_iter()
        .filter(|record| {
            let status = model::effective_status(record, now);
            let matches_target = match target {
                "expired" => status == "expired",
                "limited" => status == "limited",
                "on_hold" => status == "on_hold",
                "disabled" => status == "disabled",
                "inactive" => matches!(status, "disabled" | "expired" | "limited"),
                _ => false,
            };
            if !matches_target {
                return false;
            }
            let at = if target == "expired" {
                model::quota_expiry(record).unwrap_or(record.updated_at)
            } else {
                record.updated_at
            };
            after <= at && at <= before
        })
        .collect())
}

pub(crate) async fn get_expired_users(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.read")?;
    let query = parse_query(uri.query())?;
    let records = visible_records(&state, &principal).await?;
    let records = expired_records(records, &query, now())?;
    Ok(axum::Json(json!(
        records
            .into_iter()
            .map(|record| record.username)
            .collect::<Vec<_>>()
    )))
}

pub(crate) async fn delete_expired_users(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    if !can_write_all(&principal) {
        return Err(PasarguardError::forbidden("You're not allowed"));
    }
    let query = parse_query(uri.query())?;
    let records = state
        .store
        .list_pasarguard_users()
        .await
        .map_err(store_error)?;
    let expired = expired_records(records, &query, now())?;
    if expired.is_empty() {
        return Ok(axum::Json(json!({ "users": [], "count": 0 })));
    }
    if query_first(&query, "dry_run").is_some_and(parse_bool) {
        let users = expired
            .iter()
            .map(|record| record.username.clone())
            .collect::<Vec<_>>();
        let count = users.len();
        return Ok(axum::Json(json!({ "users": users, "count": count })));
    }
    let usernames = expired
        .iter()
        .map(|record| record.username.clone())
        .collect::<Vec<_>>();
    let ids = expired
        .iter()
        .map(|record| record.persisted.id)
        .collect::<Vec<_>>();
    let count = usernames.len();
    state
        .store
        .batch_delete_subscriptions(&ids, now())
        .await
        .map_err(store_error)?;
    Ok(axum::Json(json!({ "users": usernames, "count": count })))
}

fn parse_bulk_ids(body: &Bytes) -> Result<Vec<u64>, PasarguardError> {
    let object = json_object(body)?;
    let array = object
        .get("ids")
        .and_then(Value::as_array)
        .ok_or_else(|| PasarguardError::unprocessable("ids must be an array"))?;
    let mut ids = Vec::new();
    for item in array {
        let id = item
            .as_u64()
            .ok_or_else(|| PasarguardError::unprocessable("ids must be integers"))?;
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    if ids.is_empty() {
        return Err(PasarguardError::unprocessable("select at least one user"));
    }
    Ok(ids)
}

async fn load_bulk_records(
    state: &ApiState,
    principal: &crate::api::Principal,
    ids: &[u64],
) -> Result<Vec<PasarguardUserRecord>, PasarguardError> {
    let mut records = Vec::with_capacity(ids.len());
    for id in ids {
        let record = state
            .store
            .pasarguard_user_by_id(*id)
            .await
            .map_err(store_error)?
            .ok_or_else(|| PasarguardError::not_found("User not found"))?;
        ensure_write(principal, &record)?;
        records.push(record);
    }
    Ok(records)
}

fn bulk_response(usernames: Vec<String>) -> axum::Json<Value> {
    let count = usernames.len();
    axum::Json(json!({ "users": usernames, "count": count }))
}

pub(crate) async fn bulk_delete(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let ids = parse_bulk_ids(&body)?;
    let records = load_bulk_records(&state, &principal, &ids).await?;
    let usernames = records
        .iter()
        .map(|record| record.username.clone())
        .collect::<Vec<_>>();
    let subscription_ids = records
        .iter()
        .map(|record| record.persisted.id)
        .collect::<Vec<_>>();
    state
        .store
        .batch_delete_subscriptions(&subscription_ids, now())
        .await
        .map_err(store_error)?;
    Ok(bulk_response(usernames))
}

pub(crate) async fn bulk_disable(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<axum::Json<Value>, PasarguardError> {
    bulk_set_status(state, meta, headers, body, "disabled").await
}

pub(crate) async fn bulk_enable(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<axum::Json<Value>, PasarguardError> {
    bulk_set_status(state, meta, headers, body, "active").await
}

async fn bulk_set_status(
    state: ApiState,
    meta: RequestMeta,
    headers: HeaderMap,
    body: Bytes,
    status: &str,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let ids = parse_bulk_ids(&body)?;
    let records = load_bulk_records(&state, &principal, &ids).await?;
    let now = now();
    let mut usernames = Vec::with_capacity(records.len());
    for record in records {
        let target_status =
            if status == "active" && record.status != "disabled" && record.status != "on_hold" {
                record.status.as_str()
            } else {
                status
            };
        set_status(&state, &record, target_status, now).await?;
        usernames.push(record.username);
    }
    Ok(bulk_response(usernames))
}

pub(crate) async fn bulk_reset(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let ids = parse_bulk_ids(&body)?;
    let records = load_bulk_records(&state, &principal, &ids).await?;
    let now = now();
    let mut usernames = Vec::with_capacity(records.len());
    for record in records {
        state
            .store
            .reset_pasarguard_user_usage(&record.username, now)
            .await
            .map_err(store_error)?;
        usernames.push(record.username);
    }
    Ok(bulk_response(usernames))
}

pub(crate) async fn bulk_revoke_subs(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.write")?;
    let ids = parse_bulk_ids(&body)?;
    let records = load_bulk_records(&state, &principal, &ids).await?;
    let now = now();
    let mut usernames = Vec::with_capacity(records.len());
    for record in records {
        revoke_record(&state, &record, now).await?;
        usernames.push(record.username);
    }
    Ok(bulk_response(usernames))
}

pub(crate) async fn bulk_set_owner(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    if !can_write_all(&principal) && !is_owner(&principal) {
        return Err(PasarguardError::forbidden("You're not allowed"));
    }
    let object = json_object(&body)?;
    let ids = {
        let array = object
            .get("ids")
            .and_then(Value::as_array)
            .ok_or_else(|| PasarguardError::unprocessable("ids must be an array"))?;
        let mut ids = Vec::new();
        for item in array {
            let id = item
                .as_u64()
                .ok_or_else(|| PasarguardError::unprocessable("ids must be integers"))?;
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        ids
    };
    if ids.is_empty() {
        return Err(PasarguardError::unprocessable("select at least one user"));
    }
    let admin_username = object
        .get("admin_username")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| PasarguardError::unprocessable("admin_username is required"))?;
    let admin = state
        .store
        .panel_admin_by_username(admin_username)
        .await
        .map_err(store_error)?
        .ok_or_else(|| PasarguardError::not_found("Admin not found"))?;
    let records = load_bulk_records(&state, &principal, &ids).await?;
    let now = now();
    let mut usernames = Vec::with_capacity(records.len());
    for record in records {
        state
            .store
            .set_pasarguard_user_owner(&record.username, admin.admin_id, now)
            .await
            .map_err(store_error)?;
        usernames.push(record.username);
    }
    Ok(bulk_response(usernames))
}

pub(crate) async fn get_user_subscription(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
) -> Result<Response, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    require_permission(&principal, "subscriptions.read")?;
    let lookup = lookup_target(&params)?;
    let record = load_record(&state, &lookup).await?;
    ensure_read(&principal, &record)?;
    let client_type = params
        .get("client_type")
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_else(|| "links".into());
    if !matches!(
        client_type.as_str(),
        "links"
            | "links_base64"
            | "xray"
            | "wireguard"
            | "sing_box"
            | "clash"
            | "clash_meta"
            | "outline"
    ) {
        return Err(PasarguardError::unprocessable("client_type is invalid"));
    }
    let now = now();
    let mut snapshot = state.store.read_snapshot().await.map_err(store_error)?;
    let persisted = snapshot
        .load_subscription(record.persisted.id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| PasarguardError::not_found("User not found"))?;
    let access = {
        let mut entitlements = snapshot
            .subscription_entitlements()
            .await
            .map_err(store_error)?;
        entitlements
            .remove(&record.persisted.id)
            .ok_or_else(|| PasarguardError::not_found("User not found"))?
    };
    let catalog = crate::panel::subscription_links::load_catalog_from(&mut snapshot)
        .await
        .map_err(|_| PasarguardError::internal())?;
    snapshot.finish().await.map_err(store_error)?;
    let serviceable = persisted.subscription.select(now).is_some()
        || (persisted.subscription.quotas().is_empty() && access.access_group_id.is_some());
    if !serviceable {
        return Err(PasarguardError::not_found(
            "this subscription is not active or has no remaining quota",
        ));
    }
    match client_type.as_str() {
        "links" | "links_base64" => {
            let links =
                crate::panel::subscription_links::subscription_links(&catalog, &access, None, None)
                    .map_err(|_| PasarguardError::not_found("no shareable inbound"))?;
            if links.is_empty() {
                return Err(PasarguardError::not_found(
                    "this subscription has no shareable inbound",
                ));
            }
            let body = if client_type == "links" {
                links.join("\n")
            } else {
                crate::panel::links::encode_subscription(&links)
            };
            Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response())
        }
        "xray" => {
            let configs =
                crate::panel::xray::subscription_xray_configs(&catalog, &access, None, None)
                    .map_err(|_| PasarguardError::internal())?;
            if configs.is_empty() {
                return Err(PasarguardError::not_found(
                    "this subscription has no Xray-compatible inbound",
                ));
            }
            Ok(axum::Json(configs).into_response())
        }
        _ => Err(PasarguardError::new(
            StatusCode::NOT_ACCEPTABLE,
            "Client not supported",
        )),
    }
}
