//! PasarGuard system, inbound, and group compatibility endpoints.

use std::collections::BTreeSet;

use axum::extract::{Extension, OriginalUri, Path, State};
use axum::http::HeaderMap;
use serde_json::{Value, json};

use crate::panel::pasarguard_contract::PASARGUARD_CONTRACT_VERSION;

use super::model;
use super::{
    PasarguardError, authenticate_pasarguard, can_read_record, now, parse_query, query_first,
    query_list, store_error,
};
use crate::panel::api::{ApiState, RequestMeta};
use crate::store::PasarguardGroupRecord;

fn memory_usage() -> (u64, u64) {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return (0, 0);
    };
    let mut total_kb = 0u64;
    let mut available_kb = 0u64;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let Some(value) = parts.next().and_then(|value| value.parse::<u64>().ok()) else {
            continue;
        };
        match name {
            "MemTotal:" => total_kb = value,
            "MemAvailable:" => available_kb = value,
            _ => {}
        }
    }
    let total = total_kb.saturating_mul(1024);
    let available = available_kb.min(total_kb).saturating_mul(1024);
    (total, total.saturating_sub(available))
}

fn uptime_seconds() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/uptime") else {
        return 0;
    };
    text.split_whitespace()
        .next()
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value >= 0.0)
        .map(|value| value as u64)
        .unwrap_or(0)
}

fn resource_stats() -> Value {
    let (mem_total, mem_used) = memory_usage();
    let cpu_cores = std::thread::available_parallelism()
        .map(|value| value.get() as u64)
        .unwrap_or(1);
    json!({
        "version": PASARGUARD_CONTRACT_VERSION,
        "uptime_seconds": uptime_seconds(),
        "mem_total": mem_total,
        "mem_used": mem_used,
        "disk_total": null,
        "disk_used": null,
        "cpu_cores": cpu_cores,
        "cpu_usage": 0.0,
    })
}

async fn user_stats(
    state: &ApiState,
    principal: &crate::api::Principal,
) -> Result<Value, PasarguardError> {
    let records = state
        .store
        .list_pasarguard_users()
        .await
        .map_err(store_error)?;
    let now = now();
    let mut active = 0u64;
    let mut disabled = 0u64;
    let mut expired = 0u64;
    let mut limited = 0u64;
    let mut on_hold = 0u64;
    let mut total = 0u64;
    for record in records
        .iter()
        .filter(|record| can_read_record(principal, record))
    {
        total = total.saturating_add(1);
        match model::effective_status(record, now) {
            "active" => active = active.saturating_add(1),
            "disabled" => disabled = disabled.saturating_add(1),
            "expired" => expired = expired.saturating_add(1),
            "limited" => limited = limited.saturating_add(1),
            "on_hold" => on_hold = on_hold.saturating_add(1),
            _ => {}
        }
    }
    Ok(json!({
        "total_user": total,
        "online_users": 0,
        "active_users": active,
        "on_hold_users": on_hold,
        "disabled_users": disabled,
        "expired_users": expired,
        "limited_users": limited,
        "incoming_bandwidth": 0,
        "outgoing_bandwidth": 0,
    }))
}

pub(crate) async fn system_stats(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    let resources = resource_stats();
    let users = user_stats(&state, &principal).await?;
    let mut out = resources.as_object().cloned().unwrap_or_default();
    if let Some(users) = users.as_object() {
        for (key, value) in users {
            out.insert(key.clone(), value.clone());
        }
    }
    Ok(axum::Json(Value::Object(out)))
}

pub(crate) async fn system_resources(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<axum::Json<Value>, PasarguardError> {
    let _principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    Ok(axum::Json(resource_stats()))
}

pub(crate) async fn system_users(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<axum::Json<Value>, PasarguardError> {
    let principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    Ok(axum::Json(user_stats(&state, &principal).await?))
}

pub(crate) async fn inbounds(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<axum::Json<Value>, PasarguardError> {
    let _principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    let mut inbounds = state.store.list_inbounds().await.map_err(store_error)?;
    inbounds.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(axum::Json(json!(
        inbounds
            .into_iter()
            .map(|inbound| inbound.id)
            .collect::<Vec<_>>()
    )))
}

pub(crate) async fn inbound_details(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<axum::Json<Value>, PasarguardError> {
    let _principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    let mut inbounds = state.store.list_inbounds().await.map_err(store_error)?;
    inbounds.sort_by(|left, right| left.id.cmp(&right.id));
    let details = inbounds
        .into_iter()
        .map(|inbound| {
            let network = inbound
                .settings
                .get("network")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let security = inbound
                .settings
                .get("security")
                .or_else(|| inbound.settings.get("tls"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let fingerprint = inbound
                .settings
                .get("fingerprint")
                .and_then(Value::as_str)
                .map(str::to_owned);
            json!({
                "tag": inbound.id,
                "protocol": inbound.protocol,
                "network": network,
                "security": security,
                "fingerprint": fingerprint,
            })
        })
        .collect::<Vec<_>>();
    Ok(axum::Json(json!(details)))
}

fn group_json(group: &PasarguardGroupRecord) -> Value {
    json!({
        "id": group.group_id,
        "name": group.name,
        "inbound_tags": group.inbound_ids,
        "is_disabled": !group.enabled,
        "total_users": group.total_users,
    })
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

pub(crate) async fn groups(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, PasarguardError> {
    let _principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    let query = parse_query(uri.query())?;
    let ids: BTreeSet<i64> = query_list(&query, "ids")
        .into_iter()
        .map(|value| {
            value
                .parse::<i64>()
                .map_err(|_| PasarguardError::unprocessable("ids must be integers"))
        })
        .collect::<Result<_, _>>()?;
    let groups = state
        .store
        .list_pasarguard_groups(now())
        .await
        .map_err(store_error)?;
    let filtered = groups
        .into_iter()
        .filter(|group| ids.is_empty() || ids.contains(&group.group_id))
        .collect::<Vec<_>>();
    let total = filtered.len();
    let offset = parse_offset(&query, "offset")?.unwrap_or(0);
    let limit = parse_offset(&query, "limit")?;
    let groups = filtered
        .into_iter()
        .skip(offset)
        .take(limit.unwrap_or(usize::MAX))
        .map(|group| group_json(&group))
        .collect::<Vec<_>>();
    Ok(axum::Json(json!({ "groups": groups, "total": total })))
}

pub(crate) async fn groups_simple(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<axum::Json<Value>, PasarguardError> {
    let _principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    let query = parse_query(uri.query())?;
    let ids: BTreeSet<i64> = query_list(&query, "ids")
        .into_iter()
        .map(|value| {
            value
                .parse::<i64>()
                .map_err(|_| PasarguardError::unprocessable("ids must be integers"))
        })
        .collect::<Result<_, _>>()?;
    let search = query_first(&query, "search").unwrap_or("").to_lowercase();
    let groups = state
        .store
        .list_pasarguard_groups(now())
        .await
        .map_err(store_error)?;
    let mut filtered = groups
        .into_iter()
        .filter(|group| {
            (ids.is_empty() || ids.contains(&group.group_id))
                && (search.is_empty() || group.name.to_lowercase().contains(&search))
        })
        .collect::<Vec<_>>();
    if let Some(sort) = query_first(&query, "sort").filter(|value| !value.is_empty()) {
        let sort = sort.to_owned();
        filtered.sort_by(|left, right| match sort.as_str() {
            "-name" => right.name.cmp(&left.name),
            "-id" => right.group_id.cmp(&left.group_id),
            "name" => left.name.cmp(&right.name),
            _ => left.group_id.cmp(&right.group_id),
        });
    }
    let total = filtered.len();
    let offset = parse_offset(&query, "offset")?.unwrap_or(0);
    let limit = parse_offset(&query, "limit")?;
    let groups = filtered
        .into_iter()
        .skip(offset)
        .take(limit.unwrap_or(usize::MAX))
        .map(|group| json!({ "id": group.group_id, "name": group.name }))
        .collect::<Vec<_>>();
    Ok(axum::Json(json!({ "groups": groups, "total": total })))
}

pub(crate) async fn group(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(group_id): Path<i64>,
) -> Result<axum::Json<Value>, PasarguardError> {
    let _principal = authenticate_pasarguard(&state, &headers, &meta).await?;
    let group = state
        .store
        .list_pasarguard_groups(now())
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|group| group.group_id == group_id)
        .ok_or_else(|| PasarguardError::not_found("Group not found"))?;
    Ok(axum::Json(group_json(&group)))
}
