//! Marzban read-only system, inbounds, and core compatibility endpoints.

use std::collections::BTreeMap;

use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use serde_json::{Value, json};

use crate::panel::marzban_contract::MARZBAN_CONTRACT_VERSION;

use super::{MarzbanError, authenticate_marzban, can_read_record, model, now, store_error};
use crate::panel::api::{ApiState, RequestMeta};

pub(crate) async fn system_stats(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<axum::Json<Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    let records = state
        .store
        .list_marzban_users()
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
        .filter(|record| can_read_record(&principal, record))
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
    let (mem_total, mem_used) = memory_usage();
    let cpu_cores = std::thread::available_parallelism()
        .map(|value| value.get() as u64)
        .unwrap_or(1);
    Ok(axum::Json(json!({
        "version": MARZBAN_CONTRACT_VERSION,
        "mem_total": mem_total,
        "mem_used": mem_used,
        "cpu_cores": cpu_cores,
        "cpu_usage": 0.0,
        "total_user": total,
        "online_users": 0,
        "users_active": active,
        "users_on_hold": on_hold,
        "users_disabled": disabled,
        "users_expired": expired,
        "users_limited": limited,
        "incoming_bandwidth": 0,
        "outgoing_bandwidth": 0,
        "incoming_bandwidth_speed": 0,
        "outgoing_bandwidth_speed": 0,
    })))
}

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

fn mapped_protocol(protocol: &str) -> Option<&'static str> {
    match protocol {
        "shadowsocks" => Some("shadowsocks"),
        "trojan" => Some("trojan"),
        _ => None,
    }
}

pub(crate) async fn inbounds(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<axum::Json<Value>, MarzbanError> {
    let _principal = authenticate_marzban(&state, &headers, &meta).await?;
    let inbounds = state.store.list_inbounds().await.map_err(store_error)?;
    let mut grouped: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for inbound in inbounds {
        let Some(protocol) = mapped_protocol(&inbound.protocol) else {
            continue;
        };
        let port = inbound
            .settings
            .get("port")
            .or_else(|| inbound.settings.get("listen_port"))
            .or_else(|| {
                inbound
                    .settings
                    .get("interface")
                    .and_then(|value| value.get("listen_port"))
            })
            .cloned()
            .unwrap_or_else(|| json!(0));
        let network = inbound
            .settings
            .get("network")
            .and_then(Value::as_str)
            .unwrap_or("tcp");
        let tls = if inbound.protocol == "trojan" || inbound.settings.get("tls").is_some() {
            "tls"
        } else {
            "none"
        };
        grouped.entry(protocol.to_owned()).or_default().push(json!({
            "tag": inbound.id,
            "protocol": protocol,
            "network": network,
            "tls": tls,
            "port": port,
        }));
    }
    Ok(axum::Json(json!(grouped)))
}

pub(crate) async fn core_stats(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<axum::Json<Value>, MarzbanError> {
    let _principal = authenticate_marzban(&state, &headers, &meta).await?;
    Ok(axum::Json(json!({
        "version": format!("sheed-{}", crate::update::VERSION),
        "started": state.server.is_some(),
        "logs_websocket": "/api/core/logs",
    })))
}
