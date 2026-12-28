//! Presentation of durable subscription observation evidence.

use serde_json::{Value, json};

use crate::store::ObservationSummary;

pub const MAX_USAGE_WINDOWS: usize = 168;
pub const MAX_IP_WINDOWS: usize = 100;
const DEFAULT_RETENTION_DAYS: u64 = 30;

/// Bounded retention window for subscription observations.
pub fn retention_days() -> u64 {
    std::env::var("SHEED_OBSERVATION_RETENTION_DAYS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_RETENTION_DAYS)
}

pub fn retention_cutoff(now: u64) -> u64 {
    now.saturating_sub(retention_days().saturating_mul(86_400))
}

/// Honest evidence document shared by the public subscription page and the
/// management user modal. Only direct observations are included; the panel
/// never infers identity or pairs subscription fetches to inbound sessions.
pub fn summary_json(summary: &ObservationSummary, now: u64, include_node: bool) -> Value {
    let mut usage_windows: Vec<&crate::store::UsageWindowRow> =
        summary.usage_windows.iter().collect();
    usage_windows.sort_by_key(|window| window.started_at);
    let quota_usage_windows: Vec<Value> = usage_windows
        .into_iter()
        .map(|window| {
            json!({
                "started_at": window.started_at,
                "ended_at": window.ended_at,
                "bytes": window.bytes,
            })
        })
        .collect();
    let ip_access_windows: Vec<Value> = summary
        .ip_access_windows
        .iter()
        .map(|window| {
            let mut value = json!({
                "protocol": window.protocol,
                "ip": window.ip.to_string(),
                "version": if window.ip.is_ipv6() { 6 } else { 4 },
                "started_at": window.started_at,
                "ended_at": window.ended_at,
                "bytes": window.bytes,
            });
            if include_node && let Some(object) = value.as_object_mut() {
                object.insert("node_id".into(), Value::String(window.node_id.clone()));
            }
            value
        })
        .collect();
    json!({
        "generated_at": now,
        "retention_days": retention_days(),
        "quota_usage_windows": quota_usage_windows,
        "ip_access_windows": ip_access_windows,
        "notes": {
            "quota_usage": "Directly aggregated from node usage reports in fixed one-hour windows.",
            "ip_access": "Directly reported source-IP windows from node cores that expose client addresses. Protocols without source-address reporting, shared NATs, and CDN/proxy fronting affect coverage.",
            "pairing": "No fetch-IP to inbound-session pairing or identity inference is performed.",
        },
    })
}

pub fn empty_json(now: u64) -> Value {
    summary_json(&ObservationSummary::default(), now, false)
}

pub fn sample_json() -> Value {
    let summary = ObservationSummary {
        usage_windows: vec![crate::store::UsageWindowRow {
            started_at: 1_800_000_000,
            ended_at: 1_800_003_600,
            bytes: 3 * 1024 * 1024 * 1024,
        }],
        ip_access_windows: vec![crate::store::IpAccessWindowRow {
            node_id: "sample-node".into(),
            protocol: "wireguard".into(),
            ip: "198.51.100.10".parse().expect("sample IPv4"),
            started_at: 1_800_000_000,
            ended_at: 1_800_000_600,
            bytes: 256 * 1024 * 1024,
        }],
    };
    summary_json(&summary, 1_800_003_600, false)
}
