//! Lightweight OTLP/HTTP JSON span export for actions.
//!
//! Set `SHEED_OTLP_ENDPOINT` (for example `http://127.0.0.1:4318`) to emit one
//! span per action. The exporter is intentionally dependency-free beyond
//! `reqwest`; it sends the OTLP JSON encoding accepted by the OpenTelemetry
//! collector's HTTP receiver.

use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngCore;
use serde_json::json;
use sha2::{Digest, Sha256};

pub fn export_action(
    request_id: &str,
    action: &str,
    actor: &str,
    client_type: &str,
    status: &str,
    duration_ms: u64,
    error_code: Option<&str>,
) {
    let Ok(endpoint) = std::env::var("SHEED_OTLP_ENDPOINT") else {
        return;
    };
    let endpoint = endpoint.trim().trim_end_matches('/').to_owned();
    if endpoint.is_empty() {
        return;
    }
    let url = if endpoint.ends_with("/v1/traces") {
        endpoint
    } else {
        format!("{endpoint}/v1/traces")
    };
    let trace_id = trace_id(request_id);
    let span_id = random_hex(8);
    let end_ns = now_nanos();
    let start_ns = end_ns.saturating_sub(u128::from(duration_ms).saturating_mul(1_000_000));
    let body = json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    {"key": "service.name", "value": {"stringValue": "sheed"}}
                ]
            },
            "scopeSpans": [{
                "scope": {"name": "sheed.master"},
                "spans": [{
                    "traceId": trace_id,
                    "spanId": span_id,
                    "name": action,
                    "kind": 2,
                    "startTimeUnixNano": start_ns.to_string(),
                    "endTimeUnixNano": end_ns.to_string(),
                    "attributes": [
                        {"key": "sheed.action", "value": {"stringValue": action}},
                        {"key": "sheed.actor", "value": {"stringValue": actor}},
                        {"key": "sheed.client_type", "value": {"stringValue": client_type}},
                        {"key": "sheed.request_id", "value": {"stringValue": request_id}},
                        {"key": "sheed.status", "value": {"stringValue": status}},
                        {"key": "sheed.duration_ms", "value": {"intValue": duration_ms.to_string()}},
                        {"key": "sheed.error_code", "value": {"stringValue": error_code.unwrap_or("")}}
                    ],
                    "status": {"code": if status == "success" { 1 } else { 2 }}
                }]
            }]
        }]
    });
    tokio::spawn(async move {
        let _ = reqwest::Client::new()
            .post(url)
            .json(&body)
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await;
    });
}

fn trace_id(request_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(request_id.as_bytes());
    hex::encode(&hasher.finalize()[..16])
}

fn random_hex(bytes: usize) -> String {
    let mut value = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut value);
    hex::encode(value)
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}
