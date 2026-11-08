//! Background alert rules.
//!
//! Rules are evaluated every `SHEED_ALERT_INTERVAL_SECS` (default 30) and fire
//! at most once per cooldown window. Every firing is written to the journal as
//! an `alert` entry and optionally POSTed to `SHEED_ALERT_WEBHOOK`.

use std::collections::HashMap;
use std::time::Duration;

use sheed_store::{JournalAppend, PgStore};

use crate::events::EventHub;

const COOLDOWN_SECS: u64 = 300;

pub fn spawn(store: PgStore, events: EventHub) {
    tokio::spawn(async move {
        let interval = std::env::var("SHEED_ALERT_INTERVAL_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value >= 5)
            .unwrap_or(30);
        let mut last_fired: HashMap<&'static str, u64> = HashMap::new();
        loop {
            tokio::time::sleep(Duration::from_secs(interval)).await;
            let now = now_secs();
            evaluate(&store, &events, now, &mut last_fired).await;
        }
    });
}

async fn evaluate(
    store: &PgStore,
    events: &EventHub,
    now: u64,
    last_fired: &mut HashMap<&'static str, u64>,
) {
    if let Ok(count) = store
        .journal_failures_since("security", now.saturating_sub(300))
        .await
        && count > 5
    {
        fire(
            store,
            events,
            now,
            last_fired,
            "auth_failures",
            "warn",
            "Repeated authentication failures",
            count,
            serde_json::json!({ "window_seconds": 300, "count": count }),
        )
        .await;
    }
    if let Ok(count) = store.failed_jobs_since(now.saturating_sub(600)).await
        && count > 0
    {
        fire(
            store,
            events,
            now,
            last_fired,
            "failed_jobs",
            "error",
            "Jobs failed recently",
            count,
            serde_json::json!({ "window_seconds": 600, "count": count }),
        )
        .await;
    }
    if let Ok(count) = store.stuck_jobs_since(now.saturating_sub(600)).await
        && count > 0
    {
        fire(
            store,
            events,
            now,
            last_fired,
            "stuck_jobs",
            "warn",
            "Jobs are stuck in pending",
            count,
            serde_json::json!({ "older_than_seconds": 600, "count": count }),
        )
        .await;
    }
    if let Ok(nodes) = store.offline_nodes(now.saturating_sub(120)).await
        && !nodes.is_empty()
    {
        let value = nodes.len() as u64;
        fire(
            store,
            events,
            now,
            last_fired,
            "nodes_offline",
            "warn",
            "Nodes are offline",
            value,
            serde_json::json!({
                "window_seconds": 120,
                "count": value,
                "node_ids": nodes.iter().map(ToString::to_string).collect::<Vec<_>>(),
            }),
        )
        .await;
    }
    let threshold = std::env::var("SHEED_ALERT_LOW_BALANCE_CENTI")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    if threshold > 0
        && let Ok(count) = store.low_balance_count(threshold).await
        && count > 0
    {
        fire(
            store,
            events,
            now,
            last_fired,
            "low_balance",
            "warn",
            "Subscriptions have low balance",
            count,
            serde_json::json!({ "threshold_centi": threshold, "count": count }),
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn fire(
    store: &PgStore,
    events: &EventHub,
    now: u64,
    last_fired: &mut HashMap<&'static str, u64>,
    rule: &'static str,
    level: &str,
    message: &str,
    value: u64,
    context: serde_json::Value,
) {
    if last_fired
        .get(rule)
        .is_some_and(|at| now.saturating_sub(*at) < COOLDOWN_SECS)
    {
        return;
    }
    last_fired.insert(rule, now);
    tracing::warn!(rule, value, "alert fired");
    let mut entry = JournalAppend::new("alert", level, message, now);
    entry.source_id = Some(rule.to_owned());
    entry.status = Some("firing".into());
    entry.context = Some(serde_json::json!({
        "rule": rule,
        "value": value,
        "details": context,
    }));
    let _ = store.append_journal(entry).await;
    events.publish("alert", None);
    post_webhook(rule, level, message, value, &context).await;
}

async fn post_webhook(
    rule: &str,
    level: &str,
    message: &str,
    value: u64,
    context: &serde_json::Value,
) {
    let Ok(url) = std::env::var("SHEED_ALERT_WEBHOOK") else {
        return;
    };
    if url.trim().is_empty() {
        return;
    }
    let payload = serde_json::json!({
        "rule": rule,
        "level": level,
        "message": message,
        "value": value,
        "context": context,
        "at": now_secs(),
        "service": "sheed",
    });
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
    {
        Ok(client) => client,
        Err(_) => return,
    };
    let _ = client.post(url).json(&payload).send().await;
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
