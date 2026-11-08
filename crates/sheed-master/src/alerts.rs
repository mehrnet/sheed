//! Background alert rules.
//!
//! Rules are evaluated every `SHEED_ALERT_INTERVAL_SECS` (default 30). Firing
//! is claimed atomically in Postgres, so overlapping blue/green masters do not
//! duplicate alerts. Every firing is written to the journal as an `alert` entry
//! and optionally POSTed to `SHEED_ALERT_WEBHOOK`.

use std::time::Duration;

use sheed_store::{JournalAppend, NotificationInput, PgStore};

use crate::events::EventHub;

const REMINDER_SECS_DEFAULT: u64 = 3_600;

pub fn spawn(store: PgStore, events: EventHub) {
    tokio::spawn(async move {
        let interval = std::env::var("SHEED_ALERT_INTERVAL_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value >= 5)
            .unwrap_or(30);
        loop {
            tokio::time::sleep(Duration::from_secs(interval)).await;
            let now = now_secs();
            evaluate(&store, &events, now).await;
        }
    });
}

async fn evaluate(store: &PgStore, events: &EventHub, now: u64) {
    match store
        .journal_failures_since("security", now.saturating_sub(300))
        .await
    {
        Ok(count) if count > 5 => {
            fire(
                store,
                events,
                now,
                "auth_failures",
                "warn",
                "Repeated authentication failures",
                count,
                serde_json::json!({ "window_seconds": 300, "count": count }),
            )
            .await;
        }
        Ok(_) => resolve(store, "auth_failures").await,
        Err(_) => {}
    }

    match store.failed_jobs_since(now.saturating_sub(600)).await {
        Ok(count) if count > 0 => {
            fire(
                store,
                events,
                now,
                "failed_jobs",
                "error",
                "Jobs failed recently",
                count,
                serde_json::json!({ "window_seconds": 600, "count": count }),
            )
            .await;
        }
        Ok(_) => resolve(store, "failed_jobs").await,
        Err(_) => {}
    }

    match store.stuck_jobs_since(now.saturating_sub(600)).await {
        Ok(count) if count > 0 => {
            fire(
                store,
                events,
                now,
                "stuck_jobs",
                "warn",
                "Jobs are stuck in pending",
                count,
                serde_json::json!({ "older_than_seconds": 600, "count": count }),
            )
            .await;
        }
        Ok(_) => resolve(store, "stuck_jobs").await,
        Err(_) => {}
    }

    match store.offline_nodes(now.saturating_sub(120)).await {
        Ok(nodes) if !nodes.is_empty() => {
            let value = nodes.len() as u64;
            fire(
                store,
                events,
                now,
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
        Ok(_) => resolve(store, "nodes_offline").await,
        Err(_) => {}
    }

    let threshold = std::env::var("SHEED_ALERT_LOW_BALANCE_CENTI")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    if threshold == 0 {
        resolve(store, "low_balance").await;
    } else {
        match store.low_balance_count(threshold).await {
            Ok(count) if count > 0 => {
                fire(
                    store,
                    events,
                    now,
                    "low_balance",
                    "warn",
                    "Users have low balance",
                    count,
                    serde_json::json!({ "threshold_centi": threshold, "count": count }),
                )
                .await;
            }
            Ok(_) => resolve(store, "low_balance").await,
            Err(_) => {}
        }
    }
}

async fn resolve(store: &PgStore, rule: &'static str) {
    let _ = store.resolve_alert(rule, now_secs()).await;
}

#[allow(clippy::too_many_arguments)]
async fn fire(
    store: &PgStore,
    events: &EventHub,
    now: u64,
    rule: &'static str,
    level: &str,
    message: &str,
    value: u64,
    context: serde_json::Value,
) {
    match store.claim_alert(rule, now, reminder_secs()).await {
        Ok(true) => {}
        Ok(false) => return,
        Err(_) => return,
    }
    tracing::warn!(rule, value, "alert fired");
    let details = serde_json::json!({
        "rule": rule,
        "value": value,
        "details": context,
    });
    let mut entry = JournalAppend::new("alert", level, message, now);
    entry.source_id = Some(rule.to_owned());
    entry.status = Some("firing".into());
    entry.context = Some(details.clone());
    let journal_id = store.append_journal(entry).await.ok().map(|entry| entry.id);
    events.publish("alert", None);
    // Alerts are notifications too: fan out to every panel user so each one
    // has an independent read/ack state.
    let notification = NotificationInput {
        scope: "panel".into(),
        kind: format!("alert.{rule}"),
        severity: level.into(),
        title: message.into(),
        body: Some(format!(
            "Rule `{rule}` fired with value {value}. Acknowledge to stop reminders until it clears."
        )),
        context: Some(details),
        source: Some("journal".into()),
        source_id: journal_id.map(|id| id.to_string()),
        subscription_id: None,
        created_at: now,
    };
    let _ = crate::notifications::create_panel(store, events, notification).await;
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

fn reminder_secs() -> u64 {
    std::env::var("SHEED_ALERT_REMINDER_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value >= 60)
        .unwrap_or(REMINDER_SECS_DEFAULT)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
