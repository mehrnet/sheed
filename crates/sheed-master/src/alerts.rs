//! Background alert rules.
//!
//! Rules are evaluated every `SHEED_ALERT_INTERVAL_SECS` (default 30). Firing
//! is claimed atomically in Postgres, so overlapping blue/green masters do not
//! duplicate alerts. Every firing is written to the journal as an `alert` entry
//! and optionally POSTed to `SHEED_ALERT_WEBHOOK`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use sheed_store::{JournalAppend, NotificationInput, PgStore};

use crate::events::EventHub;
use crate::live::LiveMetrics;

const REMINDER_SECS_DEFAULT: u64 = 3_600;

pub fn spawn(store: PgStore, events: EventHub, live: LiveMetrics, certs_dir: PathBuf) {
    tokio::spawn(async move {
        let interval = std::env::var("SHEED_ALERT_INTERVAL_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value >= 5)
            .unwrap_or(30);
        let mut certs_checked_at = 0u64;
        loop {
            tokio::time::sleep(Duration::from_secs(interval)).await;
            let now = now_secs();
            let cert_interval = env_u64("SHEED_ALERT_CERT_INTERVAL_SECS", 3_600);
            let check_certs = now.saturating_sub(certs_checked_at) >= cert_interval;
            if check_certs {
                certs_checked_at = now;
            }
            evaluate(&store, &events, &live, &certs_dir, now, check_certs).await;
        }
    });
}

async fn evaluate(
    store: &PgStore,
    events: &EventHub,
    live: &LiveMetrics,
    certs_dir: &Path,
    now: u64,
    check_certs: bool,
) {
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

    match store
        .journal_failures_since("backup", now.saturating_sub(86_400))
        .await
    {
        Ok(count) if count > 0 => {
            fire(
                store,
                events,
                now,
                "backup_failed",
                "error",
                "Database backups failed recently",
                count,
                serde_json::json!({ "window_seconds": 86_400, "count": count }),
            )
            .await;
        }
        Ok(_) => resolve(store, "backup_failed").await,
        Err(_) => {}
    }

    evaluate_node_health(store, events, live, now).await;
    if check_certs {
        evaluate_certificates(store, events, certs_dir, now).await;
    }
    evaluate_backup_age(store, events, now).await;
    evaluate_proxy_errors(store, events, now).await;
}

async fn evaluate_node_health(store: &PgStore, events: &EventHub, live: &LiveMetrics, now: u64) {
    let snapshot = live.snapshot();
    let mismatched: Vec<String> = snapshot
        .nodes
        .iter()
        .filter(|node| node.online && node.policy_matches == Some(false))
        .map(|node| node.node_id.to_string())
        .collect();
    if mismatched.is_empty() {
        resolve(store, "node_policy_mismatch").await;
    } else {
        fire(
            store,
            events,
            now,
            "node_policy_mismatch",
            "error",
            "Nodes have not applied the expected policy",
            mismatched.len() as u64,
            serde_json::json!({ "node_ids": mismatched }),
        )
        .await;
    }

    let errors: Vec<serde_json::Value> = snapshot
        .nodes
        .iter()
        .filter(|node| node.online)
        .filter_map(|node| {
            node.state.as_ref().and_then(|state| {
                state.last_error.as_ref().map(|error| {
                    serde_json::json!({
                        "node_id": node.node_id.to_string(),
                        "error": error.chars().take(512).collect::<String>(),
                    })
                })
            })
        })
        .collect();
    if errors.is_empty() {
        resolve(store, "node_apply_error").await;
    } else {
        fire(
            store,
            events,
            now,
            "node_apply_error",
            "error",
            "Nodes report policy apply errors",
            errors.len() as u64,
            serde_json::json!({ "errors": errors }),
        )
        .await;
    }

    let failed_cores: Vec<serde_json::Value> = snapshot
        .nodes
        .iter()
        .filter(|node| node.online)
        .flat_map(|node| {
            node.cores
                .iter()
                .filter(|core| !core.running && (core.sessions > 0 || core.requests > 0))
                .map(move |core| {
                    serde_json::json!({
                        "node_id": node.node_id.to_string(),
                        "core": core.core,
                        "sessions": core.sessions,
                        "requests": core.requests,
                    })
                })
        })
        .collect();
    if failed_cores.is_empty() {
        resolve(store, "node_core_failed").await;
    } else {
        fire(
            store,
            events,
            now,
            "node_core_failed",
            "error",
            "A core with active sessions is not running",
            failed_cores.len() as u64,
            serde_json::json!({ "cores": failed_cores }),
        )
        .await;
    }

    let core_auth_failures: u64 = snapshot
        .nodes
        .iter()
        .filter(|node| node.online)
        .flat_map(|node| node.cores.iter())
        .map(|core| core.auth_failures)
        .sum();
    let core_auth_limit = env_u64("SHEED_ALERT_CORE_AUTH_FAILURES", 100);
    if core_auth_failures > core_auth_limit {
        fire(
            store,
            events,
            now,
            "core_auth_failures",
            "warn",
            "Core authentication failures are elevated",
            core_auth_failures,
            serde_json::json!({ "threshold": core_auth_limit }),
        )
        .await;
    } else {
        resolve(store, "core_auth_failures").await;
    }

    let blackholed: u64 = snapshot
        .nodes
        .iter()
        .filter(|node| node.online)
        .filter_map(|node| node.state.as_ref())
        .map(|state| u64::from(state.blackholed_routes))
        .sum();
    let limit = env_u64("SHEED_ALERT_BLACKHOLED_ROUTES", 50);
    if blackholed > limit {
        fire(
            store,
            events,
            now,
            "node_blackholed_routes",
            "warn",
            "Many routes are blackholed",
            blackholed,
            serde_json::json!({ "threshold": limit, "blackholed_routes": blackholed }),
        )
        .await;
    } else {
        resolve(store, "node_blackholed_routes").await;
    }
}

async fn evaluate_certificates(store: &PgStore, events: &EventHub, certs_dir: &Path, now: u64) {
    let days = env_u64("SHEED_ALERT_CERT_DAYS", 30).clamp(1, 3650);
    let Some(expiring) = expiring_certificates(certs_dir, days * 86_400) else {
        return;
    };
    if expiring.is_empty() {
        resolve(store, "certificates_expiring").await;
    } else {
        fire(
            store,
            events,
            now,
            "certificates_expiring",
            "warn",
            "Certificates are expiring soon",
            expiring.len() as u64,
            serde_json::json!({ "within_days": days, "paths": expiring }),
        )
        .await;
    }
}

async fn evaluate_backup_age(store: &PgStore, events: &EventHub, now: u64) {
    let max_age = env_u64("SHEED_ALERT_BACKUP_MAX_AGE_SECS", 172_800);
    match store.last_backup_completed_at().await {
        Ok(Some(at)) => {
            let age = now.saturating_sub(at);
            if age > max_age {
                fire(
                    store,
                    events,
                    now,
                    "backup_stale",
                    "warn",
                    "The last database backup is too old",
                    age,
                    serde_json::json!({ "last_backup_at": at, "max_age_secs": max_age }),
                )
                .await;
            } else {
                resolve(store, "backup_stale").await;
            }
        }
        Ok(None) if env_flag("SHEED_ALERT_REQUIRE_BACKUP") => {
            fire(
                store,
                events,
                now,
                "backup_stale",
                "warn",
                "No successful database backup has been recorded",
                0,
                serde_json::json!({ "max_age_secs": max_age }),
            )
            .await;
        }
        Ok(None) => resolve(store, "backup_stale").await,
        Err(_) => {}
    }
}

async fn evaluate_proxy_errors(store: &PgStore, events: &EventHub, now: u64) {
    let window = env_u64("SHEED_ALERT_PROXY_WINDOW_SECS", 300).clamp(30, 86_400);
    let threshold = env_u64("SHEED_ALERT_PROXY_ERRORS", 100);
    match store
        .journal_message_count_since("node", "proxy client", now.saturating_sub(window))
        .await
    {
        Ok(count) if count > threshold => {
            fire(
                store,
                events,
                now,
                "proxy_connect_errors",
                "warn",
                "Proxy listeners are failing to connect",
                count,
                serde_json::json!({ "window_seconds": window, "threshold": threshold }),
            )
            .await;
        }
        Ok(_) => resolve(store, "proxy_connect_errors").await,
        Err(_) => {}
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(default)
}

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|value| matches!(value.trim(), "1" | "true" | "yes" | "on"))
}

fn expiring_certificates(root: &Path, within_secs: u64) -> Option<Vec<String>> {
    if !root.exists() {
        return Some(Vec::new());
    }
    if Command::new("openssl").arg("version").output().is_err() {
        return None;
    }
    let mut paths = Vec::new();
    collect_certificates(root, 0, &mut paths);
    let mut expiring = Vec::new();
    for path in paths {
        let status = Command::new("openssl")
            .args([
                "x509",
                "-checkend",
                &within_secs.to_string(),
                "-noout",
                "-in",
            ])
            .arg(&path)
            .status();
        if status.is_ok_and(|status| !status.success()) {
            expiring.push(path.display().to_string());
        }
    }
    Some(expiring)
}

fn collect_certificates(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 3 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            collect_certificates(&path, depth + 1, out);
        } else if path.extension().and_then(|value| value.to_str()) == Some("crt") {
            out.push(path);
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
