//! External journal sinks.
//!
//! Enabled independently by environment:
//! * `SHEED_JOURNAL_WEBHOOK` — POST a JSON array of new entries.
//! * `SHEED_SYSLOG_ADDR` — UDP syslog (`host:port`), one JSON payload per line.
//! * `SHEED_JOURNAL_S3_PRESIGNED_URL` — PUT a JSONL batch to a presigned URL.
//!
//! Cursors are persisted in `journal_sink_state`, so restarts do not replay the
//! whole journal. Set `SHEED_JOURNAL_SINK_FROM_START=1` to start at id 0.

use std::time::Duration;

use crate::store::{JournalEntry, PgStore};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

#[derive(Debug, Clone)]
enum Sink {
    Webhook { name: String, url: String },
    Syslog { name: String, addr: String },
    S3 { name: String, url: String },
}

pub fn spawn(store: PgStore) {
    let mut sinks = Vec::new();
    if let Ok(url) = std::env::var("SHEED_JOURNAL_WEBHOOK")
        && !url.trim().is_empty()
    {
        sinks.push(Sink::Webhook {
            name: "webhook".into(),
            url,
        });
    }
    if let Ok(addr) = std::env::var("SHEED_SYSLOG_ADDR")
        && !addr.trim().is_empty()
    {
        sinks.push(Sink::Syslog {
            name: "syslog".into(),
            addr,
        });
    }
    if let Ok(url) = std::env::var("SHEED_JOURNAL_S3_PRESIGNED_URL")
        && !url.trim().is_empty()
    {
        sinks.push(Sink::S3 {
            name: "s3".into(),
            url,
        });
    }
    if sinks.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let interval = std::env::var("SHEED_JOURNAL_SINK_INTERVAL_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value >= 1)
            .unwrap_or(5);
        let from_start = std::env::var("SHEED_JOURNAL_SINK_FROM_START")
            .map(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            })
            .unwrap_or(false);
        let mut cursors = Vec::with_capacity(sinks.len());
        for sink in &sinks {
            let name = sink_name(sink);
            let cursor = match store.sink_cursor(name).await {
                Ok(Some(cursor)) => cursor,
                _ if from_start => 0,
                _ => store.latest_journal_id().await.unwrap_or(0),
            };
            cursors.push(cursor);
        }
        loop {
            for (index, sink) in sinks.iter().enumerate() {
                let cursor = cursors[index];
                let entries = match store.journal_after(cursor, 200).await {
                    Ok(entries) => entries,
                    Err(_) => continue,
                };
                if entries.is_empty() {
                    continue;
                }
                let Some(last) = entries.last().map(|entry| entry.id) else {
                    continue;
                };
                if deliver(sink, &entries).await {
                    let _ = store.set_sink_cursor(sink_name(sink), last).await;
                    cursors[index] = last;
                }
            }
            tokio::time::sleep(Duration::from_secs(interval)).await;
        }
    });
}

fn sink_name(sink: &Sink) -> &str {
    match sink {
        Sink::Webhook { name, .. } | Sink::Syslog { name, .. } | Sink::S3 { name, .. } => name,
    }
}

async fn deliver(sink: &Sink, entries: &[JournalEntry]) -> bool {
    match sink {
        Sink::Webhook { url, .. } => {
            let payload: Vec<Value> = entries.iter().map(entry_json).collect();
            let client = match reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
            {
                Ok(client) => client,
                Err(_) => return false,
            };
            client
                .post(url)
                .json(&payload)
                .send()
                .await
                .map(|response| response.status().is_success())
                .unwrap_or(false)
        }
        Sink::Syslog { addr, .. } => {
            let socket = match UdpSocket::bind("0.0.0.0:0").await {
                Ok(socket) => socket,
                Err(_) => return false,
            };
            let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "sheed".into());
            for entry in entries {
                let line = format!("<14>1 - {host} sheed - - {}", entry_json(entry));
                if socket.send_to(line.as_bytes(), addr).await.is_err() {
                    return false;
                }
            }
            true
        }
        Sink::S3 { url, .. } => {
            let mut body = String::new();
            for entry in entries {
                body.push_str(&entry_json(entry).to_string());
                body.push('\n');
            }
            let client = match reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
            {
                Ok(client) => client,
                Err(_) => return false,
            };
            client
                .put(url)
                .header("content-type", "application/x-ndjson")
                .body(body)
                .send()
                .await
                .map(|response| response.status().is_success())
                .unwrap_or(false)
        }
    }
}

fn entry_json(entry: &JournalEntry) -> Value {
    json!({
        "id": entry.id,
        "source": &entry.source,
        "source_id": &entry.source_id,
        "level": &entry.level,
        "message": &entry.message,
        "context": &entry.context,
        "actor": &entry.actor,
        "request_id": &entry.request_id,
        "actor_ip": &entry.actor_ip,
        "user_agent": &entry.user_agent,
        "auth_method": &entry.auth_method,
        "client_type": &entry.client_type,
        "client_version": &entry.client_version,
        "status": &entry.status,
        "duration_ms": entry.duration_ms,
        "error_code": entry.error_code,
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
        "created_at": entry.created_at,
    })
}
