//! Hysteria 2 per-user traffic statistics.
//!
//! A Hysteria 2 server's egress is process-global, so subscriptions cannot be
//! distinguished by kernel marks. The server exposes a traffic-stats API
//! instead; this module polls `/traffic?clear=1` and accumulates the deltas per
//! subscription.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::node::config::NodeInstance;
use crate::node::shadowsocks_stats::{SharedUsage, parse_http_response};
use crate::sync::lock_or_recover;

const POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Poll every rendered Hysteria 2 listener until the node process exits.
pub async fn run(
    instance: NodeInstance,
    usage: SharedUsage,
    observations: Option<crate::node::observations::ObservationTracker>,
) {
    let mut warned = false;
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        match poll_once(&instance, &usage, observations.as_ref()).await {
            Ok(()) => warned = false,
            Err(error) => {
                if !warned {
                    eprintln!("hysteria2 stats: {error:#}");
                    warned = true;
                }
            }
        }
    }
}

async fn poll_once(
    instance: &NodeInstance,
    usage: &SharedUsage,
    observations: Option<&crate::node::observations::ObservationTracker>,
) -> Result<()> {
    let config_path = instance.hysteria2_config_path();
    let Some(directory) = config_path.parent() else {
        return Ok(());
    };
    let Ok(mut entries) = tokio::fs::read_dir(directory).await else {
        return Ok(());
    };
    while let Some(entry) = entries.next_entry().await? {
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        if !file_name.starts_with("hysteria2") || !file_name.ends_with(".map.json") {
            continue;
        }
        let text = tokio::fs::read_to_string(entry.path()).await?;
        let map: MapFile = serde_json::from_str(&text)
            .with_context(|| format!("parsing {}", entry.path().display()))?;
        let body = http_get(&map.stats, "/traffic?clear=1", map.secret.as_deref()).await?;
        let traffic: BTreeMap<String, Traffic> =
            serde_json::from_slice(&body).context("parsing Hysteria 2 traffic stats")?;
        let mut usage = lock_or_recover(usage);
        for (username, traffic) in traffic {
            let Some(subscription_id) = map.users.get(&username) else {
                continue;
            };
            let bytes = traffic.tx.saturating_add(traffic.rx);
            let entry = usage.entry(*subscription_id).or_insert(0);
            *entry = entry.saturating_add(bytes);
            if let Some(tracker) = observations {
                tracker.add_bytes(
                    *subscription_id,
                    "hysteria2",
                    bytes,
                    crate::node::observations::unix_now(),
                );
            }
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct MapFile {
    stats: String,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    users: BTreeMap<String, u64>,
}

#[derive(Debug, Deserialize)]
struct Traffic {
    #[serde(default)]
    tx: u64,
    #[serde(default)]
    rx: u64,
}

async fn http_get(address: &str, path: &str, secret: Option<&str>) -> Result<Vec<u8>> {
    http_request(address, "GET", path, secret, None).await
}

/// Ask Hysteria to close every active instance for the given auth IDs.
pub fn spawn_kick(stats: String, secret: String, users: Vec<String>) {
    if users.is_empty() {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        if let Err(error) = kick(&stats, &secret, &users).await {
            eprintln!("hysteria2 kick {stats}: {error:#}");
        }
    });
}

async fn kick(address: &str, secret: &str, users: &[String]) -> Result<()> {
    let body = serde_json::to_vec(users).context("encoding Hysteria 2 kick request")?;
    let mut last = None;
    for attempt in 0..3u64 {
        match http_request(
            address,
            "POST",
            "/kick",
            (!secret.is_empty()).then_some(secret),
            Some(&body),
        )
        .await
        {
            Ok(_) => return Ok(()),
            Err(error) => {
                last = Some(error);
                tokio::time::sleep(Duration::from_millis(200 * (attempt + 1))).await;
            }
        }
    }
    match last {
        Some(error) => Err(error),
        None => Err(anyhow::anyhow!("kick request was not attempted")),
    }
}

async fn http_request(
    address: &str,
    method: &str,
    path: &str,
    secret: Option<&str>,
    body: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(address)
        .await
        .with_context(|| format!("connecting to Hysteria 2 stats at {address}"))?;
    let authorization = secret
        .map(|secret| format!("Authorization: {secret}\r\n"))
        .unwrap_or_default();
    let content = body
        .map(|body| {
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            )
        })
        .unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\n{authorization}{content}Connection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .context("writing Hysteria 2 stats request")?;
    if let Some(body) = body {
        stream
            .write_all(body)
            .await
            .context("writing Hysteria 2 stats body")?;
    }
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .context("reading Hysteria 2 stats response")?;
    parse_http_response(&response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_deserializes() {
        let traffic: BTreeMap<String, Traffic> =
            serde_json::from_str(r#"{"u1":{"tx":10,"rx":20}}"#).unwrap();
        assert_eq!(traffic["u1"].tx, 10);
        assert_eq!(traffic["u1"].rx, 20);
    }

    #[test]
    fn map_file_deserializes() {
        let map: MapFile =
            serde_json::from_str(r#"{"stats":"127.0.0.1:9999","secret":"s","users":{"u1":7}}"#)
                .unwrap();
        assert_eq!(map.stats, "127.0.0.1:9999");
        assert_eq!(map.users["u1"], 7);
    }
}
