//! Xray per-user traffic statistics.
//!
//! Each rendered Xray group config exposes a loopback API with per-user
//! counters named `user>>>sub:<id>>>>traffic>>>uplink/downlink`. The pinned
//! Xray CLI queries that API and resets the counters atomically; the node
//! accumulates those bytes into the same shared usage map as other cores.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::node::config::NodeInstance;
use crate::node::shadowsocks_stats::SharedUsage;
use crate::sync::lock_or_recover;

const POLL_INTERVAL: Duration = Duration::from_secs(10);
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn run(instance: NodeInstance, usage: SharedUsage) {
    let mut warned = false;
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        match poll_once(&instance, &usage).await {
            Ok(()) => warned = false,
            Err(error) => {
                if !warned {
                    eprintln!("xray stats: {error:#}");
                    warned = true;
                }
            }
        }
    }
}

async fn poll_once(instance: &NodeInstance, usage: &SharedUsage) -> Result<()> {
    let config_path = instance.xray_config_path();
    let Some(directory) = config_path.parent() else {
        return Ok(());
    };
    let Ok(mut entries) = tokio::fs::read_dir(directory).await else {
        return Ok(());
    };
    let binary = instance.config.data_plane.xray_binary.clone();
    while let Some(entry) = entries.next_entry().await? {
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        if !file_name.starts_with("xray-") || !file_name.ends_with(".map.json") {
            continue;
        }
        let text = tokio::fs::read_to_string(entry.path()).await?;
        let map: MapFile = serde_json::from_str(&text)
            .with_context(|| format!("parsing {}", entry.path().display()))?;
        if map.users.is_empty() || map.api.is_empty() {
            continue;
        }
        let stats = query(&binary, &map.api).await?;
        let mut by_subscription: BTreeMap<u64, u64> = BTreeMap::new();
        for stat in stats.stat {
            let parts: Vec<&str> = stat.name.split(">>>").collect();
            if parts.len() < 4 || parts[0] != "user" || parts[2] != "traffic" {
                continue;
            }
            if !matches!(parts[3], "uplink" | "downlink") {
                continue;
            }
            let Some(subscription_id) = map.users.get(parts[1]) else {
                continue;
            };
            let bytes = stat.value.as_u64().or_else(|| {
                stat.value
                    .as_str()
                    .and_then(|value| value.parse::<u64>().ok())
            });
            let Some(bytes) = bytes else {
                continue;
            };
            let entry = by_subscription.entry(*subscription_id).or_insert(0);
            *entry = entry.saturating_add(bytes);
        }
        if by_subscription.is_empty() {
            continue;
        }
        let mut shared = lock_or_recover(usage);
        for (subscription_id, bytes) in by_subscription {
            let entry = shared.entry(subscription_id).or_insert(0);
            *entry = entry.saturating_add(bytes);
        }
    }
    Ok(())
}

async fn query(binary: &str, api: &str) -> Result<StatsResponse> {
    let mut command = tokio::process::Command::new(binary);
    command
        .args([
            "api",
            "statsquery",
            &format!("--server={api}"),
            "-pattern=user>>>",
            "-reset",
        ])
        .stdin(std::process::Stdio::null());
    let output = tokio::time::timeout(QUERY_TIMEOUT, command.output())
        .await
        .with_context(|| format!("Xray stats query to {api} timed out"))??;
    if !output.status.success() {
        bail!(
            "Xray stats query failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    serde_json::from_slice(&output.stdout).context("parsing Xray stats response")
}

#[derive(Debug, Deserialize)]
struct MapFile {
    #[serde(default)]
    api: String,
    #[serde(default)]
    users: BTreeMap<String, u64>,
}

#[derive(Debug, Default, Deserialize)]
struct StatsResponse {
    #[serde(default)]
    stat: Vec<Stat>,
}

#[derive(Debug, Deserialize)]
struct Stat {
    name: String,
    #[serde(default)]
    value: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xray_stats_response() {
        let response: StatsResponse = serde_json::from_str(
            r#"{"stat":[{"name":"user>>>sub:7>>>traffic>>>uplink","value":1877},{"name":"user>>>sub:7>>>traffic>>>downlink","value":"6464"}]}"#,
        )
        .unwrap();
        assert_eq!(response.stat.len(), 2);
        assert_eq!(response.stat[0].value.as_u64(), Some(1877));
    }
}
