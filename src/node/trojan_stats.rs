//! Trojan-Go per-user traffic statistics.
//!
//! Trojan-Go exposes cumulative upload/download totals through its local API.
//! The fork's bundled CLI can query that API without a generated gRPC client;
//! poll it, compute per-user deltas, and accumulate them into the same
//! monotonic usage map used by the other proxy cores. A future revision can
//! replace the CLI call with a long-lived gRPC connection.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::node::config::NodeInstance;
use crate::node::shadowsocks_stats::SharedUsage;
use crate::sync::lock_or_recover;

const POLL_INTERVAL: Duration = Duration::from_secs(10);

pub async fn run(instance: NodeInstance, usage: SharedUsage) {
    let mut last: BTreeMap<String, u64> = BTreeMap::new();
    let mut warned = false;
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        match poll_once(&instance, &usage, &mut last).await {
            Ok(()) => warned = false,
            Err(error) => {
                if !warned {
                    eprintln!("trojan stats: {error:#}");
                    warned = true;
                }
            }
        }
    }
}

async fn poll_once(
    instance: &NodeInstance,
    usage: &SharedUsage,
    last: &mut BTreeMap<String, u64>,
) -> Result<()> {
    let config_path = instance.trojan_config_path();
    let Some(directory) = config_path.parent() else {
        return Ok(());
    };
    let Ok(mut entries) = tokio::fs::read_dir(directory).await else {
        return Ok(());
    };
    while let Some(entry) = entries.next_entry().await? {
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        if !file_name.starts_with("trojan-")
            || !file_name.ends_with(".json")
            || file_name.ends_with(".map.json")
        {
            continue;
        }
        let text = tokio::fs::read_to_string(entry.path()).await?;
        let config: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("parsing {}", entry.path().display()))?;
        let Some(api) = config.get("api") else {
            continue;
        };
        let host = api
            .get("api_addr")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("127.0.0.1");
        let port = api
            .get("api_port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|port| u16::try_from(port).ok())
            .context("Trojan API port")?;
        let token = api
            .get("token")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        let map_path = entry.path().with_extension("map.json");
        let Ok(map_text) = tokio::fs::read_to_string(&map_path).await else {
            continue;
        };
        let map: BTreeMap<String, u64> =
            serde_json::from_str(&map_text).context("parsing Trojan user map")?;
        if map.is_empty() {
            continue;
        }
        let address = format!("{host}:{port}");
        let output = query_users(
            instance.config.data_plane.trojan_binary.clone(),
            address.clone(),
            token,
        )
        .await?;
        if !output.status.success() {
            bail!(
                "Trojan API query failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let listed = stdout
            .lines()
            .filter_map(|line| serde_json::from_str::<Vec<ListedUser>>(line.trim()).ok())
            .next_back()
            .context("Trojan API returned no user list")?;
        let mut usage = lock_or_recover(usage);
        for listed_user in listed {
            let Some(status) = listed_user.status else {
                continue;
            };
            let Some(hash) = status
                .user
                .and_then(|user| user.hash)
                .filter(|hash| !hash.is_empty())
            else {
                continue;
            };
            let Some(subscription_id) = map.get(&hash) else {
                continue;
            };
            let traffic = status.traffic_total.unwrap_or_default();
            let current = traffic
                .upload_traffic
                .saturating_add(traffic.download_traffic);
            let key = format!("{}:{hash}", entry.path().display());
            let previous = last.get(&key).copied().unwrap_or(0);
            let delta = if current >= previous {
                current - previous
            } else {
                // The server process restarted and its counters reset.
                current
            };
            last.insert(key, current);
            let entry = usage.entry(*subscription_id).or_insert(0);
            *entry = entry.saturating_add(delta);
        }
    }
    Ok(())
}

async fn query_users(
    binary: String,
    address: String,
    token: String,
) -> Result<std::process::Output> {
    tokio::task::spawn_blocking(move || {
        let mut command = std::process::Command::new(binary);
        command
            .arg("-api-addr")
            .arg(address)
            .arg("-api")
            .arg("list");
        if !token.is_empty() {
            command.arg("-api-token").arg(token);
        }
        command.output().context("running the Trojan-Go API client")
    })
    .await
    .context("joining the Trojan-Go API client task")?
}

#[derive(Debug, Deserialize)]
struct ListedUser {
    #[serde(default)]
    status: Option<ListedStatus>,
}

#[derive(Debug, Deserialize)]
struct ListedStatus {
    #[serde(default)]
    user: Option<ListedUserIdentity>,
    #[serde(default)]
    traffic_total: Option<TrafficTotal>,
}

#[derive(Debug, Deserialize)]
struct ListedUserIdentity {
    #[serde(default)]
    hash: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct TrafficTotal {
    #[serde(default)]
    upload_traffic: u64,
    #[serde(default)]
    download_traffic: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_fork_user_list_and_tolerates_empty_traffic() {
        let line = r#"[{"status":{"user":{"hash":"abc"},"traffic_total":{},"ip_limit":0}},{"status":{"user":{"hash":"def"},"traffic_total":{"upload_traffic":10,"download_traffic":20}}}]"#;
        let listed: Vec<ListedUser> = serde_json::from_str(line).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(
            listed[0]
                .status
                .as_ref()
                .and_then(|status| status.user.as_ref())
                .and_then(|user| user.hash.as_deref()),
            Some("abc")
        );
        let traffic = listed[1]
            .status
            .as_ref()
            .and_then(|status| status.traffic_total.as_ref())
            .unwrap();
        assert_eq!(traffic.upload_traffic + traffic.download_traffic, 30);
    }
}
