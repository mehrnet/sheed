//! shadowsocks-go per-user traffic statistics.
//!
//! shadowsocks-go serves every user on one port, so nftables marks cannot
//! distinguish subscriptions. The server exposes per-user byte counters over
//! its local management API instead. This module polls that API with
//! `?clear=true`, accumulates the deltas per subscription, and hands them to
//! the node meter.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::node::config::NodeInstance;
use crate::sync::lock_or_recover;

const POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Cumulative Shadowsocks bytes per subscription.
pub type SharedUsage = Arc<Mutex<BTreeMap<u64, u64>>>;

pub fn shared_usage() -> SharedUsage {
    Arc::new(Mutex::new(BTreeMap::new()))
}

/// One server's per-user cutoff request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KickRequest {
    pub api: String,
    pub secret: String,
    pub server: String,
    pub users: Vec<String>,
}

/// Reload credentials and kick removed or changed users in a local
/// shadowsocks-go API. The reload runs first so a kicked client cannot
/// immediately reconnect with an old credential.
pub fn spawn_kicks(requests: Vec<KickRequest>) {
    if requests.is_empty() {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        for request in requests {
            if let Err(error) = reload_and_kick(&request).await {
                eprintln!(
                    "shadowsocks kick {} on {}: {error:#}",
                    request.server, request.api
                );
            }
        }
    });
}

async fn reload_and_kick(request: &KickRequest) -> Result<()> {
    let reload_path = api_path(&request.secret, &request.server, "reload-users");
    let kick_path = api_path(&request.secret, &request.server, "kick");
    let body = serde_json::to_vec(&serde_json::json!({ "users": request.users }))
        .context("encoding shadowsocks kick request")?;
    let mut last = None;
    for attempt in 0..3u64 {
        let result = async {
            http_request(&request.api, "POST", &reload_path, &[], &[200, 204]).await?;
            http_request(&request.api, "POST", &kick_path, &body, &[200]).await
        };
        match result.await {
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

fn api_path(secret: &str, server: &str, suffix: &str) -> String {
    let secret = secret.trim_matches('/');
    if secret.is_empty() {
        format!("/api/ssm/v1/servers/{server}/{suffix}")
    } else {
        format!("/{secret}/api/ssm/v1/servers/{server}/{suffix}")
    }
}

/// Poll the local shadowsocks-go API until the node process exits.
pub async fn run(instance: NodeInstance, usage: SharedUsage) {
    let mut warned = false;
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        match poll_once(&instance, &usage).await {
            Ok(()) => warned = false,
            Err(error) => {
                if !warned {
                    eprintln!("shadowsocks stats: {error:#}");
                    warned = true;
                }
            }
        }
    }
}

async fn poll_once(instance: &NodeInstance, usage: &SharedUsage) -> Result<()> {
    let config_path = instance.shadowsocks_config_path();
    let Some(directory) = config_path.parent() else {
        return Ok(());
    };
    let Ok(mut entries) = tokio::fs::read_dir(directory).await else {
        // Shadowsocks is not configured on this node.
        return Ok(());
    };
    while let Some(entry) = entries.next_entry().await? {
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        if !file_name.starts_with("shadowsocks")
            || !file_name.ends_with(".json")
            || file_name.ends_with(".map.json")
        {
            continue;
        }
        let text = tokio::fs::read_to_string(entry.path()).await?;
        let config: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("parsing {}", entry.path().display()))?;
        poll_config(&config, usage).await?;
    }
    Ok(())
}

async fn poll_config(config: &serde_json::Value, usage: &SharedUsage) -> Result<()> {
    let Some(api) = config.get("api") else {
        return Ok(());
    };
    let address = api
        .get("listeners")
        .and_then(serde_json::Value::as_array)
        .and_then(|listeners| listeners.first())
        .and_then(|listener| listener.get("address"))
        .and_then(serde_json::Value::as_str)
        .context("shadowsocks-go API listener address")?;
    let secret = api
        .get("secretPath")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim_matches('/');
    let servers = config
        .get("servers")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();

    for server in servers {
        let Some(name) = server.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(store) = server
            .get("uPSKStorePath")
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let map_path = std::path::Path::new(store).with_extension("map.json");
        let Ok(map_text) = tokio::fs::read_to_string(&map_path).await else {
            continue;
        };
        let map: BTreeMap<String, u64> =
            serde_json::from_str(&map_text).context("parsing Shadowsocks user map")?;
        if map.is_empty() {
            continue;
        }
        let path = if secret.is_empty() {
            format!("/api/ssm/v1/servers/{name}/stats?clear=true")
        } else {
            format!("/{secret}/api/ssm/v1/servers/{name}/stats?clear=true")
        };
        let body = http_get(address, &path).await?;
        let stats: StatsResponse =
            serde_json::from_slice(&body).context("parsing Shadowsocks stats response")?;
        let mut usage = lock_or_recover(usage);
        for user in stats.users {
            let Some(subscription_id) = map.get(&user.username) else {
                continue;
            };
            let bytes = user.uplink_bytes.saturating_add(user.downlink_bytes);
            let entry = usage.entry(*subscription_id).or_insert(0);
            *entry = entry.saturating_add(bytes);
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct StatsResponse {
    #[serde(default)]
    users: Vec<UserStats>,
}

#[derive(Debug, Deserialize)]
struct UserStats {
    username: String,
    #[serde(default, rename = "uplinkBytes")]
    uplink_bytes: u64,
    #[serde(default, rename = "downlinkBytes")]
    downlink_bytes: u64,
}

async fn http_get(address: &str, path: &str) -> Result<Vec<u8>> {
    http_request(address, "GET", path, &[], &[200]).await
}

async fn http_request(
    address: &str,
    method: &str,
    path: &str,
    body: &[u8],
    allowed: &[u16],
) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(address)
        .await
        .with_context(|| format!("connecting to shadowsocks-go API at {address}"))?;
    let content = if body.is_empty() {
        String::new()
    } else {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        )
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\n{content}Connection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .context("writing shadowsocks-go API request")?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .await
            .context("writing shadowsocks-go API body")?;
    }
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .context("reading shadowsocks-go API response")?;
    parse_http_response_status(&response, allowed)
}

/// Parse a minimal HTTP/1.1 response from the local API.
pub(crate) fn parse_http_response(response: &[u8]) -> Result<Vec<u8>> {
    parse_http_response_status(response, &[200])
}

fn parse_http_response_status(response: &[u8], allowed: &[u16]) -> Result<Vec<u8>> {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .context("shadowsocks-go API response has no header terminator")?;
    let headers = std::str::from_utf8(&response[..split]).context("API headers are not UTF-8")?;
    let status = headers.lines().next().unwrap_or_default();
    let code = status
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .context("shadowsocks-go API response has no status code")?;
    if !allowed.contains(&code) {
        bail!("shadowsocks-go API returned {status}");
    }
    let body = &response[split + 4..];
    let chunked = headers.lines().any(|line| {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        name.trim().eq_ignore_ascii_case("transfer-encoding")
            && value.trim().eq_ignore_ascii_case("chunked")
    });
    if chunked {
        return decode_chunked(body);
    }
    if let Some(length) = headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("content-length") {
            value.trim().parse::<usize>().ok()
        } else {
            None
        }
    }) {
        if body.len() < length {
            bail!("shadowsocks-go API body is shorter than Content-Length");
        }
        return Ok(body[..length].to_vec());
    }
    Ok(body.to_vec())
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest
            .windows(2)
            .position(|window| window == b"\r\n")
            .context("chunk size line")?;
        let size = usize::from_str_radix(
            std::str::from_utf8(&rest[..line_end])
                .context("chunk size is not UTF-8")?
                .trim(),
            16,
        )
        .context("chunk size is not hexadecimal")?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            break;
        }
        if rest.len() < size + 2 {
            bail!("truncated chunk");
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_content_length_response() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(parse_http_response(response).unwrap(), b"{}");
    }

    #[test]
    fn parses_chunked_response() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        assert_eq!(parse_http_response(response).unwrap(), b"{}");
    }

    #[test]
    fn rejects_non_200_responses() {
        let response = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";
        assert!(parse_http_response(response).is_err());
    }

    #[test]
    fn api_path_includes_the_secret_when_configured() {
        assert_eq!(
            api_path("", "ss-1", "kick"),
            "/api/ssm/v1/servers/ss-1/kick"
        );
        assert_eq!(
            api_path("secret", "ss-1", "reload-users"),
            "/secret/api/ssm/v1/servers/ss-1/reload-users"
        );
    }

    #[tokio::test]
    async fn reloads_then_kicks_users() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            for (index, expected) in [
                "/api/ssm/v1/servers/ss-1/reload-users",
                "/api/ssm/v1/servers/ss-1/kick",
            ]
            .into_iter()
            .enumerate()
            {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0u8; 4096];
                let read = stream.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..read]);
                assert!(
                    request.starts_with(&format!("POST {expected} ")),
                    "{request}"
                );
                if index == 1 {
                    assert!(request.contains(r#"{"users":["alice"]}"#), "{request}");
                }
                let response = if index == 0 {
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        reload_and_kick(&KickRequest {
            api: address,
            secret: String::new(),
            server: "ss-1".into(),
            users: vec!["alice".into()],
        })
        .await
        .unwrap();
        server.await.unwrap();
    }

    #[test]
    fn stats_deserialize_go_field_names() {
        let stats: StatsResponse = serde_json::from_str(
            r#"{"users":[{"username":"alice","uplinkBytes":10,"downlinkBytes":20}]}"#,
        )
        .unwrap();
        assert_eq!(stats.users[0].username, "alice");
        assert_eq!(stats.users[0].uplink_bytes, 10);
        assert_eq!(stats.users[0].downlink_bytes, 20);
    }
}
