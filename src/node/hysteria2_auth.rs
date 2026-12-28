//! Local HTTP authentication endpoint for Hysteria 2.
//!
//! Hysteria's `auth.type: http` posts `{addr, auth, tx}` to a URL and expects a
//! JSON `{ok, id}` reply. The node uses the Hysteria username as `id`, so the
//! same name identifies traffic stats and `/kick` requests.
//!
//! One listener is shared by every Hysteria 2 group. Each group gets a private
//! path token derived from a per-process secret, so a local process cannot
//! authenticate against another group without knowing its token.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_HEADER: usize = 16 * 1024;
const MAX_BODY: usize = 8 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Shared user map and token derivation for the local auth endpoint.
pub type Hysteria2AuthUser = (String, u64);

#[derive(Clone)]
pub struct Hysteria2Auth {
    secret: String,
    groups: Arc<Mutex<BTreeMap<String, BTreeMap<String, Hysteria2AuthUser>>>>,
    observations: Option<crate::node::observations::ObservationTracker>,
}

impl Default for Hysteria2Auth {
    fn default() -> Self {
        Self::new()
    }
}

impl Hysteria2Auth {
    pub fn new() -> Self {
        let secret: [u8; 32] = rand::random();
        Self {
            secret: URL_SAFE_NO_PAD.encode(secret),
            groups: Arc::new(Mutex::new(BTreeMap::new())),
            observations: None,
        }
    }

    /// Stable path token for one `(inbound, outbound)` group.
    pub fn token(&self, group: &str) -> String {
        let digest = Sha256::digest(format!("{}:{group}", self.secret).as_bytes());
        URL_SAFE_NO_PAD.encode(&digest[..16])
    }

    pub fn set_observations(&mut self, observations: crate::node::observations::ObservationTracker) {
        self.observations = Some(observations);
    }

    /// Replace the complete group -> username -> (password, subscription id) map.
    pub fn set_groups(
        &self,
        groups: BTreeMap<String, BTreeMap<String, Hysteria2AuthUser>>,
    ) {
        if let Ok(mut current) = self.groups.lock() {
            *current = groups;
        }
    }

    #[cfg(test)]
    pub(crate) fn authenticate(&self, token: &str, auth: &str) -> Option<String> {
        self.authorize(token, auth, None)
    }

    pub(crate) fn authorize(
        &self,
        token: &str,
        auth: &str,
        addr: Option<&str>,
    ) -> Option<String> {
        let (username, password) = auth.split_once(':')?;
        let groups = self.groups.lock().ok()?;
        let users = groups.get(token)?;
        let (expected, subscription_id) = users.get(username)?;
        if expected != password {
            return None;
        }
        if let (Some(tracker), Some(ip)) = (
            &self.observations,
            addr.and_then(parse_remote_ip),
        ) {
            tracker.observe(
                *subscription_id,
                "hysteria2",
                ip,
                0,
                crate::node::observations::unix_now(),
            );
        }
        Some(username.to_owned())
    }
}

/// Running local HTTP auth listener.
pub struct Hysteria2AuthServer {
    address: String,
    task: tokio::task::JoinHandle<()>,
}

impl Hysteria2AuthServer {
    /// Bind a loopback listener and serve `Hysteria2Auth` requests.
    pub fn start(auth: Hysteria2Auth) -> Result<Self> {
        let handle = tokio::runtime::Handle::try_current()
            .context("Hysteria 2 auth server requires a tokio runtime")?;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
            .context("binding Hysteria 2 auth listener")?;
        listener.set_nonblocking(true)?;
        let address = listener
            .local_addr()
            .context("reading Hysteria 2 auth listener address")?
            .to_string();
        let listener = TcpListener::from_std(listener)?;
        let task = handle.spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let auth = auth.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(IO_TIMEOUT, serve(stream, auth)).await;
                });
            }
        });
        Ok(Self { address, task })
    }

    pub fn address(&self) -> &str {
        &self.address
    }
}

impl Drop for Hysteria2AuthServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn parse_remote_ip(value: &str) -> Option<std::net::IpAddr> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if let Ok(address) = value.parse::<std::net::SocketAddr>() {
        return Some(address.ip());
    }
    if let Ok(ip) = value.parse::<std::net::IpAddr>() {
        return Some(ip);
    }
    let (host, _) = value.rsplit_once(':')?;
    host.trim_matches(['[', ']']).parse().ok()
}

#[derive(Deserialize)]
struct AuthRequest {
    auth: String,
    #[serde(default)]
    addr: Option<String>,
}

async fn serve(mut stream: TcpStream, auth: Hysteria2Auth) -> Result<()> {
    let (method, path, body) = read_request(&mut stream).await?;
    if method != "POST" {
        return respond(&mut stream, 405, "Method Not Allowed", br#"{"ok":false}"#).await;
    }
    let Some(token) = path.strip_prefix("/auth/") else {
        return respond(&mut stream, 404, "Not Found", br#"{"ok":false}"#).await;
    };
    if token.is_empty() || token.contains('/') {
        return respond(&mut stream, 404, "Not Found", br#"{"ok":false}"#).await;
    }
    let Ok(request) = serde_json::from_slice::<AuthRequest>(&body) else {
        return respond(&mut stream, 400, "Bad Request", br#"{"ok":false}"#).await;
    };
    let body = match auth.authorize(token, &request.auth, request.addr.as_deref()) {
        Some(id) => serde_json::json!({ "ok": true, "id": id }).to_string(),
        None => r#"{"ok":false}"#.to_owned(),
    };
    respond(&mut stream, 200, "OK", body.as_bytes()).await
}

async fn read_request(stream: &mut TcpStream) -> Result<(String, String, Vec<u8>)> {
    let mut buffer = Vec::with_capacity(1024);
    loop {
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let header =
                std::str::from_utf8(&buffer[..position]).context("auth headers are not UTF-8")?;
            let mut lines = header.split("\r\n");
            let request_line = lines.next().context("auth request line is missing")?;
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or_default().to_owned();
            let path = parts.next().unwrap_or_default().to_owned();
            let length = lines
                .filter_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if !name.trim().eq_ignore_ascii_case("content-length") {
                        return None;
                    }
                    value.trim().parse::<usize>().ok()
                })
                .next()
                .unwrap_or(0);
            if length > MAX_BODY {
                bail!("auth body is too large");
            }
            let mut body = buffer[position + 4..].to_vec();
            while body.len() < length {
                let mut chunk = [0u8; 1024];
                let read = stream.read(&mut chunk).await?;
                if read == 0 {
                    bail!("auth body ended early");
                }
                body.extend_from_slice(&chunk[..read]);
            }
            body.truncate(length);
            return Ok((method, path, body));
        }
        if buffer.len() >= MAX_HEADER {
            bail!("auth headers are too large");
        }
        let mut chunk = [0u8; 1024];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            bail!("auth connection closed before headers");
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

async fn respond(stream: &mut TcpStream, status: u16, reason: &str, body: &[u8]) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_stable_and_group_specific() {
        let auth = Hysteria2Auth::new();
        let first = auth.token("inbound-a");
        assert_eq!(first, auth.token("inbound-a"));
        assert_ne!(first, auth.token("inbound-b"));
        assert_ne!(first, Hysteria2Auth::new().token("inbound-a"));
    }

    #[test]
    fn authenticates_the_configured_user() {
        let auth = Hysteria2Auth::new();
        let token = auth.token("group");
        auth.set_groups(BTreeMap::from([(
            token.clone(),
            BTreeMap::from([("alice".into(), ("secret".into(), 7))]),
        )]));
        assert_eq!(
            auth.authenticate(&token, "alice:secret"),
            Some("alice".into())
        );
        assert_eq!(auth.authenticate(&token, "alice:wrong"), None);
        assert_eq!(auth.authenticate("other", "alice:secret"), None);
    }

    #[tokio::test]
    async fn serves_an_auth_response() {
        let auth = Hysteria2Auth::new();
        let token = auth.token("group");
        auth.set_groups(BTreeMap::from([(
            token.clone(),
            BTreeMap::from([("alice".into(), ("secret".into(), 7))]),
        )]));
        let server = Hysteria2AuthServer::start(auth).unwrap();
        let mut stream = TcpStream::connect(server.address()).await.unwrap();
        let body = r#"{"addr":"127.0.0.1:1","auth":"alice:secret","tx":0}"#;
        let request = format!(
            "POST /auth/{token} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains(r#""ok":true"#), "{response}");
        assert!(response.contains(r#""id":"alice""#), "{response}");
    }
}
