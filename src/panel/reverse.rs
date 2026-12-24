//! Outbound panel-to-node WebSocket control.
//!
//! A panel without a public endpoint dials each node's control listener,
//! optionally through a SOCKS5h proxy, and then runs the ordinary master side
//! of the control protocol over the WebSocket stream.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::control::ws_bridge::websocket_bridge;
use crate::panel::PeerIdentity;
use crate::panel::server::{ServerHandle, serve_connection_with_peer};
use crate::transport::{client_config, sha256};
use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::client_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use crate::panel::config::ReverseControl;

pub fn spawn_all(
    handle: ServerHandle,
    cert_path: PathBuf,
    key_path: PathBuf,
    ca_path: PathBuf,
    entries: Vec<ReverseControl>,
) {
    if entries.is_empty() {
        return;
    }
    let cert = match std::fs::read_to_string(&cert_path) {
        Ok(value) => value,
        Err(error) => {
            eprintln!(
                "reverse control disabled: reading {}: {error}",
                cert_path.display()
            );
            return;
        }
    };
    let key = match std::fs::read_to_string(&key_path) {
        Ok(value) => value,
        Err(error) => {
            eprintln!(
                "reverse control disabled: reading {}: {error}",
                key_path.display()
            );
            return;
        }
    };
    let ca = match std::fs::read_to_string(&ca_path) {
        Ok(value) => value,
        Err(error) => {
            eprintln!(
                "reverse control disabled: reading {}: {error}",
                ca_path.display()
            );
            return;
        }
    };
    let tls = match client_config(&cert, &key, &ca) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("reverse control disabled: building TLS config: {error}");
            return;
        }
    };
    for entry in entries {
        if entry.url.trim().is_empty() {
            continue;
        }
        if let Err(error) = validate_entry(&entry) {
            eprintln!("reverse control entry ignored: {error:#}");
            continue;
        }
        let handle = handle.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            loop {
                eprintln!("reverse control {}: connecting", entry.url);
                match run_once(&entry, &tls, &handle).await {
                    Ok(()) => {
                        eprintln!("reverse control {}: session closed", entry.url);
                        backoff = Duration::from_secs(1);
                    }
                    Err(error) => {
                        eprintln!("reverse control {}: {error:#}", entry.url);
                    }
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        });
    }
}

async fn run_once(
    entry: &ReverseControl,
    tls: &Arc<rustls::ClientConfig>,
    handle: &ServerHandle,
) -> Result<()> {
    let (ws, fingerprint) = dial(entry, tls).await?;
    let stream = websocket_bridge(ws);
    serve_connection_with_peer(
        stream,
        handle.clone(),
        PeerIdentity::Certificate(fingerprint),
    )
    .await
    .context("reverse control session")?;
    Ok(())
}

/// Open the node's control WebSocket, optionally through a SOCKS5h proxy.
async fn dial(
    entry: &ReverseControl,
    tls: &Arc<rustls::ClientConfig>,
) -> Result<(WebSocketStream<TlsStream<TcpStream>>, [u8; 32])> {
    let (host, port) = parse_target(&entry.url)?;
    let stream = if let Some(proxy) = entry.socks5.as_deref().filter(|value| !value.is_empty()) {
        socks5h_connect(proxy, &host, port).await?
    } else {
        TcpStream::connect((host.as_str(), port))
            .await
            .with_context(|| format!("connecting to {host}:{port}"))?
    };
    let server_name = if entry.server_name.trim().is_empty() {
        host.clone()
    } else {
        entry.server_name.clone()
    };
    let server_name = rustls::pki_types::ServerName::try_from(server_name)
        .context("invalid reverse control server name")?;
    let tls = TlsConnector::from(tls.clone())
        .connect(server_name, stream)
        .await
        .context("node TLS handshake")?;
    let fingerprint = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .map(|certificate| sha256(certificate.as_ref()))
        .context("node did not present a certificate")?;
    let mut request = entry.url.as_str().into_client_request()?;
    if !entry.token.is_empty() {
        request.headers_mut().insert(
            "authorization",
            format!("Bearer {}", entry.token)
                .parse()
                .context("invalid reverse control token")?,
        );
    }
    let (ws, _) = client_async(request, tls)
        .await
        .context("node WebSocket handshake")?;
    Ok((ws, fingerprint))
}

/// Reverse control always uses TLS; reject anything that would silently run
/// plaintext.
fn validate_entry(entry: &ReverseControl) -> Result<()> {
    parse_target(&entry.url).map(|_| ())
}

fn parse_target(url: &str) -> Result<(String, u16)> {
    let rest = url
        .strip_prefix("wss://")
        .with_context(|| format!("reverse control URL must start with wss://: {url}"))?;
    let authority = rest.split('/').next().unwrap_or(rest);
    let (host, port) = authority
        .rsplit_once(':')
        .with_context(|| format!("reverse control URL needs host:port: {url}"))?;
    let port = port
        .parse::<u16>()
        .with_context(|| format!("invalid reverse control port in {url}"))?;
    if host.is_empty() {
        bail!("reverse control URL needs a host: {url}");
    }
    Ok((host.trim_matches(['[', ']']).to_owned(), port))
}

async fn socks5h_connect(proxy: &str, host: &str, port: u16) -> Result<TcpStream> {
    let (proxy_host, proxy_port) = proxy
        .rsplit_once(':')
        .with_context(|| format!("SOCKS5 proxy needs host:port: {proxy}"))?;
    let proxy_port = proxy_port
        .parse::<u16>()
        .with_context(|| format!("invalid SOCKS5 proxy port: {proxy}"))?;
    let mut stream = TcpStream::connect((proxy_host, proxy_port))
        .await
        .with_context(|| format!("connecting to SOCKS5 proxy {proxy}"))?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    if reply != [5, 0] {
        bail!("SOCKS5 proxy rejected anonymous authentication");
    }
    let mut request = Vec::new();
    request.extend_from_slice(&[5, 1, 0]);
    if let Ok(address) = host.parse::<std::net::Ipv4Addr>() {
        request.push(1);
        request.extend_from_slice(&address.octets());
    } else if let Ok(address) = host.parse::<std::net::Ipv6Addr>() {
        request.push(4);
        request.extend_from_slice(&address.octets());
    } else {
        let host_bytes = host.as_bytes();
        if host_bytes.len() > u8::MAX as usize {
            bail!("SOCKS5 target host is too long");
        }
        request.push(3);
        request.push(host_bytes.len() as u8);
        request.extend_from_slice(host_bytes);
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] != 0 {
        bail!("SOCKS5 proxy connect failed with code {}", head[1]);
    }
    match head[3] {
        1 => {
            let mut address = [0u8; 4];
            stream.read_exact(&mut address).await?;
        }
        3 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut address = vec![0u8; length[0] as usize];
            stream.read_exact(&mut address).await?;
        }
        4 => {
            let mut address = [0u8; 16];
            stream.read_exact(&mut address).await?;
        }
        other => bail!("SOCKS5 proxy returned address type {other}"),
    }
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(stream)
}

#[cfg(test)]
mod tests;
