//! Outbound panel-to-node WebSocket control.
//!
//! A panel without a public endpoint dials each node's control listener,
//! optionally through a SOCKS5h proxy, and then runs the ordinary master side
//! of the control protocol over the WebSocket stream.

use std::pin::Pin;
use std::task::Poll;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::ReadBuf;
use tokio::sync::mpsc;

use anyhow::{Context, Result, bail};
use futures_util::{SinkExt, StreamExt};
use sheed_master::PeerIdentity;
use sheed_master::server::{ServerHandle, serve_connection_with_peer};
use sheed_transport::{client_config, sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::client_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use crate::config::ReverseControl;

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

fn parse_target(url: &str) -> Result<(String, u16)> {
    let rest = url
        .strip_prefix("wss://")
        .or_else(|| url.strip_prefix("ws://"))
        .unwrap_or(url);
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

/// Byte stream backed by two channels.
///
/// Unlike `tokio::io::duplex`, dropping one direction closes it immediately:
/// the reader observes end-of-file as soon as the writer is gone, which is what
/// lets the control session notice a closed peer.
struct ChannelStream {
    inbound: mpsc::Receiver<Vec<u8>>,
    outbound: mpsc::UnboundedSender<Vec<u8>>,
    buffer: Vec<u8>,
    offset: usize,
    closed: bool,
}

impl AsyncRead for ChannelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.offset < self.buffer.len() {
                let remaining = &self.buffer[self.offset..];
                let take = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..take]);
                self.offset += take;
                if self.offset == self.buffer.len() {
                    self.buffer.clear();
                    self.offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.closed {
                return Poll::Ready(Ok(()));
            }
            match self.inbound.poll_recv(cx) {
                Poll::Ready(Some(data)) => {
                    self.buffer = data;
                    self.offset = 0;
                }
                Poll::Ready(None) => {
                    self.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for ChannelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.outbound.send(buf.to_vec()) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(_) => Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))),
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Bridge a WebSocket to a byte stream for the control protocol.
///
/// The socket is owned by a single task. Splitting it with
/// `futures_util::StreamExt::split` would share a lock between the read and
/// write halves, so a half blocked on a full pipe would starve the other and a
/// closed peer could never be observed.
fn websocket_bridge<S>(ws: WebSocketStream<S>) -> ChannelStream
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (inbound_tx, inbound) = mpsc::channel::<Vec<u8>>(32);
    let (outbound, mut outbound_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    tokio::spawn(async move {
        let mut ws = ws;
        loop {
            tokio::select! {
                message = ws.next() => match message {
                    Some(Ok(Message::Binary(data))) => {
                        if inbound_tx.send(data.to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                },
                data = outbound_rx.recv() => match data {
                    Some(data) => {
                        if ws.send(Message::Binary(data.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
            }
        }
    });

    ChannelStream {
        inbound,
        outbound,
        buffer: Vec::new(),
        offset: 0,
        closed: false,
    }
}
