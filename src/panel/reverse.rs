//! Outbound panel-to-node WebSocket control.
//!
//! A panel without a public endpoint dials each node's control listener,
//! optionally through a SOCKS5h proxy, and then runs the ordinary master side
//! of the control protocol over the WebSocket stream.

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::io::ReadBuf;
use tokio::sync::mpsc;

use crate::panel::PeerIdentity;
use crate::panel::server::{ServerHandle, serve_connection_with_peer};
use crate::transport::{client_config, sha256};
use anyhow::{Context, Result, bail};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::client_async;
use tokio_tungstenite::tungstenite::Message;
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
        // The node reports metrics about once a second. If nothing arrives for
        // this long the peer is gone even if the socket was never closed (a
        // proxy can keep a half-open connection alive forever).
        let mut last_rx = Instant::now();
        let mut idle = tokio::time::interval(Duration::from_secs(15));
        idle.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                message = ws.next() => match message {
                    Some(Ok(Message::Binary(data))) => {
                        last_rx = Instant::now();
                        if inbound_tx.send(data.to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                },
                _ = idle.tick() => {
                    if last_rx.elapsed() > Duration::from_secs(90) {
                        break;
                    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::TlsAcceptor;
    use crate::transport::certs::GeneratedCa;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_hdr_async;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

    fn entry(url: &str, socks5: Option<String>, server_name: &str, token: &str) -> ReverseControl {
        ReverseControl {
            url: url.to_owned(),
            socks5,
            server_name: server_name.to_owned(),
            token: token.to_owned(),
        }
    }

    #[test]
    fn parse_target_requires_wss_and_port() {
        assert_eq!(
            parse_target("wss://node.example:4443/control").unwrap(),
            ("node.example".to_owned(), 4443)
        );
        assert_eq!(
            parse_target("wss://[2001:db8::1]:4443/control").unwrap(),
            ("2001:db8::1".to_owned(), 4443)
        );
        for url in [
            "ws://node.example:4443/control",
            "node.example:4443",
            "wss://node.example/control",
            "wss://:4443/control",
            "wss://node.example:not-a-port/control",
        ] {
            assert!(parse_target(url).is_err(), "{url} should be rejected");
        }
    }

    #[tokio::test]
    async fn channel_stream_roundtrips_and_signals_eof() {
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(4);
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let mut stream = ChannelStream {
            inbound: in_rx,
            outbound: out_tx,
            buffer: Vec::new(),
            offset: 0,
            closed: false,
        };

        stream.write_all(b"hello").await.unwrap();
        assert_eq!(out_rx.recv().await.unwrap(), b"hello".to_vec());

        in_tx.send(b"world".to_vec()).await.unwrap();
        let mut read = [0u8; 5];
        stream.read_exact(&mut read).await.unwrap();
        assert_eq!(&read, b"world");

        drop(in_tx);
        let mut eof = [0u8; 1];
        assert_eq!(stream.read(&mut eof).await.unwrap(), 0);

        drop(out_rx);
        let error = stream.write_all(b"late").await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }

    /// Minimal SOCKS5 server that records the CONNECT target and forwards to
    /// `upstream`.
    async fn spawn_socks5(
        upstream: std::net::SocketAddr,
    ) -> (std::net::SocketAddr, mpsc::Receiver<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (seen_tx, seen_rx) = mpsc::channel::<Vec<u8>>(8);
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let seen = seen_tx.clone();
                tokio::spawn(async move {
                    let mut greeting = [0u8; 3];
                    if client.read_exact(&mut greeting).await.is_err() {
                        return;
                    }
                    if client.write_all(&[5, 0]).await.is_err() {
                        return;
                    }
                    let mut head = [0u8; 4];
                    if client.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    let mut request = head.to_vec();
                    match head[3] {
                        1 => {
                            let mut address = [0u8; 4];
                            client.read_exact(&mut address).await.unwrap();
                            request.extend_from_slice(&address);
                        }
                        3 => {
                            let mut length = [0u8; 1];
                            client.read_exact(&mut length).await.unwrap();
                            let mut address = vec![0u8; length[0] as usize];
                            client.read_exact(&mut address).await.unwrap();
                            request.push(length[0]);
                            request.extend_from_slice(&address);
                        }
                        other => panic!("unexpected address type {other}"),
                    }
                    let mut port = [0u8; 2];
                    client.read_exact(&mut port).await.unwrap();
                    request.extend_from_slice(&port);
                    let _ = seen.send(request).await;
                    let mut upstream = match TcpStream::connect(upstream).await {
                        Ok(stream) => stream,
                        Err(_) => {
                            let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                            return;
                        }
                    };
                    let _ = client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        (address, seen_rx)
    }

    #[tokio::test]
    async fn socks5h_connect_sends_domain_and_ipv4_addresses() {
        let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_address = sink.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = sink.accept().await {
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
                });
            }
        });

        let (proxy, mut seen) = spawn_socks5(sink_address).await;
        let proxy = proxy.to_string();

        let _ = socks5h_connect(&proxy, "node.example", 4443).await.unwrap();
        let request = seen.recv().await.unwrap();
        assert_eq!(&request[..4], &[5, 1, 0, 3]);
        assert_eq!(request[4] as usize, "node.example".len());
        assert_eq!(&request[5..5 + "node.example".len()], b"node.example");
        assert_eq!(&request[5 + "node.example".len()..], &4443u16.to_be_bytes());

        let _ = socks5h_connect(&proxy, "91.107.162.214", 443)
            .await
            .unwrap();
        let request = seen.recv().await.unwrap();
        assert_eq!(&request[..8], &[5, 1, 0, 1, 91, 107, 162, 214]);
        assert_eq!(&request[8..], &443u16.to_be_bytes());
    }

    // tungstenite fixes the handshake callback error type to
    // `Response<Option<String>>`, so the large-error lint is unavoidable here.
    #[allow(clippy::result_large_err)]
    #[tokio::test]
    async fn dial_completes_tls_websocket_with_bearer_token() {
        let ca = GeneratedCa::generate().unwrap();
        let node = ca.issue_node("01TESTNODE", &["node.test"]).unwrap();
        let master = ca.issue_server(&["localhost"]).unwrap();
        let server_config =
            crate::transport::server_config_no_client(&node.cert_pem, &node.key_pem).unwrap();
        let client_config = client_config(&master.cert_pem, &master.key_pem, &ca.cert_pem).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_address = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_config);
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let mut ws = accept_hdr_async(tls, |request: &Request, response: Response| {
                let presented = request
                    .headers()
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default();
                if presented == "Bearer s3cret" {
                    Ok(response)
                } else {
                    Err(unauthorized())
                }
            })
            .await
            .unwrap();
            ws.send(Message::Binary(b"pong".to_vec().into()))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let (proxy, _seen) = spawn_socks5(server_address).await;
        let entry = entry(
            "wss://node.test:4443/control",
            Some(proxy.to_string()),
            "node.test",
            "s3cret",
        );
        let (mut ws, fingerprint) = dial(&entry, &client_config).await.unwrap();
        assert_eq!(fingerprint, node.fingerprint);
        let message = ws.next().await.unwrap().unwrap();
        match message {
            Message::Binary(data) => assert_eq!(data.as_ref(), b"pong"),
            other => panic!("unexpected message {other:?}"),
        }
    }

    fn unauthorized() -> ErrorResponse {
        tokio_tungstenite::tungstenite::http::Response::builder()
            .status(tokio_tungstenite::tungstenite::http::StatusCode::UNAUTHORIZED)
            .body(None)
            .unwrap()
    }
}
