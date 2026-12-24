use super::*;
use crate::transport::TlsAcceptor;
use crate::transport::certs::GeneratedCa;
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::Message;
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
