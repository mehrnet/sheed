use super::*;
use crate::node::shadowsocks_stats::shared_usage;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = copy(&mut reader, &mut writer).await;
            });
        }
    });
    address
}

fn settings(protocol: ProxyProtocol, auth: AuthMode) -> ProxySettings {
    ProxySettings {
        protocol,
        listen: "127.0.0.1".into(),
        port: 0,
        auth,
        udp: true,
        fwmark: 0,
        users: Arc::new(Mutex::new(BTreeMap::new())),
        sessions: SessionRegistry::default(),
        usage: shared_usage(),
        observations: None,
    }
}

async fn start(settings: ProxySettings) -> (ProxyHandle, u16) {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let mut settings = settings;
    settings.port = port;
    let handle = spawn(settings).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    (handle, port)
}

async fn socks_connect(port: u16, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);
    let mut request = vec![5, 1, 0];
    match target {
        SocketAddr::V4(address) => {
            request.push(1);
            request.extend_from_slice(&address.ip().octets());
        }
        SocketAddr::V6(address) => {
            request.push(4);
            request.extend_from_slice(&address.ip().octets());
        }
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 5);
    assert_eq!(head[1], 0);
    let mut rest = [0u8; 6];
    stream.read_exact(&mut rest).await.unwrap();
    stream
}

#[tokio::test]
async fn socks5_connect_relays_tcp() {
    let target = echo_server().await;
    let (handle, port) = start(settings(ProxyProtocol::Socks, AuthMode::None)).await;
    let mut stream = socks_connect(port, target).await;
    stream.write_all(b"hello").await.unwrap();
    let mut buffer = [0u8; 5];
    stream.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"hello");
    handle.stop();
}

#[tokio::test]
async fn socks5_userpass_requires_valid_credentials() {
    let target = echo_server().await;
    let config = settings(ProxyProtocol::Socks, AuthMode::UserPass);
    config.users.lock().unwrap().insert(
        "alice".into(),
        ProxyUser {
            username: "alice".into(),
            password: "secret".into(),
            subscription_id: 7,
            fwmark: 0,
        },
    );
    let (handle, port) = start(config).await;

    let mut bad = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    bad.write_all(&[5, 1, 2]).await.unwrap();
    let mut reply = [0u8; 2];
    bad.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 2]);
    bad.write_all(&[
        1, 5, b'a', b'l', b'i', b'c', b'e', 5, b'w', b'r', b'o', b'n', b'g',
    ])
    .await
    .unwrap();
    let mut auth = [0u8; 2];
    bad.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, [1, 1]);

    let mut good = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    good.write_all(&[5, 1, 2]).await.unwrap();
    good.read_exact(&mut reply).await.unwrap();
    good.write_all(&[
        1, 5, b'a', b'l', b'i', b'c', b'e', 6, b's', b'e', b'c', b'r', b'e', b't',
    ])
    .await
    .unwrap();
    good.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, [1, 0]);
    let mut request = vec![5, 1, 0, 1];
    match target {
        SocketAddr::V4(address) => request.extend_from_slice(&address.ip().octets()),
        SocketAddr::V6(_) => unreachable!(),
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    good.write_all(&request).await.unwrap();
    let mut head = [0u8; 10];
    good.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0);
    good.write_all(b"abc").await.unwrap();
    let mut buffer = [0u8; 3];
    good.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"abc");
    handle.stop();
}

#[tokio::test]
async fn removing_a_subscription_kills_its_proxy_session() {
    let target = echo_server().await;
    let config = settings(ProxyProtocol::Socks, AuthMode::UserPass);
    config.users.lock().unwrap().insert(
        "alice".into(),
        ProxyUser {
            username: "alice".into(),
            password: "secret".into(),
            subscription_id: 7,
            fwmark: 0,
        },
    );
    let (handle, port) = start(config).await;

    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(&[5, 1, 2]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 2]);
    stream
        .write_all(&[
            1, 5, b'a', b'l', b'i', b'c', b'e', 6, b's', b'e', b'c', b'r', b'e', b't',
        ])
        .await
        .unwrap();
    let mut auth = [0u8; 2];
    stream.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, [1, 0]);

    let mut request = vec![5, 1, 0, 1];
    match target {
        SocketAddr::V4(address) => request.extend_from_slice(&address.ip().octets()),
        SocketAddr::V6(_) => unreachable!(),
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0);
    stream.write_all(b"live").await.unwrap();
    let mut echoed = [0u8; 4];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"live");

    handle.retain_subscriptions(&BTreeSet::new());
    let result = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut [0u8; 1])).await;
    assert_eq!(result.unwrap().unwrap(), 0, "session should be closed");
    handle.stop();
}

#[tokio::test]
async fn rotating_a_password_kills_the_existing_session() {
    let target = echo_server().await;
    let config = settings(ProxyProtocol::Socks, AuthMode::UserPass);
    config.users.lock().unwrap().insert(
        "alice".into(),
        ProxyUser {
            username: "alice".into(),
            password: "secret".into(),
            subscription_id: 7,
            fwmark: 0,
        },
    );
    let (handle, port) = start(config).await;

    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(&[5, 1, 2]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    stream
        .write_all(&[
            1, 5, b'a', b'l', b'i', b'c', b'e', 6, b's', b'e', b'c', b'r', b'e', b't',
        ])
        .await
        .unwrap();
    let mut auth = [0u8; 2];
    stream.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, [1, 0]);

    let mut request = vec![5, 1, 0, 1];
    match target {
        SocketAddr::V4(address) => request.extend_from_slice(&address.ip().octets()),
        SocketAddr::V6(_) => unreachable!(),
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0);

    handle.set_users(BTreeMap::from([(
        "alice".into(),
        ProxyUser {
            username: "alice".into(),
            password: "new-secret".into(),
            subscription_id: 7,
            fwmark: 0,
        },
    )]));
    let result = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut [0u8; 1])).await;
    assert_eq!(result.unwrap().unwrap(), 0, "session should be closed");
    handle.stop();
}

#[tokio::test]
async fn rotating_a_password_kills_an_http_session() {
    let target = echo_server().await;
    let config = settings(ProxyProtocol::Http, AuthMode::UserPass);
    config.users.lock().unwrap().insert(
        "alice".into(),
        ProxyUser {
            username: "alice".into(),
            password: "secret".into(),
            subscription_id: 7,
            fwmark: 0,
        },
    );
    let (handle, port) = start(config).await;

    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let credentials = BASE64.encode("alice:secret");
    let request = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {credentials}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        response.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&response).contains("200"));
    stream.write_all(b"live").await.unwrap();
    let mut echoed = [0u8; 4];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"live");

    handle.set_users(BTreeMap::from([(
        "alice".into(),
        ProxyUser {
            username: "alice".into(),
            password: "new-secret".into(),
            subscription_id: 7,
            fwmark: 0,
        },
    )]));
    let result = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut [0u8; 1])).await;
    assert_eq!(result.unwrap().unwrap(), 0, "session should be closed");
    handle.stop();
}

#[tokio::test]
async fn http_connect_relays_tcp() {
    let target = echo_server().await;
    let (handle, port) = start(settings(ProxyProtocol::Http, AuthMode::None)).await;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n", target, target);
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        response.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&response).contains("200"));
    stream.write_all(b"hello").await.unwrap();
    let mut buffer = [0u8; 5];
    stream.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"hello");
    handle.stop();
}

#[tokio::test]
async fn http_forwarding_relays_plain_http() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            request.push(byte[0]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    });

    let (handle, port) = start(settings(ProxyProtocol::Http, AuthMode::None)).await;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    assert!(response.contains("200 OK"), "{response}");
    assert!(response.ends_with("ok"), "{response}");
    handle.stop();
}

#[tokio::test]
async fn mixed_accepts_socks_and_http() {
    let target = echo_server().await;
    let (handle, port) = start(settings(ProxyProtocol::Mixed, AuthMode::None)).await;
    let mut socks = socks_connect(port, target).await;
    socks.write_all(b"socks").await.unwrap();
    let mut buffer = [0u8; 5];
    socks.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"socks");

    let mut http = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n", target, target);
    http.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        http.read_exact(&mut byte).await.unwrap();
        response.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&response).contains("200"));
    http.write_all(b"http").await.unwrap();
    let mut buffer = [0u8; 4];
    http.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"http");
    handle.stop();
}

#[tokio::test]
async fn socks5_udp_associate_relays_datagrams() {
    let udp_target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_address = udp_target.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 1024];
        loop {
            let (length, from) = udp_target.recv_from(&mut buffer).await.unwrap();
            let _ = udp_target.send_to(&buffer[..length], from).await;
        }
    });

    let (handle, port) = start(settings(ProxyProtocol::Socks, AuthMode::None)).await;
    let mut control = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    control.read_exact(&mut reply).await.unwrap();
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut head = [0u8; 4];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0);
    let mut address = [0u8; 6];
    control.read_exact(&mut address).await.unwrap();
    let relay = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(
            address[0], address[1], address[2], address[3],
        )),
        u16::from_be_bytes([address[4], address[5]]),
    );

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = vec![0, 0, 0, 1];
    match target_address {
        SocketAddr::V4(address) => packet.extend_from_slice(&address.ip().octets()),
        SocketAddr::V6(_) => unreachable!(),
    }
    packet.extend_from_slice(&target_address.port().to_be_bytes());
    packet.extend_from_slice(b"udp");
    client.send_to(&packet, relay).await.unwrap();
    let mut buffer = [0u8; 64];
    let (length, from) =
        tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(from, relay);
    assert_eq!(&buffer[10..length], b"udp");
    handle.stop();
}

#[test]
fn authority_parsing_handles_ports_and_ipv6() {
    assert_eq!(
        parse_authority("example.com", 443).unwrap(),
        ("example.com".into(), 443)
    );
    assert_eq!(
        parse_authority("example.com:8443", 443).unwrap(),
        ("example.com".into(), 8443)
    );
    assert_eq!(
        parse_authority("[::1]:8443", 443).unwrap(),
        ("::1".into(), 8443)
    );
    assert_eq!(parse_authority("[::1]", 443).unwrap(), ("::1".into(), 443));
}

#[test]
fn settings_signatures_split_listener_and_users() {
    let mut config = settings(ProxyProtocol::Socks, AuthMode::UserPass);
    let listener = config.listener_signature();
    let users = config.users_signature();
    config.users.lock().unwrap().insert(
        "a".into(),
        ProxyUser {
            username: "a".into(),
            password: "b".into(),
            subscription_id: 1,
            fwmark: 0,
        },
    );
    assert_eq!(listener, config.listener_signature());
    assert_ne!(users, config.users_signature());
    let before = config.users_signature();
    config.users.lock().unwrap().get_mut("a").unwrap().fwmark = 0x4000_0000 + 1;
    assert_ne!(before, config.users_signature());
    config.fwmark = 42;
    assert!(config.listener_signature().contains("42"));
    let stored = config.users.lock().unwrap().get("a").unwrap().clone();
    assert!(config.user_current(&stored));
    config.users.lock().unwrap().get_mut("a").unwrap().password = "c".into();
    assert!(!config.user_current(&stored));
}

#[test]
fn authenticated_sessions_prefer_the_subscription_mark() {
    let mut config = settings(ProxyProtocol::Socks, AuthMode::UserPass);
    config.fwmark = 77;
    let user = ProxyUser {
        username: "alice".into(),
        password: "secret".into(),
        subscription_id: 7,
        fwmark: 0x4000_0000 + 1_000,
    };
    assert_eq!(session_mark(&config, Some(&user)), 0x4000_0000 + 1_000);
    assert_eq!(session_mark(&config, None), 77);
    let anonymous = ProxyUser { fwmark: 0, ..user };
    assert_eq!(session_mark(&config, Some(&anonymous)), 77);
}

#[test]
fn shared_usage_is_updated() {
    let config = settings(ProxyProtocol::Socks, AuthMode::None);
    record(&config, Some(9), "127.0.0.1".parse().unwrap(), 123);
    assert_eq!(config.usage.lock().unwrap().get(&9).copied(), Some(123));
    let _ = Arc::clone(&config.usage);
}

#[test]
fn fail_closed_connect_errors_are_not_noise() {
    let error = anyhow::Error::from(io::Error::from(io::ErrorKind::InvalidInput));
    assert!(benign(&error));
    let error = anyhow::Error::from(io::Error::from(io::ErrorKind::TimedOut));
    assert!(!benign(&error));
}
