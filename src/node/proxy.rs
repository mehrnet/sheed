//! Native SOCKS5, HTTP, and mixed proxy listeners.
//!
//! One listener is started per `(inbound, outbound)` egress group. Outbound
//! sockets carry the group fwmark, so the kernel sends their traffic through
//! the same outbound table as the tunnel and process-global protocols.
//!
//! SOCKS5 supports CONNECT and UDP ASSOCIATE. HTTP supports CONNECT and
//! plain HTTP forwarding. Mixed auto-detects SOCKS5 vs HTTP on the first byte.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use httparse::Header;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};

use crate::node::shadowsocks_stats::SharedUsage;

const MAX_HEADER: usize = 64 * 1024;
const UDP_IDLE: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONNECTIONS: usize = 1024;
const MAX_UDP_TARGETS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProtocol {
    Socks,
    Http,
    Mixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    None,
    UserPass,
}

impl AuthMode {
    pub fn parse(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some("userpass" | "user-pass" | "password") => Self::UserPass,
            _ => Self::None,
        }
    }
}

/// Private mark for authenticated proxy sessions. Zero falls back to the
/// listener's shared group mark.
pub(crate) fn proxy_session_mark(
    route: &crate::control::PolicyRoute,
    group: &crate::control::ListenerGroup,
) -> u32 {
    crate::node::kernel::proxy_mark(route.fwmark)
        .and_then(|mark| u32::try_from(mark).ok())
        .unwrap_or_else(|| u32::try_from(group.fwmark).unwrap_or(0))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyUser {
    pub username: String,
    pub password: String,
    pub subscription_id: u64,
    /// Private mark for this subscription's proxy sessions. Zero falls back to
    /// the listener's shared group mark.
    pub fwmark: u32,
}

#[derive(Clone)]
pub struct ProxySettings {
    pub protocol: ProxyProtocol,
    pub listen: String,
    pub port: u16,
    pub auth: AuthMode,
    pub udp: bool,
    pub fwmark: u32,
    /// Username -> authenticated subscription and its private session mark.
    pub users: Arc<Mutex<BTreeMap<String, ProxyUser>>>,
    pub sessions: SessionRegistry,
    pub usage: SharedUsage,
}

impl ProxySettings {
    /// Listener settings only. User changes update the auth map in place so
    /// existing sessions for other users are not interrupted.
    pub fn listener_signature(&self) -> String {
        format!(
            "{:?}|{}|{}|{:?}|{}|{}",
            self.protocol, self.listen, self.port, self.auth, self.udp, self.fwmark
        )
    }

    pub fn users_signature(&self) -> String {
        let users = self.users.lock().expect("proxy users lock");
        users
            .iter()
            .map(|(name, user)| {
                format!(
                    "{name}:{}:{}:{}",
                    user.password, user.subscription_id, user.fwmark
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    /// True while the authenticated user is still present unchanged. Used
    /// after session registration to close the auth/update race.
    fn user_current(&self, user: &ProxyUser) -> bool {
        self.users
            .lock()
            .ok()
            .and_then(|users| users.get(&user.username).cloned())
            .is_some_and(|current| current == *user)
    }
}

#[derive(Clone, Default)]
pub struct SessionRegistry {
    inner: Arc<Mutex<RegistryInner>>,
}

#[derive(Default)]
struct RegistryInner {
    next: u64,
    sessions: BTreeMap<u64, BTreeMap<u64, watch::Sender<bool>>>,
}

impl SessionRegistry {
    fn register(&self, subscription: u64) -> SessionGuard {
        let (sender, receiver) = watch::channel(false);
        let mut inner = self.inner.lock().expect("proxy sessions lock");
        inner.next = inner.next.wrapping_add(1);
        let id = inner.next;
        inner
            .sessions
            .entry(subscription)
            .or_default()
            .insert(id, sender);
        SessionGuard {
            registry: self.clone(),
            subscription,
            id,
            receiver,
        }
    }

    fn retain(&self, subscriptions: &BTreeSet<u64>) {
        let removed: Vec<u64> = {
            let inner = self.inner.lock().expect("proxy sessions lock");
            inner
                .sessions
                .keys()
                .filter(|subscription| !subscriptions.contains(subscription))
                .copied()
                .collect()
        };
        for subscription in removed {
            self.kick(subscription);
        }
    }

    fn kick(&self, subscription: u64) {
        let sessions = {
            let mut inner = self.inner.lock().expect("proxy sessions lock");
            inner.sessions.remove(&subscription)
        };
        if let Some(sessions) = sessions {
            let count = sessions.len();
            for (_, sender) in sessions {
                let _ = sender.send(true);
            }
            eprintln!("proxy cutoff: subscription {subscription}, {count} session(s)");
        }
    }

    fn kick_all(&self) {
        let sessions = {
            let mut inner = self.inner.lock().expect("proxy sessions lock");
            std::mem::take(&mut inner.sessions)
        };
        for (_, senders) in sessions {
            for (_, sender) in senders {
                let _ = sender.send(true);
            }
        }
    }
}

struct SessionGuard {
    registry: SessionRegistry,
    subscription: u64,
    id: u64,
    receiver: watch::Receiver<bool>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let mut inner = self.registry.inner.lock().expect("proxy sessions lock");
        let mut remove_subscription = false;
        if let Some(sessions) = inner.sessions.get_mut(&self.subscription) {
            sessions.remove(&self.id);
            remove_subscription = sessions.is_empty();
        }
        if remove_subscription {
            inner.sessions.remove(&self.subscription);
        }
    }
}

struct Kill {
    receiver: watch::Receiver<bool>,
}

impl Kill {
    fn new(receiver: watch::Receiver<bool>) -> Self {
        Self { receiver }
    }

    fn cancelled(&self) -> bool {
        *self.receiver.borrow()
    }

    async fn changed(&mut self) {
        if self.cancelled() {
            return;
        }
        let _ = self.receiver.changed().await;
    }
}

pub struct ProxyHandle {
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    users: Arc<Mutex<BTreeMap<String, ProxyUser>>>,
    sessions: SessionRegistry,
}

impl ProxyHandle {
    pub fn stop(self) {
        let _ = self.shutdown.send(true);
        self.sessions.kick_all();
        self.task.abort();
    }

    /// Replace the auth map without dropping healthy sessions. Removed
    /// credentials and mark changes terminate that subscription's sessions so
    /// they cannot keep using a stale kernel route.
    pub fn set_users(&self, users: BTreeMap<String, ProxyUser>) {
        let mut slot = self.users.lock().expect("proxy users lock");
        let mut revoked = BTreeSet::new();
        for (name, old) in slot.iter() {
            match users.get(name) {
                Some(new)
                    if new.password == old.password
                        && new.subscription_id == old.subscription_id
                        && new.fwmark == old.fwmark => {}
                Some(new) => {
                    revoked.insert(old.subscription_id);
                    revoked.insert(new.subscription_id);
                }
                None => {
                    revoked.insert(old.subscription_id);
                }
            }
        }
        *slot = users;
        drop(slot);
        if !revoked.is_empty() {
            eprintln!("proxy auth: revoking subscriptions {revoked:?}");
        }
        for subscription in revoked {
            self.sessions.kick(subscription);
        }
    }

    /// Kill sessions for subscriptions that are no longer allowed on this
    /// group (blackholed, disabled, or rerouted).
    pub fn retain_subscriptions(&self, subscriptions: &BTreeSet<u64>) {
        self.sessions.retain(subscriptions);
    }
}

pub fn spawn(settings: ProxySettings) -> Result<ProxyHandle> {
    if tokio::runtime::Handle::try_current().is_err() {
        bail!("proxy listeners require a tokio runtime");
    }
    let users = settings.users.clone();
    let sessions = settings.sessions.clone();
    let (shutdown, receiver) = watch::channel(false);
    let task = tokio::spawn(async move {
        if let Err(error) = run(settings, receiver).await {
            eprintln!("proxy listener: {error:#}");
        }
    });
    Ok(ProxyHandle {
        shutdown,
        task,
        users,
        sessions,
    })
}

async fn run(settings: ProxySettings, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    let address = format!("{}:{}", settings.listen, settings.port);
    let listener = TcpListener::bind(&address)
        .await
        .with_context(|| format!("binding proxy listener {address}"))?;
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = accepted.context("accepting proxy connection")?;
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    eprintln!("proxy client {peer}: connection limit reached");
                    continue;
                };
                let settings = settings.clone();
                let connection_shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut listener_kill = Kill::new(connection_shutdown.clone());
                    let result = tokio::select! {
                        result = handle_client(
                            stream,
                            peer,
                            settings,
                            connection_shutdown,
                        ) => result,
                        _ = listener_kill.changed() => Ok(()),
                    };
                    if let Err(error) = result && !benign(&error) {
                        eprintln!("proxy client {peer}: {error:#}");
                    }
                });
            }
        }
    }
    Ok(())
}

fn benign(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::NotConnected
                // A blackholed policy table reports EINVAL on connect. That is
                // an expected fail-closed result for an exhausted user, not a
                // listener failure.
                | io::ErrorKind::InvalidInput
                | io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::HostUnreachable
        )
    )
}

async fn handle_client(
    stream: TcpStream,
    peer: SocketAddr,
    settings: ProxySettings,
    listener_shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let protocol = match settings.protocol {
        ProxyProtocol::Socks => ProxyProtocol::Socks,
        ProxyProtocol::Http => ProxyProtocol::Http,
        ProxyProtocol::Mixed => {
            let mut first = [0u8; 1];
            let n = stream.peek(&mut first).await?;
            if n == 0 {
                return Ok(());
            }
            if first[0] == 0x05 {
                ProxyProtocol::Socks
            } else {
                ProxyProtocol::Http
            }
        }
    };
    match protocol {
        ProxyProtocol::Socks => socks5(stream, peer, settings, listener_shutdown).await,
        ProxyProtocol::Http => http(stream, peer, settings, listener_shutdown).await,
        ProxyProtocol::Mixed => unreachable!(),
    }
}

fn authenticate(settings: &ProxySettings, username: &str, password: &str) -> Option<ProxyUser> {
    settings
        .users
        .lock()
        .ok()?
        .get(username)
        .filter(|user| user.password == password)
        .cloned()
}

/// Per-user mark when the session is authenticated, otherwise the group mark
/// used by anonymous listeners.
fn session_mark(settings: &ProxySettings, user: Option<&ProxyUser>) -> u32 {
    user.map(|user| user.fwmark)
        .filter(|mark| *mark != 0)
        .unwrap_or(settings.fwmark)
}

fn record(settings: &ProxySettings, subscription: Option<u64>, bytes: u64) {
    let Some(subscription) = subscription else {
        return;
    };
    if let Ok(mut usage) = settings.usage.lock() {
        let entry = usage.entry(subscription).or_insert(0);
        *entry = entry.saturating_add(bytes);
    }
}

/// Connect with the group fwmark applied before the TCP handshake.
async fn connect_marked(target: SocketAddr, mark: u32) -> Result<TcpStream> {
    let domain = if target.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .with_context(|| format!("creating outbound socket for {target}"))?;
    socket.set_nonblocking(true)?;
    if mark != 0 {
        socket
            .set_mark(mark)
            .with_context(|| format!("setting SO_MARK {mark} on outbound socket"))?;
    }
    match socket.connect(&target.into()) {
        Ok(()) => {}
        Err(error)
            if error.raw_os_error() == Some(libc::EINPROGRESS)
                || error.raw_os_error() == Some(libc::EWOULDBLOCK) => {}
        Err(error) => {
            return Err(error).with_context(|| format!("connecting to {target}"));
        }
    }
    let std_stream: std::net::TcpStream = socket.into();
    let stream = TcpStream::from_std(std_stream)?;
    stream.writable().await?;
    if let Some(error) = stream.take_error()? {
        return Err(error).with_context(|| format!("connecting to {target}"));
    }
    Ok(stream)
}

async fn connect_proxy(target: SocketAddr, mark: u32) -> Result<TcpStream> {
    tokio::time::timeout(CONNECT_TIMEOUT, connect_marked(target, mark))
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "connecting to {target}: timed out after {}s",
                CONNECT_TIMEOUT.as_secs()
            )
        })?
}

/// Bind a UDP socket with the group fwmark applied.
fn bind_udp_marked(ip: IpAddr, mark: u32) -> Result<UdpSocket> {
    let domain = if ip.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .context("creating UDP relay socket")?;
    socket.set_nonblocking(true)?;
    if mark != 0 {
        socket
            .set_mark(mark)
            .with_context(|| format!("setting SO_MARK {mark} on UDP relay"))?;
    }
    socket.bind(&SocketAddr::new(ip, 0).into())?;
    let std_socket: std::net::UdpSocket = socket.into();
    Ok(UdpSocket::from_std(std_socket)?)
}

async fn resolve_host(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("resolving {host}:{port}"))?
        .collect();
    // Prefer IPv4: many nodes have a public IPv4 address but no working IPv6
    // route. A direct client often falls back automatically; the proxy must
    // choose deterministically.
    addresses
        .iter()
        .copied()
        .find(SocketAddr::is_ipv4)
        .or_else(|| addresses.first().copied())
        .with_context(|| format!("no address for {host}:{port}"))
}

async fn socks5(
    mut stream: TcpStream,
    peer: SocketAddr,
    settings: ProxySettings,
    listener_shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 {
        bail!("not a SOCKS5 greeting");
    }
    let mut methods = vec![0u8; usize::from(greeting[1])];
    stream.read_exact(&mut methods).await?;
    let method = match settings.auth {
        AuthMode::None => {
            if !methods.contains(&0x00) {
                stream.write_all(&[0x05, 0xff]).await?;
                bail!("client did not offer no-auth");
            }
            0x00
        }
        AuthMode::UserPass => {
            if !methods.contains(&0x02) {
                stream.write_all(&[0x05, 0xff]).await?;
                bail!("client did not offer username/password auth");
            }
            0x02
        }
    };
    stream.write_all(&[0x05, method]).await?;

    let user = if method == 0x02 {
        let mut version = [0u8; 2];
        stream.read_exact(&mut version).await?;
        if version[0] != 0x01 {
            bail!("unsupported SOCKS5 auth version");
        }
        let mut username = vec![0u8; usize::from(version[1])];
        stream.read_exact(&mut username).await?;
        let mut length = [0u8; 1];
        stream.read_exact(&mut length).await?;
        let mut password = vec![0u8; usize::from(length[0])];
        stream.read_exact(&mut password).await?;
        let username = String::from_utf8_lossy(&username).into_owned();
        let password = String::from_utf8_lossy(&password).into_owned();
        match authenticate(&settings, &username, &password) {
            Some(user) => {
                stream.write_all(&[0x01, 0x00]).await?;
                Some(user)
            }
            None => {
                stream.write_all(&[0x01, 0x01]).await?;
                bail!("invalid SOCKS5 credentials");
            }
        }
    } else {
        None
    };
    let session_guard = user
        .as_ref()
        .map(|user| settings.sessions.register(user.subscription_id));
    if let Some(user) = &user
        && !settings.user_current(user)
    {
        bail!("proxy credentials changed during authentication");
    }
    let subscription = user.as_ref().map(|user| user.subscription_id);
    let mark = session_mark(&settings, user.as_ref());
    let mut kill = match &session_guard {
        Some(guard) => Kill::new(guard.receiver.clone()),
        None => Kill::new(listener_shutdown),
    };

    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != 0x05 {
        bail!("unsupported SOCKS5 request version");
    }
    let command = request[1];
    let target = read_socks_address(&mut stream, request[3]).await?;

    match command {
        0x01 => {
            let mut outbound = connect_proxy(target, mark).await?;
            let bound = outbound.local_addr().unwrap_or(target);
            stream.write_all(&socks_reply(0x00, bound)).await?;
            let (to_target, to_client) = copy_until(&mut stream, &mut outbound, &mut kill).await?;
            record(&settings, subscription, to_target + to_client);
        }
        0x03 if settings.udp => {
            let local_ip = stream
                .local_addr()
                .map(|address| address.ip())
                .unwrap_or(peer.ip());
            let udp = bind_udp_marked(local_ip, mark)?;
            let relay = udp.local_addr()?;
            stream.write_all(&socks_reply(0x00, relay)).await?;
            udp_associate(stream, udp, peer, subscription, settings, kill).await?;
        }
        _ => {
            stream.write_all(&socks_reply(0x07, target)).await?;
            bail!("unsupported SOCKS5 command {command}");
        }
    }
    Ok(())
}

async fn read_socks_address(stream: &mut TcpStream, atyp: u8) -> Result<SocketAddr> {
    let address = match atyp {
        0x01 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        0x04 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut name = vec![0u8; usize::from(length[0])];
            stream.read_exact(&mut name).await?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            let host = String::from_utf8(name).context("SOCKS5 domain is not UTF-8")?;
            return resolve_host(&host, u16::from_be_bytes(port)).await;
        }
        _ => bail!("unsupported SOCKS5 address type {atyp}"),
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(SocketAddr::new(address, u16::from_be_bytes(port)))
}

fn socks_reply(code: u8, address: SocketAddr) -> Vec<u8> {
    let mut reply = vec![0x05, code, 0x00];
    match address {
        SocketAddr::V4(address) => {
            reply.push(0x01);
            reply.extend_from_slice(&address.ip().octets());
        }
        SocketAddr::V6(address) => {
            reply.push(0x04);
            reply.extend_from_slice(&address.ip().octets());
        }
    }
    reply.extend_from_slice(&address.port().to_be_bytes());
    reply
}

async fn udp_associate(
    mut control: TcpStream,
    udp: UdpSocket,
    peer: SocketAddr,
    subscription: Option<u64>,
    settings: ProxySettings,
    mut kill: Kill,
) -> Result<()> {
    let mut targets = BTreeSet::new();
    let mut client = None;
    let mut buffer = vec![0u8; 65_535];
    let mut control_buffer = [0u8; 1];
    loop {
        tokio::select! {
            _ = tokio::time::sleep(UDP_IDLE) => break,
            _ = kill.changed() => break,
            read = control.read(&mut control_buffer) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            received = udp.recv_from(&mut buffer) => {
                let (length, from) = received?;
                // The target can share the client's source IP (for example
                // 127.0.0.1 in tests), so classify by the full address.
                let is_target_response =
                    targets.contains(&from) && client.is_some_and(|client| client != from);
                if is_target_response {
                    if let Some(client) = client {
                        let packet = wrap_udp(from, &buffer[..length]);
                        let sent = udp.send_to(&packet, client).await?;
                        record(&settings, subscription, sent as u64);
                    }
                } else if from.ip() == peer.ip()
                    && let Some((target, offset)) = parse_udp_target(&buffer[..length]).await
                {
                    client = Some(from);
                    if targets.len() >= MAX_UDP_TARGETS {
                        targets.clear();
                    }
                    targets.insert(target);
                    let sent = udp.send_to(&buffer[offset..length], target).await?;
                    record(&settings, subscription, sent as u64);
                }
            }
        }
    }
    Ok(())
}

async fn parse_udp_target(packet: &[u8]) -> Option<(SocketAddr, usize)> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return None;
    }
    match packet[3] {
        0x01 => {
            if packet.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            Some((SocketAddr::new(ip.into(), port), 10))
        }
        0x04 => {
            if packet.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            Some((SocketAddr::new(Ipv6Addr::from(octets).into(), port), 22))
        }
        0x03 => {
            if packet.len() < 5 {
                return None;
            }
            let length = usize::from(packet[4]);
            if packet.len() < 5 + length + 2 {
                return None;
            }
            let host = std::str::from_utf8(&packet[5..5 + length]).ok()?;
            let port = u16::from_be_bytes([packet[5 + length], packet[6 + length]]);
            let target = resolve_host(host, port).await.ok()?;
            Some((target, 5 + length + 2))
        }
        _ => None,
    }
}

fn wrap_udp(source: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x00, 0x00, 0x00];
    match source {
        SocketAddr::V4(address) => {
            packet.push(0x01);
            packet.extend_from_slice(&address.ip().octets());
        }
        SocketAddr::V6(address) => {
            packet.push(0x04);
            packet.extend_from_slice(&address.ip().octets());
        }
    }
    packet.extend_from_slice(&source.port().to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

async fn http(
    mut stream: TcpStream,
    peer: SocketAddr,
    settings: ProxySettings,
    listener_shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let (header, body) = read_http_header(&mut stream).await?;
    let mut parsed_headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut parsed_headers);
    let status = request
        .parse(&header)
        .context("parsing HTTP proxy request")?;
    if !status.is_complete() {
        bail!("incomplete HTTP proxy request");
    }
    let method = request.method.unwrap_or_default().to_owned();
    let path = request.path.unwrap_or_default().to_owned();
    let user = match settings.auth {
        AuthMode::None => None,
        AuthMode::UserPass => match http_credentials(request.headers) {
            Some((username, password)) => match authenticate(&settings, &username, &password) {
                Some(user) => Some(user),
                None => {
                    write_407(&mut stream).await?;
                    return Ok(());
                }
            },
            None => {
                write_407(&mut stream).await?;
                return Ok(());
            }
        },
    };
    let session_guard = user
        .as_ref()
        .map(|user| settings.sessions.register(user.subscription_id));
    if let Some(user) = &user
        && !settings.user_current(user)
    {
        bail!("proxy credentials changed during authentication");
    }
    let subscription = user.as_ref().map(|user| user.subscription_id);
    let mark = session_mark(&settings, user.as_ref());
    let mut kill = match &session_guard {
        Some(guard) => Kill::new(guard.receiver.clone()),
        None => Kill::new(listener_shutdown),
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_authority(&path, 443)?;
        let target = resolve_host(&target.0, target.1).await?;
        let mut outbound = connect_proxy(target, mark).await?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !body.is_empty() {
            outbound.write_all(&body).await?;
        }
        let (to_target, to_client) = copy_until(&mut stream, &mut outbound, &mut kill).await?;
        record(&settings, subscription, to_target + to_client);
        return Ok(());
    }

    let (target, host, origin_path) = http_target(&path, request.headers).await?;
    let outgoing = rewrite_http_request(&method, &origin_path, &host, request.headers, &header);
    let mut outbound = connect_proxy(target, mark).await?;
    let content_length = content_length(request.headers);
    outbound.write_all(&outgoing).await?;
    if !body.is_empty() {
        outbound.write_all(&body).await?;
    }
    let mut sent = (outgoing.len() + body.len()) as u64;
    if let Some(length) = content_length {
        let remaining = length.saturating_sub(body.len() as u64);
        if remaining > 0 {
            let mut limited = (&mut stream).take(remaining);
            sent += copy_one(&mut limited, &mut outbound, &mut kill).await?;
        }
    }
    let received = copy_one(&mut outbound, &mut stream, &mut kill).await?;
    record(&settings, subscription, sent + received);
    let _ = peer;
    Ok(())
}

async fn copy_until(
    client: &mut TcpStream,
    outbound: &mut TcpStream,
    kill: &mut Kill,
) -> io::Result<(u64, u64)> {
    tokio::select! {
        result = copy_bidirectional(client, outbound) => result,
        _ = kill.changed() => Ok((0, 0)),
    }
}

async fn copy_one<R, W>(reader: &mut R, writer: &mut W, kill: &mut Kill) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    tokio::select! {
        result = copy(reader, writer) => result,
        _ = kill.changed() => Ok(0),
    }
}

fn http_credentials(headers: &[Header<'_>]) -> Option<(String, String)> {
    let value = headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("proxy-authorization"))
        .and_then(|header| std::str::from_utf8(header.value).ok())?;
    let encoded = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))?;
    let decoded = BASE64.decode(encoded.trim()).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (username, password) = decoded.split_once(':')?;
    Some((username.to_owned(), password.to_owned()))
}

async fn write_407(stream: &mut TcpStream) -> io::Result<()> {
    stream
        .write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\
              Proxy-Authenticate: Basic realm=\"sheed\"\r\n\
              Content-Length: 0\r\n\
              Connection: close\r\n\r\n",
        )
        .await
}

async fn read_http_header(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            bail!("connection closed before HTTP headers");
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let header = buffer[..position + 4].to_vec();
            let body = buffer[position + 4..].to_vec();
            return Ok((header, body));
        }
        if buffer.len() > MAX_HEADER {
            bail!("HTTP headers exceed {MAX_HEADER} bytes");
        }
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16)> {
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, rest) = rest
            .split_once(']')
            .with_context(|| format!("invalid IPv6 authority {authority}"))?;
        let port = rest
            .strip_prefix(':')
            .and_then(|port| port.parse().ok())
            .unwrap_or(default_port);
        return Ok((host.to_owned(), port));
    }
    if let Some((host, port)) = authority.rsplit_once(':')
        && let Ok(port) = port.parse::<u16>()
    {
        return Ok((host.to_owned(), port));
    }
    Ok((authority.to_owned(), default_port))
}

async fn http_target(path: &str, headers: &[Header<'_>]) -> Result<(SocketAddr, String, String)> {
    if let Some(rest) = path.strip_prefix("http://") {
        let (authority, origin) = match rest.split_once('/') {
            Some((authority, rest)) => (authority, format!("/{rest}")),
            None => (rest, "/".to_owned()),
        };
        let (host, port) = parse_authority(authority, 80)?;
        let target = resolve_host(&host, port).await?;
        return Ok((target, authority.to_owned(), origin));
    }
    if let Some(rest) = path.strip_prefix("https://") {
        let (authority, origin) = match rest.split_once('/') {
            Some((authority, rest)) => (authority, format!("/{rest}")),
            None => (rest, "/".to_owned()),
        };
        let (host, port) = parse_authority(authority, 443)?;
        let target = resolve_host(&host, port).await?;
        return Ok((target, authority.to_owned(), origin));
    }
    let host = headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("host"))
        .and_then(|header| std::str::from_utf8(header.value).ok())
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .context("HTTP proxy request has no Host header")?;
    let (name, port) = parse_authority(host, 80)?;
    let target = resolve_host(&name, port).await?;
    Ok((target, host.to_owned(), path.to_owned()))
}

fn content_length(headers: &[Header<'_>]) -> Option<u64> {
    headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("content-length"))
        .and_then(|header| std::str::from_utf8(header.value).ok())
        .and_then(|value| value.trim().parse().ok())
}

fn rewrite_http_request(
    method: &str,
    path: &str,
    host: &str,
    headers: &[Header<'_>],
    original: &[u8],
) -> Vec<u8> {
    let version = if original.starts_with(b"HTTP/1.0") {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    };
    let mut out = format!("{method} {path} {version}\r\n").into_bytes();
    for header in headers {
        if header.name.eq_ignore_ascii_case("proxy-authorization")
            || header.name.eq_ignore_ascii_case("proxy-connection")
            || header.name.eq_ignore_ascii_case("connection")
            || header.name.eq_ignore_ascii_case("keep-alive")
            || header.name.eq_ignore_ascii_case("host")
        {
            continue;
        }
        out.extend_from_slice(header.name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(header.value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Host: ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    out
}

#[cfg(test)]
mod tests {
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
        record(&config, Some(9), 123);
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
}
