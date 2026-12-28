//! Connection actor, readiness endpoint, and graceful drain.
//!
//! The control listener and the local HTTP health listener share one process:
//!
//! * control (usually `127.0.0.1:54331`, behind nginx stream passthrough)
//! * readiness/health (usually `127.0.0.1:54330`, behind nginx HTTP)
//!
//! On SIGTERM the binary flips readiness to 503, stops accepting new control
//! connections, sends a `Drain` message to every connected node, and waits for
//! connections to close or a deadline. Nodes keep their data plane alive and
//! reconnect with jitter; the proxy sends new connections to the green
//! process.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::control::protocol::{
    ConnectionId, DrainReason, MAX_FRAME_BYTES, Message, NodeId, NodeUpdateCommand, ProtocolError,
};
use crate::control::{Drain, read_message, write_message};
use crate::store::{JournalAppend, PgStore};
use crate::transport::{ServerConfig, TlsAcceptor};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::time::{MissedTickBehavior, timeout};

use crate::panel::{LiveMetrics, MasterService, PeerIdentity, ServiceError, ServiceEvent};

pub const DEFAULT_HTTP_ADDR: &str = "127.0.0.1:54330";
pub const DEFAULT_CONTROL_ADDR: &str = "127.0.0.1:54331";
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
pub const DRAIN_JITTER_MS: u32 = 5_000;

const COMMAND_QUEUE: usize = 256;
const OUTBOUND_QUEUE: usize = 256;
const READER_QUEUE: usize = 64;
const EVENT_QUEUE: usize = 256;
const TICK_INTERVAL: Duration = Duration::from_secs(1);
const MAX_PENDING_HANDSHAKES: usize = 64;
const MAX_ACTIVE_CONTROL_CONNECTIONS: usize = 256;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONTROL_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const ROUTE_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleState {
    Serving,
    Draining,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NodeUpdateSendError {
    #[error("node is offline")]
    Offline,
    #[error("node does not support dashboard-triggered updates")]
    Unsupported,
    #[error("node control queue is busy")]
    Busy,
    #[error("control actor stopped")]
    Stopped,
}

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("store error: {0}")]
    Store(#[from] crate::store::StoreError),
    #[error("service error: {0}")]
    Service(#[from] ServiceError),
    #[error("server actor stopped")]
    Stopped,
    #[error("service failed: {0}")]
    ServiceFailed(String),
    #[error("server task failed: {0}")]
    Join(String),
}

enum Command {
    Connected {
        peer: PeerIdentity,
        outbound: mpsc::Sender<Message>,
        reply: oneshot::Sender<ConnectionId>,
    },
    Incoming {
        connection_id: ConnectionId,
        message: Message,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Disconnected {
        connection_id: ConnectionId,
    },
    Drain {
        deadline: u64,
        reason: DrainReason,
        reply: oneshot::Sender<()>,
    },
    SendNodeUpdate {
        node_id: NodeId,
        command: NodeUpdateCommand,
        reply: oneshot::Sender<Result<(), NodeUpdateSendError>>,
    },
}

#[derive(Clone)]
pub struct ServerHandle {
    commands: mpsc::Sender<Command>,
    state: watch::Sender<LifecycleState>,
    live: LiveMetrics,
}

impl ServerHandle {
    /// Readiness signal for the health endpoint.
    pub fn state(&self) -> watch::Receiver<LifecycleState> {
        self.state.subscribe()
    }

    /// Live per-node metrics shared with the control actor.
    pub fn live_metrics(&self) -> LiveMetrics {
        self.live.clone()
    }

    /// Begin graceful drain. The actor sends `Drain` to all nodes and exits
    /// after every connection closes or `deadline` (Unix seconds) is reached.
    pub async fn drain(&self, deadline: u64, reason: DrainReason) -> Result<(), ServerError> {
        let (reply, response) = oneshot::channel();
        if self
            .commands
            .send(Command::Drain {
                deadline,
                reason,
                reply,
            })
            .await
            .is_err()
        {
            // The actor already stopped; draining is a no-op.
            return Ok(());
        }
        // The actor may have stopped after accepting the command; that is
        // still a completed drain.
        let _ = response.await;
        Ok(())
    }

    /// Send one dashboard-triggered update command to a connected node.
    pub async fn send_node_update(
        &self,
        node_id: NodeId,
        command: NodeUpdateCommand,
    ) -> Result<(), NodeUpdateSendError> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::SendNodeUpdate {
                node_id,
                command,
                reply,
            })
            .await
            .map_err(|_| NodeUpdateSendError::Stopped)?;
        response.await.map_err(|_| NodeUpdateSendError::Stopped)?
    }

    async fn register(
        &self,
        peer: PeerIdentity,
    ) -> Result<(ConnectionId, mpsc::Receiver<Message>), ServerError> {
        let (outbound, receiver) = mpsc::channel(OUTBOUND_QUEUE);
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::Connected {
                peer,
                outbound,
                reply,
            })
            .await
            .map_err(|_| ServerError::Stopped)?;
        let connection_id = response.await.map_err(|_| ServerError::Stopped)?;
        Ok((connection_id, receiver))
    }

    async fn incoming(
        &self,
        connection_id: ConnectionId,
        message: Message,
    ) -> Result<(), ServerError> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::Incoming {
                connection_id,
                message,
                reply,
            })
            .await
            .map_err(|_| ServerError::Stopped)?;
        match response.await.map_err(|_| ServerError::Stopped)? {
            Ok(()) => Ok(()),
            Err(error) => Err(ServerError::ServiceFailed(error)),
        }
    }

    async fn disconnect(&self, connection_id: ConnectionId) {
        let _ = self
            .commands
            .send(Command::Disconnected { connection_id })
            .await;
    }
}

/// Spawn the service actor and the Postgres notification listener.
pub async fn spawn(
    service: MasterService,
) -> Result<
    (
        ServerHandle,
        tokio::task::JoinHandle<Result<(), ServerError>>,
    ),
    ServerError,
> {
    let mut listener = service.store().listener().await?;
    let (event_tx, event_rx) = mpsc::channel(EVENT_QUEUE);
    let listener_task = tokio::spawn(async move {
        while let Ok(notification) = listener.recv().await {
            if let Some(event) =
                ServiceEvent::from_notification(notification.channel(), notification.payload())
                && event_tx.send(event).await.is_err()
            {
                break;
            }
        }
    });

    let (commands, command_rx) = mpsc::channel(COMMAND_QUEUE);
    let (state_tx, _) = watch::channel(LifecycleState::Serving);
    let handle = ServerHandle {
        commands,
        state: state_tx.clone(),
        live: service.live_metrics(),
    };
    let actor = tokio::spawn(run_actor(
        service,
        command_rx,
        event_rx,
        listener_task,
        state_tx,
    ));
    Ok((handle, actor))
}

async fn run_actor(
    mut service: MasterService,
    mut commands: mpsc::Receiver<Command>,
    mut events: mpsc::Receiver<ServiceEvent>,
    listener_task: tokio::task::JoinHandle<()>,
    state: watch::Sender<LifecycleState>,
) -> Result<(), ServerError> {
    let mut outbound: BTreeMap<ConnectionId, mpsc::Sender<Message>> = BTreeMap::new();
    let mut events_open = true;
    let mut draining = false;
    let mut drain_deadline = 0u64;
    let mut ticker = tokio::time::interval(TICK_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let result = loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(Command::Connected { peer, outbound: sender, reply }) => {
                    let connection_id = service.connect_peer(peer);
                    let _ = reply.send(connection_id);
                    if !draining {
                        outbound.insert(connection_id, sender);
                    }
                    // During drain, dropping the sender closes the connection
                    // immediately; the node will reconnect to the new process.
                }
                Some(Command::Incoming { connection_id, message, reply }) => {
                    let now = unix_time_secs();
                    match service.handle(connection_id, message, now).await {
                        Ok(output) => {
                            let closures = service.take_close_requests();
                            // Reply before routing. The connection loop must
                            // resume so it can drain this connection's outbound
                            // queue while `route` waits for capacity.
                            let _ = reply.send(Ok(()));
                            route(&mut outbound, output).await;
                            close_connections(&mut outbound, closures);
                        }
                        Err(error) => {
                            let message = error.to_string();
                            let _ = reply.send(Err(message.clone()));
                            let _ = state.send(LifecycleState::Failed);
                            journal_actor_failure(&service, &message).await;
                            break Err(ServerError::Service(error));
                        }
                    }
                }
                Some(Command::Disconnected { connection_id }) => {
                    service.disconnect(connection_id);
                    outbound.remove(&connection_id);
                    if draining && outbound.is_empty() {
                        break Ok(());
                    }
                }
                Some(Command::SendNodeUpdate { node_id, command, reply }) => {
                    let result = send_node_update(&service, &mut outbound, node_id, command).await;
                    let _ = reply.send(result);
                }
                Some(Command::Drain { deadline, reason, reply }) => {
                    if !draining {
                        draining = true;
                        drain_deadline = deadline.max(unix_time_secs());
                        let mut entry = JournalAppend::new(
                            "system",
                            "warn",
                            "Drain started",
                            unix_time_secs(),
                        );
                        entry.status = Some("draining".into());
                        entry.context = Some(serde_json::json!({
                            "deadline": drain_deadline,
                            "reason": format!("{reason:?}"),
                        }));
                        let _ = service.store().append_journal(entry).await;
                        let _ = state.send(LifecycleState::Draining);
                        let now = unix_time_secs();
                        let ids: Vec<_> = outbound.keys().copied().collect();
                        for connection_id in ids {
                            let epoch = match service.session_epoch(connection_id) {
                                Some(epoch) => epoch,
                                None => {
                                    outbound.remove(&connection_id);
                                    continue;
                                }
                            };
                            let message = Message::Drain(Drain {
                                epoch,
                                deadline: drain_deadline,
                                jitter_ms: DRAIN_JITTER_MS,
                                reason,
                            });
                            if let Some(sender) = outbound.get(&connection_id)
                                && sender.try_send(message).is_err()
                            {
                                // Never block the actor on a slow connection
                                // during drain; dropping the sender closes it.
                                outbound.remove(&connection_id);
                            }
                        }
                        let _ = now;
                        let _ = reply.send(());
                        if outbound.is_empty() {
                            break Ok(());
                        }
                    } else {
                        let _ = reply.send(());
                    }
                }
                None => break Ok(()),
            },
            event = events.recv(), if events_open => match event {
                Some(event) => {
                    let now = unix_time_secs();
                    match service.handle_event(event, now).await {
                        Ok(output) => {
                            let closures = service.take_close_requests();
                            route(&mut outbound, output).await;
                            close_connections(&mut outbound, closures);
                        }
                        Err(error) => {
                            let _ = state.send(LifecycleState::Failed);
                            journal_actor_failure(&service, &error.to_string()).await;
                            break Err(ServerError::Service(error));
                        }
                    }
                }
                None => {
                    // Cross-process fan-out is degraded. Readiness must fail so
                    // the load balancer stops sending new connections here.
                    let _ = state.send(LifecycleState::Failed);
                    journal_actor_failure(&service, "event listener stopped").await;
                    events_open = false;
                }
            },
            _ = ticker.tick() => {
                let now = unix_time_secs();
                match service.tick(now).await {
                    Ok(output) => {
                        let closures = service.take_close_requests();
                        route(&mut outbound, output).await;
                        close_connections(&mut outbound, closures);
                    }
                    Err(error) => {
                        let _ = state.send(LifecycleState::Failed);
                        journal_actor_failure(&service, &error.to_string()).await;
                        break Err(ServerError::Service(error));
                    }
                }
                if draining && (outbound.is_empty() || now >= drain_deadline) {
                    break Ok(());
                }
            }
        }
    };

    if result.is_err() {
        let _ = state.send(LifecycleState::Failed);
    }
    let mut entry = JournalAppend::new(
        "system",
        if result.is_ok() { "info" } else { "error" },
        "Control actor stopped",
        unix_time_secs(),
    );
    entry.status = Some(if result.is_ok() { "stopped" } else { "failed" }.into());
    let _ = service.store().append_journal(entry).await;
    outbound.clear();
    listener_task.abort();
    result
}

async fn send_node_update(
    service: &MasterService,
    outbound: &mut BTreeMap<ConnectionId, mpsc::Sender<Message>>,
    node_id: NodeId,
    command: NodeUpdateCommand,
) -> Result<(), NodeUpdateSendError> {
    let Some(connection_id) = service.connection_for(node_id) else {
        return Err(NodeUpdateSendError::Offline);
    };
    if !service.node_update_ready(node_id).unwrap_or(false) {
        return Err(NodeUpdateSendError::Unsupported);
    }
    let result = {
        let Some(sender) = outbound.get_mut(&connection_id) else {
            return Err(NodeUpdateSendError::Offline);
        };
        timeout(
            Duration::from_secs(1),
            sender.send(Message::NodeUpdate(command)),
        )
        .await
    };
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => {
            outbound.remove(&connection_id);
            Err(NodeUpdateSendError::Offline)
        }
        Err(_) => Err(NodeUpdateSendError::Busy),
    }
}

async fn journal_actor_failure(service: &MasterService, detail: &str) {
    let mut entry = JournalAppend::new("system", "error", "Control actor failed", unix_time_secs());
    entry.status = Some("failed".into());
    entry.error_code = Some("actor_failure".into());
    entry.context = Some(serde_json::json!({ "detail": detail }));
    let _ = service.store().append_journal(entry).await;
}

async fn route(
    outbound: &mut BTreeMap<ConnectionId, mpsc::Sender<Message>>,
    messages: Vec<(ConnectionId, Message)>,
) {
    let deadline = tokio::time::Instant::now() + ROUTE_TIMEOUT;
    for (connection_id, message) in messages {
        let Some(sender) = outbound.get(&connection_id) else {
            continue;
        };
        // A full assignment replay can be thousands of messages. Try first so
        // healthy connections never delay the actor, and wait only for a
        // bounded budget shared by the whole batch before dropping a slow
        // connection.
        match sender.try_send(message) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => {
                outbound.remove(&connection_id);
            }
            Err(mpsc::error::TrySendError::Full(message)) => {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero()
                    || !matches!(timeout(remaining, sender.send(message)).await, Ok(Ok(())))
                {
                    outbound.remove(&connection_id);
                }
            }
        }
    }
}

fn close_connections(
    outbound: &mut BTreeMap<ConnectionId, mpsc::Sender<Message>>,
    closures: Vec<ConnectionId>,
) {
    for connection_id in closures {
        // Dropping the sender lets the writer drain already queued frames
        // (including the final replacement Error) and then exit, which closes
        // the connection task and frees its slot immediately.
        outbound.remove(&connection_id);
    }
}

/// Serve one stream whose transport did not verify a peer certificate.
/// Production control traffic should use [`serve_connection_with_peer`] from
/// the TLS listener.
pub async fn serve_connection<S>(stream: S, handle: ServerHandle) -> Result<(), ServerError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_connection_with_peer(stream, handle, PeerIdentity::Unverified).await
}

/// Serve one stream with the peer identity established by the transport.
pub async fn serve_connection_with_peer<S>(
    stream: S,
    handle: ServerHandle,
    peer: PeerIdentity,
) -> Result<(), ServerError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (connection_id, mut outbound) = handle.register(peer).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);

    let (reader_tx, mut reader_rx) = mpsc::channel(READER_QUEUE);
    let reader_task = tokio::spawn(async move {
        while let Ok(Ok(Some(message))) = timeout(
            CONTROL_IDLE_TIMEOUT,
            read_message(&mut reader, MAX_FRAME_BYTES),
        )
        .await
        {
            if reader_tx.send(message).await.is_err() {
                break;
            }
        }
    });

    // Drain the bounded outbound queue in a dedicated task. If the writer
    // lived in the same select loop, `route` waiting for capacity while the
    // loop waited for the actor could deadlock.
    let (writer_done_tx, mut writer_done_rx) = mpsc::channel(1);
    let writer_task = tokio::spawn(async move {
        while let Some(message) = outbound.recv().await {
            if !matches!(
                timeout(
                    WRITE_TIMEOUT,
                    write_message(&mut writer, &message, MAX_FRAME_BYTES)
                )
                .await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
        let _ = writer_done_tx.send(()).await;
    });

    let result = async {
        loop {
            tokio::select! {
                incoming = reader_rx.recv() => match incoming {
                    Some(message) => handle.incoming(connection_id, message).await?,
                    None => break,
                },
                _ = writer_done_rx.recv() => break,
            }
        }
        Ok(())
    }
    .await;

    reader_task.abort();
    writer_task.abort();
    handle.disconnect(connection_id).await;
    result
}

/// Plain TCP control listener with graceful shutdown.
///
/// **No TLS and no node authentication.** Use a TLS adapter around
/// [`serve_connection`] in production. This helper is for tests/local use.
/// TLS control listener with mTLS and graceful shutdown.
///
/// nginx/haproxy should pass the TCP stream through unchanged; the master
/// terminates TLS here. The client leaf fingerprint is passed to the service
/// and checked against the node record together with the `Hello` token.
pub async fn serve_tls_with_shutdown<F>(
    listener: TcpListener,
    service: MasterService,
    tls_config: std::sync::Arc<ServerConfig>,
    shutdown: F,
    drain_timeout: Duration,
) -> Result<(), ServerError>
where
    F: Future<Output = ()> + Send,
{
    let (handle, actor) = spawn(service).await?;
    serve_tls_listener_with_shutdown(listener, handle, actor, tls_config, shutdown, drain_timeout)
        .await
}

/// Serve an existing actor/handle over TLS. Use this when the health server
/// also needs [`ServerHandle::state`].
pub async fn serve_tls_listener_with_shutdown<F>(
    listener: TcpListener,
    handle: ServerHandle,
    mut actor: tokio::task::JoinHandle<Result<(), ServerError>>,
    tls_config: std::sync::Arc<ServerConfig>,
    shutdown: F,
    drain_timeout: Duration,
) -> Result<(), ServerError>
where
    F: Future<Output = ()> + Send,
{
    let acceptor = TlsAcceptor::from(tls_config);
    let handshake_limit = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
    let connection_limit = Arc::new(Semaphore::new(MAX_ACTIVE_CONTROL_CONNECTIONS));
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                let deadline = unix_time_secs().saturating_add(drain_timeout.as_secs());
                handle.drain(deadline, DrainReason::Upgrade).await?;
                break;
            }
            result = &mut actor => {
                return result.map_err(|error| ServerError::Join(error.to_string()))?;
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let Ok(permit) = handshake_limit.clone().try_acquire_owned() else {
                    continue;
                };
                let Ok(connection_permit) = connection_limit.clone().try_acquire_owned() else {
                    continue;
                };
                let acceptor = acceptor.clone();
                let handle = handle.clone();
                tokio::spawn(async move {
                    let handshake = timeout(
                        HANDSHAKE_TIMEOUT,
                        crate::transport::accept_tls(&acceptor, stream),
                    )
                    .await;
                    // The handshake semaphore only bounds handshakes; release
                    // it before serving the long-lived connection.
                    drop(permit);
                    if let Ok(Ok((stream, fingerprint))) = handshake {
                        let _connection_permit = connection_permit;
                        let _ = serve_connection_with_peer(
                            stream,
                            handle,
                            PeerIdentity::Certificate(fingerprint),
                        )
                        .await;
                    }
                });
            }
        }
    }

    actor
        .await
        .map_err(|error| ServerError::Join(error.to_string()))?
}

pub async fn serve_tcp_insecure_with_shutdown<F>(
    listener: TcpListener,
    service: MasterService,
    shutdown: F,
    drain_timeout: Duration,
) -> Result<(), ServerError>
where
    F: Future<Output = ()> + Send,
{
    let (handle, actor) = spawn(service).await?;
    serve_listener_with_shutdown(listener, handle, actor, shutdown, drain_timeout).await
}

/// Serve an existing actor/handle. Use this when the health server also needs
/// [`ServerHandle::state`].
pub async fn serve_listener_with_shutdown<F>(
    listener: TcpListener,
    handle: ServerHandle,
    mut actor: tokio::task::JoinHandle<Result<(), ServerError>>,
    shutdown: F,
    drain_timeout: Duration,
) -> Result<(), ServerError>
where
    F: Future<Output = ()> + Send,
{
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                let deadline = unix_time_secs().saturating_add(drain_timeout.as_secs());
                handle.drain(deadline, DrainReason::Upgrade).await?;
                break;
            }
            result = &mut actor => {
                return result.map_err(|error| ServerError::Join(error.to_string()))?;
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let handle = handle.clone();
                tokio::spawn(async move {
                    let _ = serve_connection(stream, handle).await;
                });
            }
        }
    }

    actor
        .await
        .map_err(|error| ServerError::Join(error.to_string()))?
}

pub async fn serve_tcp_insecure(
    listener: TcpListener,
    service: MasterService,
) -> Result<(), ServerError> {
    serve_tcp_insecure_with_shutdown(
        listener,
        service,
        std::future::pending(),
        DEFAULT_DRAIN_TIMEOUT,
    )
    .await
}

/// Minimal HTTP/1.1 health endpoint. `/healthz` is liveness; `/readyz` is
/// readiness (Serving + Postgres reachable).
pub async fn serve_health(
    listener: TcpListener,
    store: PgStore,
    state: watch::Receiver<LifecycleState>,
) -> Result<(), ServerError> {
    loop {
        let (stream, _) = listener.accept().await?;
        let store = store.clone();
        let state = state.clone();
        tokio::spawn(async move {
            let _ = health_connection(stream, store, state).await;
        });
    }
}

async fn health_connection(
    mut stream: tokio::net::TcpStream,
    store: PgStore,
    state: watch::Receiver<LifecycleState>,
) -> Result<(), ServerError> {
    let mut buffer = [0u8; 2048];
    let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buffer))
        .await
        .map_err(|_| ServerError::Stopped)??;
    let request = String::from_utf8_lossy(&buffer[..read]);
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");

    let (status, body) = match path {
        "/healthz" => (200, "ok"),
        "/readyz" => {
            let serving = *state.borrow() == LifecycleState::Serving;
            let db_ok = serving
                && tokio::time::timeout(Duration::from_secs(1), store.ping())
                    .await
                    .map(|result| result.is_ok())
                    .unwrap_or(false);
            if serving && db_ok {
                (200, "ready")
            } else {
                (503, "not ready")
            }
        }
        _ => (404, "not found"),
    };

    let response = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        if status == 200 {
            "OK"
        } else {
            "Service Unavailable"
        },
        body.len(),
        body
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

/// Wait for SIGTERM or Ctrl-C. The binary should call
/// [`ServerHandle::drain`] (or use [`serve_tcp_insecure_with_shutdown`]) when
/// this resolves.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = match signal(SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = terminate.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn unix_time_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn route_drops_a_slow_connection_and_keeps_delivering_to_others() {
        let (slow_tx, _slow_rx) = mpsc::channel(1);
        slow_tx.try_send(Message::AssignmentsComplete).unwrap();
        let (fast_tx, mut fast_rx) = mpsc::channel(4);
        let mut outbound = BTreeMap::from([(1, slow_tx), (2, fast_tx)]);
        route(
            &mut outbound,
            vec![
                (1, Message::AssignmentsComplete),
                (2, Message::AssignmentsComplete),
            ],
        )
        .await;
        assert!(!outbound.contains_key(&1));
        assert!(outbound.contains_key(&2));
        assert!(fast_rx.recv().await.is_some());
    }

    #[tokio::test]
    async fn route_delivers_every_message_without_dropping_the_connection() {
        let (sender, mut receiver) = mpsc::channel(1);
        let mut outbound = BTreeMap::from([(7, sender)]);
        let messages = vec![
            (7, Message::AssignmentsComplete),
            (7, Message::AssignmentsComplete),
        ];
        let routing = tokio::spawn(async move {
            route(&mut outbound, messages).await;
        });
        for _ in 0..2 {
            assert!(receiver.recv().await.is_some());
        }
        routing.await.unwrap();
        assert!(receiver.recv().await.is_none());
    }
}
