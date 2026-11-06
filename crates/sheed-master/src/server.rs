//! Connection actor and listener for the stateless Postgres master.
//!
//! The actor owns the [`MasterService`]. Postgres `LISTEN/NOTIFY` events are
//! merged into the same loop as node messages and the periodic tick, so
//! snapshots changed by another blue/green process are pushed to this
//! process's connected nodes.
//!
//! [`serve_tcp_insecure`] performs no TLS or node authentication. Use
//! [`serve_connection`] from a TLS/auth adapter in production.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sheed_control::protocol::{ConnectionId, MAX_FRAME_BYTES, Message, ProtocolError};
use sheed_control::{read_message, write_message};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::MissedTickBehavior;

use crate::{MasterService, ServiceError, ServiceEvent};

const COMMAND_QUEUE: usize = 256;
const OUTBOUND_QUEUE: usize = 256;
const READER_QUEUE: usize = 64;
const EVENT_QUEUE: usize = 256;
const TICK_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("store error: {0}")]
    Store(#[from] sheed_store::StoreError),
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
}

#[derive(Clone)]
pub struct ServerHandle {
    commands: mpsc::Sender<Command>,
}

impl ServerHandle {
    async fn register(&self) -> Result<(ConnectionId, mpsc::Receiver<Message>), ServerError> {
        let (outbound, receiver) = mpsc::channel(OUTBOUND_QUEUE);
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::Connected { outbound, reply })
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
    let handle = ServerHandle { commands };
    let actor = tokio::spawn(run_actor(service, command_rx, event_rx, listener_task));
    Ok((handle, actor))
}

async fn run_actor(
    mut service: MasterService,
    mut commands: mpsc::Receiver<Command>,
    mut events: mpsc::Receiver<ServiceEvent>,
    listener_task: tokio::task::JoinHandle<()>,
) -> Result<(), ServerError> {
    let mut outbound: BTreeMap<ConnectionId, mpsc::Sender<Message>> = BTreeMap::new();
    let mut events_open = true;
    let mut ticker = tokio::time::interval(TICK_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let result = loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(Command::Connected { outbound: sender, reply }) => {
                    let connection_id = service.connect();
                    outbound.insert(connection_id, sender);
                    let _ = reply.send(connection_id);
                }
                Some(Command::Incoming { connection_id, message, reply }) => {
                    let now = unix_time_secs();
                    match service.handle(connection_id, message, now).await {
                        Ok(output) => {
                            route(&mut outbound, output);
                            let _ = reply.send(Ok(()));
                        }
                        Err(error) => {
                            let message = error.to_string();
                            let _ = reply.send(Err(message));
                            break Err(ServerError::Service(error));
                        }
                    }
                }
                Some(Command::Disconnected { connection_id }) => {
                    service.disconnect(connection_id);
                    outbound.remove(&connection_id);
                }
                None => break Ok(()),
            },
            event = events.recv(), if events_open => match event {
                Some(event) => {
                    let now = unix_time_secs();
                    match service.handle_event(event, now).await {
                        Ok(output) => route(&mut outbound, output),
                        Err(error) => break Err(ServerError::Service(error)),
                    }
                }
                None => {
                    // The notification listener died. Local control still
                    // works, but cross-process fan-out is degraded; a
                    // supervisor should restart the process.
                    events_open = false;
                }
            },
            _ = ticker.tick() => {
                let now = unix_time_secs();
                match service.tick(now).await {
                    Ok(output) => route(&mut outbound, output),
                    Err(error) => break Err(ServerError::Service(error)),
                }
            }
        }
    };

    listener_task.abort();
    result
}

fn route(
    outbound: &mut BTreeMap<ConnectionId, mpsc::Sender<Message>>,
    messages: Vec<(ConnectionId, Message)>,
) {
    for (connection_id, message) in messages {
        let send = outbound
            .get(&connection_id)
            .map(|sender| sender.try_send(message));
        if matches!(send, None | Some(Err(_))) {
            outbound.remove(&connection_id);
        }
    }
}

/// Serve one already-authenticated stream.
pub async fn serve_connection<S>(stream: S, handle: ServerHandle) -> Result<(), ServerError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (connection_id, mut outbound) = handle.register().await?;
    let (mut reader, mut writer) = tokio::io::split(stream);

    let (reader_tx, mut reader_rx) = mpsc::channel(READER_QUEUE);
    let reader_task = tokio::spawn(async move {
        while let Ok(Some(message)) = read_message(&mut reader, MAX_FRAME_BYTES).await {
            if reader_tx.send(message).await.is_err() {
                break;
            }
        }
    });

    let result = async {
        loop {
            tokio::select! {
                incoming = reader_rx.recv() => match incoming {
                    Some(message) => handle.incoming(connection_id, message).await?,
                    None => break,
                },
                outgoing = outbound.recv() => match outgoing {
                    Some(message) => {
                        write_message(&mut writer, &message, MAX_FRAME_BYTES).await?
                    }
                    None => break,
                },
            }
        }
        Ok(())
    }
    .await;

    reader_task.abort();
    handle.disconnect(connection_id).await;
    result
}

/// Plain TCP listener. **No TLS and no node authentication.**
///
/// Use [`serve_connection`] behind a TLS/mTLS adapter (nginx stream
/// passthrough with the master terminating TLS, or an in-process rustls
/// listener) before exposing the master.
pub async fn serve_tcp_insecure(
    listener: TcpListener,
    service: MasterService,
) -> Result<(), ServerError> {
    let (handle, mut actor) = spawn(service).await?;
    loop {
        tokio::select! {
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
}

fn unix_time_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
