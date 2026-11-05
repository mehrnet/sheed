//! Connection actor and listener for the master.
//!
//! One actor owns the [`MasterService`] and routes snapshots/acks to
//! per-connection outbound queues. A connection task owns its socket and a
//! dedicated reader task, so a write or timer can never cancel a partial
//! frame. Slow clients are disconnected rather than allowed to block the
//! master's actor.
//!
//! [`serve_tcp_insecure`] is deliberately named: it performs no TLS or node
//! authentication. Put it behind a TLS-terminating proxy or a future
//! authenticated transport adapter.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sheed_control::protocol::{ConnectionId, MAX_FRAME_BYTES, Message, ProtocolError};
use sheed_control::{read_message, write_message};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::MissedTickBehavior;

use crate::{MasterService, ServiceError};

const COMMAND_QUEUE: usize = 256;
const OUTBOUND_QUEUE: usize = 256;
const READER_QUEUE: usize = 64;
const TICK_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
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

/// Handle used by connection tasks to talk to the actor.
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

/// Spawn the master actor. The returned task owns the service and exits on a
/// fatal persistence error.
pub fn spawn(
    service: MasterService,
) -> (
    ServerHandle,
    tokio::task::JoinHandle<Result<(), ServerError>>,
) {
    let (commands, receiver) = mpsc::channel(COMMAND_QUEUE);
    let handle = ServerHandle { commands };
    let task = tokio::spawn(run_actor(service, receiver));
    (handle, task)
}

async fn run_actor(
    mut service: MasterService,
    mut commands: mpsc::Receiver<Command>,
) -> Result<(), ServerError> {
    let mut outbound: BTreeMap<ConnectionId, mpsc::Sender<Message>> = BTreeMap::new();
    let mut ticker = tokio::time::interval(TICK_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(Command::Connected { outbound: sender, reply }) => {
                    let connection_id = service.connect();
                    outbound.insert(connection_id, sender);
                    let _ = reply.send(connection_id);
                }
                Some(Command::Incoming { connection_id, message, reply }) => {
                    let now = unix_time_secs();
                    match service.handle(connection_id, message, now) {
                        Ok(output) => {
                            route(&mut outbound, output);
                            let _ = reply.send(Ok(()));
                        }
                        Err(error) => {
                            let message = error.to_string();
                            let _ = reply.send(Err(message));
                            // A store failure means in-memory state is ahead
                            // of durable state. Fail closed.
                            return Err(ServerError::Service(error));
                        }
                    }
                }
                Some(Command::Disconnected { connection_id }) => {
                    service.disconnect(connection_id);
                    outbound.remove(&connection_id);
                }
                None => return Ok(()),
            },
            _ = ticker.tick() => {
                let now = unix_time_secs();
                match service.tick(now) {
                    Ok(output) => route(&mut outbound, output),
                    Err(error) => return Err(error.into()),
                }
            }
        }
    }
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
            // The client is gone or too slow. Dropping the queue closes its
            // writer; it must reconnect and receive a fresh snapshot.
            outbound.remove(&connection_id);
        }
    }
}

/// Serve one already-authenticated stream. Use this from a TLS/auth adapter.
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
/// Use a TLS-terminating proxy or a future authenticated transport adapter
/// before exposing this to any untrusted network.
pub async fn serve_tcp_insecure(
    listener: TcpListener,
    service: MasterService,
) -> Result<(), ServerError> {
    let (handle, mut actor) = spawn(service);
    loop {
        tokio::select! {
            result = &mut actor => {
                return result
                    .map_err(|error| ServerError::Join(error.to_string()))?;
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
