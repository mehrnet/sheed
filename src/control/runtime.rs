//! Tokio adapter for the node poll loop.
//!
//! The session state machine is synchronous. This module owns the socket
//! halves, a timer, and a reader task. The reader task is separate so a tick
//! can never cancel a partially-read frame (a classic `select!` + `read_exact`
//! corruption bug).

use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::time::{MissedTickBehavior, timeout};

use crate::control::frame::{read_message, write_message};
use crate::control::node::{
    LogSink, Meter, NodeError, NodeSession, NoopLogSink, SessionStateSink, ThrottleSink,
};
use crate::control::protocol::{
    MAX_LOG_ENTRIES_PER_MESSAGE, Message, NodeLogBatch, NodeLogEntry, ProtocolError,
};

const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);
const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(600);

/// Abort the reader task even when the connection future is cancelled by a
/// `select!` or preemption. Cleanup after `.await` would be skipped on drop.
struct ReaderTaskGuard(tokio::task::JoinHandle<()>);

impl Drop for ReaderTaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Current Unix time in milliseconds.
pub fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

/// Run one node control connection until EOF or an error.
///
/// The caller is responsible for calling [`NodeSession::begin_session`] with a
/// new epoch before each reconnect. On return, the caller may reconnect with a
/// backoff; the session keeps unreported usage and the last throttle state.
/// A drain returns `NodeError::Drain` after flushing a final report; the
/// supervisor should reconnect after a jittered delay. The data plane keeps
/// enforcing the last snapshot throughout.
pub async fn run_node_connection<S, M, T>(
    stream: S,
    session: &mut NodeSession,
    meter: &mut M,
    sink: &mut T,
) -> Result<(), NodeError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    M: Meter + Send + 'static,
    T: ThrottleSink + Send + 'static,
{
    let mut logs = NoopLogSink;
    run_node_connection_with_logs(stream, session, meter, sink, &mut logs).await
}

/// Run one node control connection and forward buffered diagnostics.
pub async fn run_node_connection_with_logs<S, M, T, L>(
    stream: S,
    session: &mut NodeSession,
    meter: &mut M,
    sink: &mut T,
    logs: &mut L,
) -> Result<(), NodeError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    M: Meter + Send + 'static,
    T: ThrottleSink + Send + 'static,
    L: LogSink + Send + 'static,
{
    let mut state = ();
    run_node_connection_with_state(stream, session, meter, sink, logs, &mut state).await
}

/// Run one node control connection, forwarding diagnostics and persisting the
/// local quota/lease view after every state change.
pub async fn run_node_connection_with_state<S, M, T, L, P>(
    stream: S,
    session: &mut NodeSession,
    meter: &mut M,
    sink: &mut T,
    logs: &mut L,
    state: &mut P,
) -> Result<(), NodeError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    M: Meter + Send + 'static,
    T: ThrottleSink + Send + 'static,
    L: LogSink + Send + 'static,
    P: SessionStateSink,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let max_frame_bytes = session.max_frame_bytes();
    logs.begin_session();
    sink.begin_control_session();

    write_message(&mut writer, &session.hello(), max_frame_bytes).await?;

    let (incoming_tx, mut incoming_rx) = mpsc::channel::<Result<Message, ProtocolError>>(64);
    let _reader_task_guard = ReaderTaskGuard(tokio::spawn(async move {
        loop {
            match timeout(
                CONTROL_READ_TIMEOUT,
                read_message(&mut reader, max_frame_bytes),
            )
            .await
            {
                Ok(Ok(Some(message))) => {
                    if incoming_tx.send(Ok(message)).await.is_err() {
                        break;
                    }
                }
                Ok(Ok(None)) => break,
                Ok(Err(error)) => {
                    let _ = incoming_tx.send(Err(error)).await;
                    break;
                }
                Err(_) => break,
            }
        }
    }));

    let tick_interval = Duration::from_millis(u64::from(session.tick_interval_ms()));
    let mut ticker = tokio::time::interval(tick_interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let result = async {
        loop {
            tokio::select! {
                incoming = incoming_rx.recv() => match incoming {
                    Some(Ok(message)) => {
                        if let Message::NodeLogAck(ack) = &message
                            && ack.node_id == session.node_id()
                        {
                            logs.log_ack(ack);
                            continue;
                        }
                        if let Some(entry) = control_log_entry(&message) {
                            logs.record(entry);
                        }
                        let now_ms = unix_time_ms();
                        match session.on_message(message, now_ms, meter, sink) {
                            Ok(out) => {
                                // Persist report sequences/in-flight bytes before
                                // they can reach the panel, so a crash cannot make
                                // the node charge the same bytes twice.
                                if out.iter().any(|message| matches!(message, Message::Report(_))) {
                                    state.save_now(&session.export_state(now_ms));
                                }
                                for message in out {
                                    write_message(&mut writer, &message, max_frame_bytes).await?;
                                }
                                if !session.is_syncing() {
                                    state.save(&session.export_state(now_ms));
                                }
                            }
                            Err(NodeError::Drain(drain)) => {
                                let out = session.flush_report(now_ms, meter, sink);
                                if out.iter().any(|message| matches!(message, Message::Report(_))) {
                                    state.save_now(&session.export_state(now_ms));
                                }
                                for message in out {
                                    write_message(&mut writer, &message, max_frame_bytes).await?;
                                }
                                state.save(&session.export_state(now_ms));
                                flush_logs(
                                    &mut writer,
                                    logs,
                                    max_frame_bytes,
                                    session.ingest_ready(),
                                )
                                .await?;
                                return Err(NodeError::Drain(drain));
                            }
                            Err(error) => {
                                state.save(&session.export_state(now_ms));
                                return Err(error);
                            }
                        }
                    }
                    Some(Err(error)) => return Err(NodeError::Protocol(error)),
                    None => return Ok(()),
                },
                _ = ticker.tick() => {
                    let now_ms = unix_time_ms();
                    let out = session.on_tick(now_ms, meter, sink);
                    if out.iter().any(|message| matches!(message, Message::Report(_))) {
                        state.save_now(&session.export_state(now_ms));
                    }
                    for message in out {
                        write_message(&mut writer, &message, max_frame_bytes).await?;
                    }
                    if !session.is_syncing() {
                        state.save(&session.export_state(now_ms));
                    }
                }
            }
            flush_logs(&mut writer, logs, max_frame_bytes, session.ingest_ready()).await?;
        }
    }
    .await;

    // A connection can end mid-replay. Flush any batched data-plane writes
    // and persist the subscriptions confirmed so far.
    sink.assignments_end();
    if !session.is_syncing() {
        state.save_now(&session.export_state(unix_time_ms()));
    }
    result
}

fn control_log_entry(message: &Message) -> Option<NodeLogEntry> {
    let (level, text, context) = match message {
        Message::Assign(assign) => (
            "info",
            "assignment received",
            serde_json::json!({
                "subscription_id": assign.subscription_id,
                "request_id": assign.request_id,
            }),
        ),
        Message::Unassign(unassign) => (
            "info",
            "unassignment received",
            serde_json::json!({
                "subscription_id": unassign.subscription_id,
                "request_id": unassign.request_id,
                "reason": format!("{:?}", unassign.reason),
            }),
        ),
        Message::Snapshot(snapshot) => (
            "debug",
            "snapshot received",
            serde_json::json!({
                "subscription_id": snapshot.subscription_id,
                "request_id": snapshot.request_id,
                "version": snapshot.version,
                "remaining_bytes": snapshot.remaining_bytes,
                "enabled": snapshot.enabled,
            }),
        ),
        Message::Lease(lease) => (
            "debug",
            "offline lease received",
            serde_json::json!({
                "subscription_id": lease.subscription_id,
                "version": lease.version,
                "active_until": lease.active_until,
            }),
        ),
        _ => return None,
    };
    Some(NodeLogEntry {
        level: level.to_owned(),
        message: text.to_owned(),
        context: Some(context.to_string()),
    })
}

async fn flush_logs<W, L>(
    writer: &mut W,
    logs: &mut L,
    max_frame_bytes: usize,
    acknowledged: bool,
) -> Result<(), NodeError>
where
    W: AsyncWrite + Unpin,
    L: LogSink,
{
    if acknowledged {
        if let Some(batch) = logs.next_ingest_batch(MAX_LOG_ENTRIES_PER_MESSAGE) {
            write_message(writer, &Message::NodeIngest(batch), max_frame_bytes).await?;
        }
        return Ok(());
    }
    loop {
        let (entries, through_seq) = logs.peek_legacy_batch(MAX_LOG_ENTRIES_PER_MESSAGE);
        if entries.is_empty() {
            break;
        }
        for chunk in entries.chunks(MAX_LOG_ENTRIES_PER_MESSAGE) {
            let message = Message::NodeLog(NodeLogBatch {
                entries: chunk.to_vec(),
            });
            write_message(writer, &message, max_frame_bytes).await?;
        }
        let Some(through_seq) = through_seq else {
            // Best-effort sinks that only implement `drain` already removed
            // the entries when returning them.
            break;
        };
        logs.ack_legacy_batch(through_seq);
    }
    Ok(())
}

/// Reconnect supervisor for a node.
///
/// The caller supplies a connector that opens a fresh stream (normally a new
/// TLS connection). The supervisor starts a new epoch per attempt, applies
/// drain jitter, and uses exponential backoff for other failures. The node's
/// data plane keeps its last throttle throughout; only the control plane
/// reconnects.
pub async fn run_node_forever<C, F, S, M, T>(
    connect: C,
    session: &mut NodeSession,
    meter: &mut M,
    sink: &mut T,
) -> Result<(), NodeError>
where
    C: FnMut() -> F,
    F: Future<Output = Result<S, NodeError>>,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    M: Meter + Send + 'static,
    T: ThrottleSink + Send + 'static,
{
    let mut logs = NoopLogSink;
    run_node_forever_with_logs(connect, session, meter, sink, &mut logs).await
}

/// Reconnect supervisor that also forwards structured node diagnostics.
pub async fn run_node_forever_with_logs<C, F, S, M, T, L>(
    connect: C,
    session: &mut NodeSession,
    meter: &mut M,
    sink: &mut T,
    logs: &mut L,
) -> Result<(), NodeError>
where
    C: FnMut() -> F,
    F: Future<Output = Result<S, NodeError>>,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    M: Meter + Send + 'static,
    T: ThrottleSink + Send + 'static,
    L: LogSink + Send + 'static,
{
    let mut state = ();
    run_node_forever_with_state(connect, session, meter, sink, logs, &mut state).await
}

fn record_connection_error<L: LogSink>(logs: &mut L, message: &str, error: &NodeError) {
    logs.record(NodeLogEntry {
        level: "warn".into(),
        message: format!("{message}: {error:#}"),
        context: Some(serde_json::json!({ "error": format!("{error:#}") }).to_string()),
    });
}

/// Reconnect supervisor that keeps sampling locally and persists the session
/// while the panel is unreachable.
pub async fn run_node_forever_with_state<C, F, S, M, T, L, P>(
    mut connect: C,
    session: &mut NodeSession,
    meter: &mut M,
    sink: &mut T,
    logs: &mut L,
    state: &mut P,
) -> Result<(), NodeError>
where
    C: FnMut() -> F,
    F: Future<Output = Result<S, NodeError>>,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    M: Meter + Send + 'static,
    T: ThrottleSink + Send + 'static,
    L: LogSink + Send + 'static,
    P: SessionStateSink,
{
    let mut backoff_ms = 1_000u64;
    loop {
        let epoch = session.epoch().wrapping_add(1);
        session.begin_session(epoch, unix_time_ms());
        state.save(&session.export_state(unix_time_ms()));

        match connect_with_ticks(&mut connect, session, meter, sink, state).await {
            Ok(stream) => {
                match run_node_connection_with_state(stream, session, meter, sink, logs, state)
                    .await
                {
                    Ok(()) | Err(NodeError::Remote(_)) => {
                        backoff_ms = 1_000;
                        sleep_with_ticks(backoff_ms, session, meter, sink, state).await;
                    }
                    Err(NodeError::Drain(drain)) => {
                        let jitter_ms = if drain.jitter_ms == 0 {
                            0
                        } else {
                            unix_time_ms() % u64::from(drain.jitter_ms)
                        };
                        backoff_ms = 1_000;
                        sleep_with_ticks(jitter_ms, session, meter, sink, state).await;
                    }
                    Err(error) => {
                        record_connection_error(logs, "node control connection ended", &error);
                        sleep_with_ticks(backoff_ms, session, meter, sink, state).await;
                        backoff_ms = (backoff_ms * 2).min(30_000);
                    }
                }
            }
            Err(error) => {
                record_connection_error(logs, "node control connection failed", &error);
                sleep_with_ticks(backoff_ms, session, meter, sink, state).await;
                backoff_ms = (backoff_ms * 2).min(30_000);
            }
        }
    }
}

/// Wait for a connection without stopping local tick processing.
///
/// DNS, TCP, and TLS handshakes can hang behind a proxy. The node must keep
/// sampling usage, recording minute metrics, and enforcing offline leases
/// during that wait.
async fn connect_with_ticks<C, F, S, M, T, P>(
    connect: &mut C,
    session: &mut NodeSession,
    meter: &mut M,
    sink: &mut T,
    state: &mut P,
) -> Result<S, NodeError>
where
    C: FnMut() -> F,
    F: Future<Output = Result<S, NodeError>>,
    M: Meter,
    T: ThrottleSink,
    P: SessionStateSink,
{
    let attempt = connect();
    tokio::pin!(attempt);
    let deadline = tokio::time::Instant::now() + CONNECT_ATTEMPT_TIMEOUT;
    let step = Duration::from_millis(u64::from(session.tick_interval_ms()).max(50));
    let mut ticker = tokio::time::interval(step);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            result = &mut attempt => return result,
            _ = tokio::time::sleep_until(deadline) => {
                return Err(NodeError::Transport("connection attempt timed out".into()));
            }
            _ = ticker.tick() => {
                let now = unix_time_ms();
                let _ = session.on_tick(now, meter, sink);
                state.save(&session.export_state(now));
            }
        }
    }
}

/// Sleep in tick-sized slices so quota estimates, throttles, and durable
/// minute metrics keep advancing while disconnected.
async fn sleep_with_ticks<M, T, P>(
    duration_ms: u64,
    session: &mut NodeSession,
    meter: &mut M,
    sink: &mut T,
    state: &mut P,
) where
    M: Meter,
    T: ThrottleSink,
    P: SessionStateSink,
{
    let deadline = unix_time_ms().saturating_add(duration_ms);
    let step = u64::from(session.tick_interval_ms()).max(50);
    loop {
        let now = unix_time_ms();
        if now >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis((deadline - now).min(step))).await;
        let now = unix_time_ms();
        let _ = session.on_tick(now, meter, sink);
        state.save(&session.export_state(now));
    }
}

#[cfg(test)]
mod tests;
