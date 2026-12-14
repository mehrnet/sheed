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
use tokio::time::MissedTickBehavior;

use crate::control::frame::{read_message, write_message};
use crate::control::node::{
    LogSink, Meter, NodeError, NodeSession, NoopLogSink, SessionStateSink, ThrottleSink,
};
use crate::control::protocol::{
    MAX_LOG_ENTRIES_PER_MESSAGE, Message, NodeLogBatch, NodeLogEntry, ProtocolError,
};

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

    write_message(&mut writer, &session.hello(), max_frame_bytes).await?;

    let (incoming_tx, mut incoming_rx) = mpsc::channel::<Result<Message, ProtocolError>>(64);
    let reader_task = tokio::spawn(async move {
        loop {
            match read_message(&mut reader, max_frame_bytes).await {
                Ok(Some(message)) => {
                    if incoming_tx.send(Ok(message)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    let _ = incoming_tx.send(Err(error)).await;
                    break;
                }
            }
        }
    });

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
    reader_task.abort();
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
    let entries = logs.drain();
    for chunk in entries.chunks(MAX_LOG_ENTRIES_PER_MESSAGE) {
        let message = Message::NodeLog(NodeLogBatch {
            entries: chunk.to_vec(),
        });
        write_message(writer, &message, max_frame_bytes).await?;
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
    let step = Duration::from_millis(u64::from(session.tick_interval_ms()).max(50));
    let mut ticker = tokio::time::interval(step);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            result = &mut attempt => return result,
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
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use crate::billing::{ThrottlePolicy, ThrottleTier};
    use tokio::time::timeout;

    use super::*;
    use crate::control::frame::read_message;
    use crate::control::node::{LogSink, Meter, NodeConfig, ThrottleSink};
    use crate::control::protocol::{
        Assign, Heartbeat, Message, NodeIngestBatch, NodeLogAck, NodeLogEntry, PROTOCOL_VERSION,
        Snapshot, Welcome,
    };
    use crate::control::session_state::NodeSessionState;

    #[derive(Clone)]
    struct AtomicMeter(Arc<AtomicU64>);

    impl Meter for AtomicMeter {
        fn sample(&mut self, _subscription_id: u64) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    #[derive(Clone)]
    struct RecordingSink(Arc<Mutex<(u64, bool)>>);

    impl ThrottleSink for RecordingSink {
        fn apply(&mut self, _subscription_id: u64, rate_bps: u64, enabled: bool) {
            *self.0.lock().unwrap() = (rate_bps, enabled);
        }
    }

    #[derive(Clone, Default)]
    struct CountingSink(Arc<AtomicU64>);

    impl ThrottleSink for CountingSink {
        fn apply(&mut self, _subscription_id: u64, _rate_bps: u64, _enabled: bool) {}

        fn metrics(&mut self, _now_ms: u64) -> Option<crate::control::protocol::NodeMetrics> {
            self.0.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    #[derive(Clone, Default)]
    struct RecordingLogSink(Arc<Mutex<Vec<NodeLogEntry>>>);

    impl LogSink for RecordingLogSink {
        fn record(&mut self, entry: NodeLogEntry) {
            self.0.lock().unwrap().push(entry);
        }
    }

    #[derive(Clone, Default)]
    struct CountingState(Arc<AtomicU64>);

    impl SessionStateSink for CountingState {
        fn save(&mut self, _state: &NodeSessionState) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn config() -> NodeConfig {
        let mut config = NodeConfig::new(crate::id::Id::from(1u128));
        config.report_interval_ms = 100;
        config.heartbeat_interval_ms = 1_000;
        config.tick_interval_ms = 10;
        config.throttle_policy = ThrottlePolicy::new(
            1_000,
            vec![
                ThrottleTier {
                    remaining_at_most_bytes: 10,
                    rate_bps: 10,
                },
                ThrottleTier {
                    remaining_at_most_bytes: 100,
                    rate_bps: 100,
                },
            ],
        )
        .unwrap();
        config
    }

    #[tokio::test]
    async fn hello_then_report_over_a_stream() {
        let (node_side, mut master_side) = tokio::io::duplex(64 * 1024);
        let meter = AtomicMeter(Arc::new(AtomicU64::new(0)));
        let sink = RecordingSink(Arc::new(Mutex::new((0, false))));
        let session = NodeSession::new(config(), 7).unwrap();

        let node_meter = meter.clone();
        let node_sink = sink.clone();
        let node_task = tokio::spawn(async move {
            let mut session = session;
            let mut meter = node_meter;
            let mut sink = node_sink;
            run_node_connection(node_side, &mut session, &mut meter, &mut sink).await
        });

        let hello = timeout(
            Duration::from_secs(2),
            read_message(&mut master_side, 1 << 20),
        )
        .await
        .expect("hello timed out")
        .unwrap()
        .unwrap();
        let Message::Hello(hello) = hello else {
            panic!("expected Hello, got {hello:?}");
        };
        assert_eq!(hello.node_id, crate::id::Id::from(1u128));
        assert_eq!(hello.epoch, 7);
        assert_eq!(hello.protocol_version, PROTOCOL_VERSION);

        write_message(
            &mut master_side,
            &Message::Welcome(Welcome {
                protocol_version: PROTOCOL_VERSION,
                node_id: crate::id::Id::from(1u128),
                epoch: 7,
                master_time: 1_800_000_000,
                report_interval_ms: 100,
                heartbeat_interval_ms: 1_000,
            }),
            1 << 20,
        )
        .await
        .unwrap();
        write_message(
            &mut master_side,
            &Message::Assign(Assign {
                subscription_id: 42,
                request_id: None,
            }),
            1 << 20,
        )
        .await
        .unwrap();
        write_message(
            &mut master_side,
            &Message::Snapshot(Snapshot {
                subscription_id: 42,
                epoch: 7,
                version: 1,
                remaining_bytes: 1_000,
                acked_report_seq: 0,
                enabled: true,
                request_id: None,
            }),
            1 << 20,
        )
        .await
        .unwrap();

        // Give the node time to process Assign/Snapshot before moving the
        // meter, so the assignment baseline is zero.
        tokio::time::sleep(Duration::from_millis(100)).await;
        meter.0.store(100, Ordering::Relaxed);

        let report = timeout(Duration::from_secs(3), async {
            loop {
                match read_message(&mut master_side, 1 << 20)
                    .await
                    .unwrap()
                    .unwrap()
                {
                    Message::Report(report) => return report,
                    Message::Heartbeat(Heartbeat { .. }) => continue,
                    other => panic!("unexpected message: {other:?}"),
                }
            }
        })
        .await
        .expect("report timed out");
        assert_eq!(report.epoch, 7);
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.entries[0].subscription_id, 42);
        assert_eq!(report.entries[0].seq, 1);
        assert_eq!(report.entries[0].bytes, 100);

        let (rate, enabled) = *sink.0.lock().unwrap();
        assert!(enabled);
        assert_eq!(rate, 1_000);

        write_message(
            &mut master_side,
            &Message::Snapshot(Snapshot {
                subscription_id: 42,
                epoch: 7,
                version: 2,
                remaining_bytes: 900,
                acked_report_seq: 1,
                enabled: true,
                request_id: None,
            }),
            1 << 20,
        )
        .await
        .unwrap();

        // Let the node process the ack, then end the connection.
        tokio::time::sleep(Duration::from_millis(50)).await;
        node_task.abort();
        drop(master_side);
    }

    #[derive(Clone, Default)]
    struct TestLogState {
        entry: Option<NodeLogEntry>,
        in_flight: bool,
        acked: u64,
    }

    #[derive(Clone)]
    struct TestLogSink(Arc<Mutex<TestLogState>>);

    impl LogSink for TestLogSink {
        fn drain(&mut self) -> Vec<NodeLogEntry> {
            Vec::new()
        }

        fn begin_session(&mut self) {
            self.0.lock().unwrap().in_flight = false;
        }

        fn next_ingest_batch(&mut self, _max_entries: usize) -> Option<NodeIngestBatch> {
            let mut state = self.0.lock().unwrap();
            if state.in_flight {
                return None;
            }
            let entry = state.entry.take()?;
            state.in_flight = true;
            Some(NodeIngestBatch {
                node_id: crate::id::Id::from(1u128),
                boot_id: "spool-test".into(),
                first_seq: 1,
                last_seq: 1,
                entries: vec![entry],
            })
        }

        fn log_ack(&mut self, ack: &NodeLogAck) {
            let mut state = self.0.lock().unwrap();
            if ack.accepted {
                state.acked = ack.through_seq;
                state.in_flight = false;
            }
        }
    }

    #[tokio::test]
    async fn acknowledged_ingest_is_sent_after_capability_and_advanced_by_ack() {
        let (node_side, mut master_side) = tokio::io::duplex(64 * 1024);
        let meter = AtomicMeter(Arc::new(AtomicU64::new(0)));
        let sink = RecordingSink(Arc::new(Mutex::new((0, false))));
        let logs = TestLogSink(Arc::new(Mutex::new(TestLogState {
            entry: Some(NodeLogEntry {
                level: "info".into(),
                message: "queued".into(),
                context: None,
            }),
            ..TestLogState::default()
        })));
        let log_state = logs.0.clone();
        let session = NodeSession::new(config(), 7).unwrap();

        let node_meter = meter.clone();
        let node_sink = sink.clone();
        let node_task = tokio::spawn(async move {
            let mut session = session;
            let mut meter = node_meter;
            let mut sink = node_sink;
            let mut logs = logs;
            run_node_connection_with_logs(node_side, &mut session, &mut meter, &mut sink, &mut logs)
                .await
        });

        let hello = timeout(
            Duration::from_secs(2),
            read_message(&mut master_side, 1 << 20),
        )
        .await
        .expect("hello timed out")
        .unwrap()
        .unwrap();
        assert!(matches!(hello, Message::Hello(_)));
        write_message(&mut master_side, &Message::IngestReady, 1 << 20)
            .await
            .unwrap();
        write_message(
            &mut master_side,
            &Message::Welcome(Welcome {
                protocol_version: PROTOCOL_VERSION,
                node_id: crate::id::Id::from(1u128),
                epoch: 7,
                master_time: 1_800_000_000,
                report_interval_ms: 100,
                heartbeat_interval_ms: 1_000,
            }),
            1 << 20,
        )
        .await
        .unwrap();

        let batch = timeout(Duration::from_secs(2), async {
            loop {
                match read_message(&mut master_side, 1 << 20)
                    .await
                    .unwrap()
                    .unwrap()
                {
                    Message::NodeIngest(batch) => return batch,
                    Message::Heartbeat(_) | Message::NodeState(_) | Message::Snapshot(_) => {
                        continue;
                    }
                    other => panic!("unexpected message: {other:?}"),
                }
            }
        })
        .await
        .expect("node ingest timed out");
        assert_eq!(batch.first_seq, 1);
        assert_eq!(batch.entries[0].message, "queued");

        write_message(
            &mut master_side,
            &Message::NodeLogAck(NodeLogAck {
                node_id: batch.node_id,
                boot_id: batch.boot_id,
                through_seq: batch.last_seq,
                accepted: true,
                retry_after_ms: 0,
            }),
            1 << 20,
        )
        .await
        .unwrap();
        timeout(Duration::from_secs(2), async {
            loop {
                if log_state.lock().unwrap().acked == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("ack was not delivered");
        node_task.abort();
    }

    #[test]
    fn unix_time_is_plausible() {
        // 2020-01-01 .. 2100-01-01 in milliseconds.
        let now = unix_time_ms();
        assert!(now > 1_577_836_800_000);
        assert!(now < 4_102_444_800_000);
    }

    #[tokio::test]
    async fn reconnect_backoff_samples_metrics_and_saves_state() {
        let mut session = NodeSession::new(config(), 7).unwrap();
        let mut meter = AtomicMeter(Arc::new(AtomicU64::new(0)));
        let sink = CountingSink::default();
        let state = CountingState::default();
        let logs = RecordingLogSink::default();
        let mut sink = sink.clone();
        let mut state = state.clone();
        let mut logs = logs.clone();
        let result = timeout(
            Duration::from_millis(120),
            run_node_forever_with_state(
                || async {
                    Err::<tokio::io::DuplexStream, NodeError>(NodeError::Transport(
                        "offline".into(),
                    ))
                },
                &mut session,
                &mut meter,
                &mut sink,
                &mut logs,
                &mut state,
            ),
        )
        .await;
        assert!(result.is_err(), "the connector never succeeds");
        assert!(
            sink.0.load(Ordering::Relaxed) >= 1,
            "metrics must be sampled during reconnect backoff"
        );
        assert!(
            state.0.load(Ordering::Relaxed) >= 1,
            "session state must be persisted during backoff"
        );
        assert!(
            logs.0
                .lock()
                .unwrap()
                .iter()
                .any(|entry| entry.level == "warn" && entry.message.contains("connection failed")),
            "a failed control connection must be logged"
        );
    }

    #[tokio::test]
    async fn a_hanging_connect_does_not_stop_offline_ticks() {
        let mut session = NodeSession::new(config(), 7).unwrap();
        let mut meter = AtomicMeter(Arc::new(AtomicU64::new(0)));
        let sink = CountingSink::default();
        let state = CountingState::default();
        let mut logs = NoopLogSink;
        let mut sink = sink.clone();
        let mut state = state.clone();
        let result = timeout(
            Duration::from_millis(120),
            run_node_forever_with_state(
                || async {
                    std::future::pending::<Result<tokio::io::DuplexStream, NodeError>>().await
                },
                &mut session,
                &mut meter,
                &mut sink,
                &mut logs,
                &mut state,
            ),
        )
        .await;
        assert!(result.is_err(), "the connector never completes");
        assert!(
            sink.0.load(Ordering::Relaxed) >= 1,
            "metrics must be sampled while a connect attempt hangs"
        );
        assert!(
            state.0.load(Ordering::Relaxed) >= 1,
            "session state must be persisted while a connect attempt hangs"
        );
    }
}
