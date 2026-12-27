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
struct CountingSink(Arc<AtomicU64>, Arc<AtomicU64>);

impl ThrottleSink for CountingSink {
    fn begin_control_session(&mut self) {
        self.1.fetch_add(1, Ordering::Relaxed);
    }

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
                Err::<tokio::io::DuplexStream, NodeError>(NodeError::Transport("offline".into()))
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
            || async { std::future::pending::<Result<tokio::io::DuplexStream, NodeError>>().await },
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

struct DropTrackedStream {
    inner: tokio::io::DuplexStream,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl tokio::io::AsyncRead for DropTrackedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for DropTrackedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Drop for DropTrackedStream {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[tokio::test]
async fn connection_start_notifies_the_sink_to_reset_session_progress() {
    let (node_side, mut master_side) = tokio::io::duplex(64 * 1024);
    let sink = CountingSink::default();
    let resets = sink.1.clone();
    let mut sink = sink;
    let mut meter = AtomicMeter(Arc::new(AtomicU64::new(0)));
    let mut session = NodeSession::new(config(), 7).unwrap();
    let node_task = tokio::spawn(async move {
        let _ = run_node_connection(node_side, &mut session, &mut meter, &mut sink).await;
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
    assert_eq!(resets.load(Ordering::Relaxed), 1);
    node_task.abort();
}

#[tokio::test]
async fn cancelling_a_connection_aborts_its_reader_task_and_releases_the_stream() {
    let (node_side, mut master_side) = tokio::io::duplex(64 * 1024);
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stream = DropTrackedStream {
        inner: node_side,
        dropped: dropped.clone(),
    };
    let meter = AtomicMeter(Arc::new(AtomicU64::new(0)));
    let sink = RecordingSink(Arc::new(Mutex::new((0, false))));
    let mut session = NodeSession::new(config(), 7).unwrap();
    let mut logs = RecordingLogSink::default();
    let mut state = ();
    let node_task = tokio::spawn(async move {
        let mut meter = meter;
        let mut sink = sink;
        run_node_connection_with_state(
            stream,
            &mut session,
            &mut meter,
            &mut sink,
            &mut logs,
            &mut state,
        )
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

    node_task.abort();
    let _ = node_task.await;
    timeout(Duration::from_secs(1), async {
        while !dropped.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("cancelled connection leaked its reader task and stream");
}
