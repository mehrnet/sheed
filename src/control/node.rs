//! Node-side session state and poll loop.
//!
//! This module is deliberately synchronous and transport-free. The runtime
//! calls [`NodeSession::on_tick`] on a timer and [`NodeSession::on_message`]
//! for decoded frames. All timing is passed in milliseconds, so tests can
//! drive days of behavior instantly.

use std::collections::BTreeMap;

use crate::billing::{NodeEstimate, SoftSnapshot, ThrottlePolicy};

use crate::control::protocol::{
    Assign, Drain, ErrorCode, ErrorMessage, Heartbeat, HeartbeatAck, Hello, InboundSet, Lease,
    MAX_FRAME_BYTES, MAX_STRING_BYTES, Message, NodeId, NodeIngestBatch, NodeLogAck, NodeLogEntry,
    NodePolicy, PROTOCOL_VERSION, Report, ReportEntry, Resync, SessionEpoch, Snapshot,
    SubscriptionId, Unassign, Welcome,
};
use crate::control::session_state::{
    NodeSessionState, PersistedLease, PersistedSubscription, SESSION_STATE_VERSION,
};
use crate::replica::{
    ReplicaAck, ReplicaChunk, ReplicaDelta, ReplicaHello, ReplicaLease, ReplicaManifest,
};

pub const MIN_REPORT_INTERVAL_MS: u32 = 100;
pub const MAX_REPORT_INTERVAL_MS: u32 = 300_000;
pub const MIN_HEARTBEAT_INTERVAL_MS: u32 = 1_000;
/// How often buffered rollups are offered to the master.
pub const METRICS_UPLOAD_INTERVAL_MS: u32 = 30_000;
pub const MAX_HEARTBEAT_INTERVAL_MS: u32 = 300_000;
pub const DEFAULT_REPORT_INTERVAL_MS: u32 = 10_000;
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u32 = 30_000;
pub const DEFAULT_TICK_INTERVAL_MS: u32 = 500;
/// How often a replica asks the panel for projection changes.
pub const REPLICA_SYNC_INTERVAL_MS: u64 = 15_000;
pub const REPLICA_STALL_TIMEOUT_MS: u64 = 30_000;

/// Handler for the node's cumulative kernel meter.
pub trait Meter {
    /// Cumulative bytes passed for `subscription_id`. The value must be
    /// monotonic; if it decreases (counter reset), the node treats the delta
    /// as zero and resets its baseline.
    fn sample(&mut self, subscription_id: SubscriptionId) -> u64;
}

/// Handler for the node's kernel rate limiter.
pub trait ThrottleSink {
    /// Apply `rate_bps` to the subscription. `enabled == false` or
    /// `rate_bps == 0` both mean "block".
    fn apply(&mut self, subscription_id: SubscriptionId, rate_bps: u64, enabled: bool);

    /// A subscription is now assigned to this node. Called before the initial
    /// zero-rate [`Self::apply`], so projections can create the local entry.
    fn assigned(&mut self, _subscription_id: SubscriptionId) {}

    /// A subscription is no longer assigned to this node. Called after the
    /// final zero-rate [`Self::apply`], so projections can remove it last.
    fn unassigned(&mut self, _subscription_id: SubscriptionId) {}

    /// The master is about to replay the authoritative assignment set. Sinks
    /// may defer expensive data-plane writes until [`Self::assignments_end`].
    fn assignments_begin(&mut self) {}

    /// The replay finished or the connection ended. Flush anything deferred.
    fn assignments_end(&mut self) {}

    /// Replace the node's desired data-plane inbounds. The default ignores
    /// data-plane state, which keeps billing-only sinks compatible.
    fn inbounds(&mut self, _set: &InboundSet) {}

    /// Replace the complete ingress/egress/routing policy.
    fn policy(&mut self, _policy: &NodePolicy) {}

    /// Sample live node metrics. `None` skips this interval.
    fn metrics(&mut self, _now_ms: u64) -> Option<crate::control::protocol::NodeMetrics> {
        None
    }

    /// Report applied desired-state generation, last error, and capabilities.
    /// `None` skips this interval.
    fn state(&mut self, _now_ms: u64) -> Option<crate::control::protocol::NodeStateReport> {
        None
    }

    /// Take buffered minute rollups for backfill. `None` skips this interval.
    fn metrics_batch(&mut self, _now_ms: u64) -> Option<crate::control::protocol::MetricsBatch> {
        None
    }

    /// The master persisted every sample through this minute.
    fn metrics_uploaded(&mut self, _through_minute: u64) {}

    /// Whether this node has an enabled subscription-page replica store.
    fn replica_enabled(&self) -> bool {
        false
    }

    fn replica_generation(&self) -> u64 {
        0
    }

    /// Begin receiving a compressed snapshot stream.
    fn replica_begin(&mut self, _manifest: &ReplicaManifest) -> bool {
        false
    }

    /// Append one snapshot chunk. Returns true when the stream is complete and
    /// applied.
    fn replica_chunk(&mut self, _chunk: &ReplicaChunk) -> bool {
        false
    }

    fn replica_delta(&mut self, _delta: &ReplicaDelta) {}

    fn replica_lease(&mut self, _lease: &ReplicaLease) {}

    /// A partially received snapshot that can continue after reconnect.
    fn replica_resume(&self) -> Option<(u64, u64)> {
        None
    }
}

#[derive(Debug, Default)]
pub struct NoopMeter;

impl Meter for NoopMeter {
    fn sample(&mut self, _subscription_id: SubscriptionId) -> u64 {
        0
    }
}

#[derive(Debug, Default)]
pub struct NoopSink;

impl ThrottleSink for NoopSink {
    fn apply(&mut self, _subscription_id: SubscriptionId, _rate_bps: u64, _enabled: bool) {}
}

/// Source of structured node diagnostics to forward to the master.
pub trait LogSink {
    /// Drain buffered entries for the legacy, unacknowledged `NodeLog` path.
    fn drain(&mut self) -> Vec<NodeLogEntry> {
        Vec::new()
    }

    /// Reset any in-flight batch before a new control session.
    fn begin_session(&mut self) {}

    /// Record one entry. The default implementation drops it.
    fn record(&mut self, _entry: NodeLogEntry) {}

    /// Return one sequenced batch when the panel supports acknowledged ingest.
    /// At most one batch should be in flight at a time.
    fn next_ingest_batch(&mut self, _max_entries: usize) -> Option<NodeIngestBatch> {
        None
    }

    /// Apply a panel acknowledgement/backpressure signal.
    fn log_ack(&mut self, _ack: &NodeLogAck) {}
}

/// Local persistence for [`NodeSessionState`]. The node runtime writes an
/// atomic snapshot; tests and billing-only users can use the `()` no-op.
pub trait SessionStateSink {
    fn save(&mut self, state: &NodeSessionState);
    fn save_now(&mut self, state: &NodeSessionState) {
        self.save(state);
    }
}

impl SessionStateSink for () {
    fn save(&mut self, _state: &NodeSessionState) {}
}

#[derive(Debug, Default)]
pub struct NoopLogSink;

impl LogSink for NoopLogSink {
    fn drain(&mut self) -> Vec<NodeLogEntry> {
        Vec::new()
    }
}

/// Per-node bearer token with a redacted `Debug` implementation.
#[derive(Clone, PartialEq, Eq)]
pub struct NodeToken(String);

impl NodeToken {
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Debug for NodeToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NodeToken(<redacted>)")
    }
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub node_id: NodeId,
    pub software_version: String,
    pub auth_token: NodeToken,
    pub report_interval_ms: u32,
    pub heartbeat_interval_ms: u32,
    /// How often the runtime calls [`NodeSession::on_tick`]. Sampling is
    /// cheap; this is independent of the report interval.
    pub tick_interval_ms: u32,
    pub max_frame_bytes: usize,
    pub throttle_policy: ThrottlePolicy,
}

impl NodeConfig {
    pub fn new(node_id: NodeId) -> Self {
        Self {
            node_id,
            software_version: format!("sheed-control/{}", env!("CARGO_PKG_VERSION")),
            auth_token: NodeToken::new(""),
            report_interval_ms: DEFAULT_REPORT_INTERVAL_MS,
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            tick_interval_ms: DEFAULT_TICK_INTERVAL_MS,
            max_frame_bytes: MAX_FRAME_BYTES,
            throttle_policy: ThrottlePolicy::default_policy(),
        }
    }

    fn validate(&self) -> Result<(), NodeError> {
        if self.software_version.len() > MAX_STRING_BYTES {
            return Err(NodeError::InvalidConfig("software_version is too long"));
        }
        if !(MIN_REPORT_INTERVAL_MS..=MAX_REPORT_INTERVAL_MS).contains(&self.report_interval_ms) {
            return Err(NodeError::InvalidConfig("report interval out of range"));
        }
        if !(MIN_HEARTBEAT_INTERVAL_MS..=MAX_HEARTBEAT_INTERVAL_MS)
            .contains(&self.heartbeat_interval_ms)
        {
            return Err(NodeError::InvalidConfig("heartbeat interval out of range"));
        }
        if self.tick_interval_ms == 0 || self.tick_interval_ms > self.report_interval_ms {
            return Err(NodeError::InvalidConfig("tick interval out of range"));
        }
        if self.max_frame_bytes == 0 || self.max_frame_bytes > MAX_FRAME_BYTES {
            return Err(NodeError::InvalidConfig("max_frame_bytes out of range"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct SubscriptionRuntime {
    estimate: NodeEstimate,
    last_sample: u64,
    enabled: bool,
    applied_rate_bps: u64,
    applied_enabled: bool,
    /// Confirmed by the current assignment-sync generation.
    confirmed: bool,
    /// Request id from the most recent Assign or Snapshot for this subscription.
    request_id: Option<String>,
    /// Local expiry from the panel. `None` means the panel did not negotiate
    /// offline lease enforcement, so snapshot state is authoritative.
    lease: Option<PersistedLease>,
}

/// One node's control session and local soft-accounting state.
#[derive(Debug)]
pub struct NodeSession {
    config: NodeConfig,
    epoch: SessionEpoch,
    registered: bool,
    subscriptions: BTreeMap<SubscriptionId, SubscriptionRuntime>,
    report_interval_ms: u32,
    heartbeat_interval_ms: u32,
    next_report_ms: u64,
    next_heartbeat_ms: u64,
    heartbeat_nonce: u64,
    last_master_time: Option<u64>,
    sync_pending: bool,
    inbound_generation: u64,
    policy_generation: u64,
    next_metrics_ms: u64,
    next_state_ms: u64,
    next_metrics_upload_ms: u64,
    metrics_seq: u64,
    ingest_ready: bool,
    replica_ready: bool,
    replica_next_request_ms: u64,
    replica_receiving: bool,
    replica_expected_bytes: u64,
    replica_received_bytes: u64,
    replica_last_chunk_ms: u64,
}

impl NodeSession {
    pub fn new(config: NodeConfig, epoch: SessionEpoch) -> Result<Self, NodeError> {
        config.validate()?;
        let report_interval_ms = config.report_interval_ms;
        let heartbeat_interval_ms = config.heartbeat_interval_ms;
        Ok(Self {
            config,
            epoch,
            registered: false,
            subscriptions: BTreeMap::new(),
            report_interval_ms,
            heartbeat_interval_ms,
            next_report_ms: 0,
            next_heartbeat_ms: 0,
            heartbeat_nonce: 0,
            last_master_time: None,
            sync_pending: false,
            inbound_generation: 0,
            policy_generation: 0,
            next_metrics_ms: 0,
            next_state_ms: 0,
            next_metrics_upload_ms: 0,
            metrics_seq: 0,
            ingest_ready: false,
            replica_ready: false,
            replica_next_request_ms: 0,
            replica_receiving: false,
            replica_expected_bytes: 0,
            replica_received_bytes: 0,
            replica_last_chunk_ms: 0,
        })
    }

    /// Start a new control session (new connection/epoch).
    ///
    /// In-flight reports are dropped because the master may already have
    /// applied them; the fresh snapshot is authoritative. Unreported usage is
    /// kept and will be sent under the new epoch. Throttling is left at its
    /// last value so a brief control-plane outage does not cut users off.
    pub fn begin_session(&mut self, epoch: SessionEpoch, now_ms: u64) {
        self.epoch = epoch;
        self.registered = false;
        self.sync_pending = false;
        self.ingest_ready = false;
        self.replica_ready = false;
        self.replica_receiving = false;
        for runtime in self.subscriptions.values_mut() {
            runtime.estimate.begin_session();
        }
        self.next_report_ms = now_ms.saturating_add(u64::from(self.report_interval_ms));
        self.next_heartbeat_ms = now_ms.saturating_add(u64::from(self.heartbeat_interval_ms));
    }

    pub fn hello(&self) -> Message {
        Message::Hello(Hello {
            protocol_version: PROTOCOL_VERSION,
            node_id: self.config.node_id,
            epoch: self.epoch,
            software_version: self.config.software_version.clone(),
            auth_token: self.config.auth_token.expose().to_owned(),
        })
    }

    pub fn inbound_generation(&self) -> u64 {
        self.inbound_generation
    }

    pub fn policy_generation(&self) -> u64 {
        self.policy_generation
    }

    pub fn epoch(&self) -> SessionEpoch {
        self.epoch
    }

    pub fn ingest_ready(&self) -> bool {
        self.ingest_ready
    }

    pub fn registered(&self) -> bool {
        self.registered
    }

    pub fn node_id(&self) -> NodeId {
        self.config.node_id
    }

    pub fn max_frame_bytes(&self) -> usize {
        self.config.max_frame_bytes
    }

    pub fn tick_interval_ms(&self) -> u32 {
        self.config.tick_interval_ms
    }

    pub fn report_interval_ms(&self) -> u32 {
        self.report_interval_ms
    }

    pub fn heartbeat_interval_ms(&self) -> u32 {
        self.heartbeat_interval_ms
    }

    pub fn last_master_time(&self) -> Option<u64> {
        self.last_master_time
    }

    pub fn assignment_count(&self) -> usize {
        self.subscriptions.len()
    }

    pub fn subscription_ids(&self) -> impl Iterator<Item = SubscriptionId> + '_ {
        self.subscriptions.keys().copied()
    }

    pub fn estimated_remaining(&self, subscription_id: SubscriptionId) -> Option<u64> {
        self.subscriptions
            .get(&subscription_id)
            .map(|r| r.estimate.estimated_remaining())
    }

    pub fn rate_bps(&self, subscription_id: SubscriptionId) -> Option<u64> {
        self.subscriptions
            .get(&subscription_id)
            .map(|r| r.applied_rate_bps)
    }

    pub fn is_enabled(&self, subscription_id: SubscriptionId) -> Option<bool> {
        self.subscriptions.get(&subscription_id).map(|r| r.enabled)
    }

    /// Export the bounded local accounting state for an atomic restart.
    pub fn export_state(&self, saved_at: u64) -> NodeSessionState {
        NodeSessionState {
            version: SESSION_STATE_VERSION,
            node_id: self.config.node_id,
            saved_at,
            subscriptions: self
                .subscriptions
                .iter()
                .map(|(subscription_id, runtime)| PersistedSubscription {
                    subscription_id: *subscription_id,
                    remaining_bytes: runtime.estimate.snapshot().remaining_bytes,
                    snapshot_version: runtime.estimate.snapshot_version(),
                    acked_report_seq: runtime.estimate.snapshot().acked_report_seq,
                    unreported_bytes: runtime.estimate.unreported_bytes(),
                    reserved_bytes: runtime
                        .estimate
                        .in_flight_bytes()
                        .saturating_add(runtime.estimate.reserved_bytes()),
                    enabled: runtime.enabled,
                    request_id: runtime.request_id.clone(),
                    last_sample: runtime.last_sample,
                    lease: runtime.lease.clone(),
                })
                .collect(),
        }
    }

    /// Restore per-subscription quota/throttle state before the first connect.
    ///
    /// The panel's assignment replay confirms each restored subscription.
    /// Anything the panel no longer assigns is removed at the barrier.
    pub fn restore_state(&mut self, state: NodeSessionState) -> Result<(), NodeError> {
        if state.version != SESSION_STATE_VERSION {
            return Err(NodeError::InvalidState("unsupported session state version"));
        }
        if state.node_id != self.config.node_id {
            return Err(NodeError::NodeId {
                expected: self.config.node_id,
                got: state.node_id,
            });
        }
        self.subscriptions.clear();
        for persisted in state.subscriptions {
            if self.subscriptions.contains_key(&persisted.subscription_id) {
                return Err(NodeError::InvalidState("duplicate subscription in state"));
            }
            self.subscriptions.insert(
                persisted.subscription_id,
                SubscriptionRuntime {
                    estimate: NodeEstimate::restore(
                        SoftSnapshot {
                            remaining_bytes: persisted.remaining_bytes,
                            version: persisted.snapshot_version,
                            acked_report_seq: persisted.acked_report_seq,
                        },
                        persisted.unreported_bytes,
                        persisted.reserved_bytes,
                    ),
                    last_sample: persisted.last_sample,
                    enabled: persisted.enabled,
                    applied_rate_bps: 0,
                    applied_enabled: false,
                    confirmed: false,
                    request_id: persisted.request_id,
                    lease: persisted.lease,
                },
            );
        }
        Ok(())
    }

    /// Reapply restored assignments and the last local throttle/lease state.
    ///
    /// This runs before the first control connection, so the node enforces the
    /// previous snapshot even while the panel is unreachable.
    pub fn reapply_restored<S: ThrottleSink>(&mut self, sink: &mut S, now_ms: u64) {
        let now_secs = now_ms / 1000;
        let policy = &self.config.throttle_policy;
        for (subscription_id, runtime) in self.subscriptions.iter_mut() {
            sink.assigned(*subscription_id);
            apply_subscription_throttle(*subscription_id, runtime, policy, sink, now_secs);
        }
    }

    /// Handle one decoded master message. Returns messages to send back.
    pub fn on_message<M: Meter, S: ThrottleSink>(
        &mut self,
        message: Message,
        now_ms: u64,
        meter: &mut M,
        sink: &mut S,
    ) -> Result<Vec<Message>, NodeError> {
        match message {
            Message::Welcome(welcome) => {
                let was_syncing = self.sync_pending;
                self.on_welcome(welcome, now_ms)?;
                if !was_syncing && self.sync_pending {
                    sink.assignments_begin();
                }
                Ok(Vec::new())
            }
            Message::IngestReady => {
                self.ingest_ready = true;
                Ok(Vec::new())
            }
            Message::NodeLogAck(ack) => {
                if ack.node_id != self.config.node_id {
                    return Err(NodeError::NodeId {
                        expected: self.config.node_id,
                        got: ack.node_id,
                    });
                }
                Ok(Vec::new())
            }
            Message::Lease(lease) => {
                self.on_lease(lease, now_ms, sink)?;
                Ok(Vec::new())
            }
            Message::ReplicaReady => {
                self.replica_ready = true;
                self.replica_next_request_ms = now_ms;
                Ok(Vec::new())
            }
            Message::ReplicaManifest(manifest) => {
                self.replica_receiving = true;
                self.replica_expected_bytes = manifest.total_bytes;
                self.replica_received_bytes = manifest.resume_offset;
                self.replica_last_chunk_ms = now_ms;
                sink.replica_begin(&manifest);
                Ok(Vec::new())
            }
            Message::ReplicaChunk(chunk) => {
                let next_offset = chunk.offset.saturating_add(chunk.data.len() as u64);
                self.replica_received_bytes = next_offset;
                self.replica_last_chunk_ms = now_ms;
                if next_offset >= self.replica_expected_bytes {
                    self.replica_receiving = false;
                    self.replica_next_request_ms = now_ms.saturating_add(REPLICA_SYNC_INTERVAL_MS);
                }
                sink.replica_chunk(&chunk);
                Ok(vec![Message::ReplicaAck(ReplicaAck {
                    generation: chunk.generation,
                    next_offset,
                })])
            }
            Message::ReplicaDelta(delta) => {
                sink.replica_delta(&delta);
                self.replica_receiving = false;
                self.replica_next_request_ms = now_ms.saturating_add(REPLICA_SYNC_INTERVAL_MS);
                Ok(Vec::new())
            }
            Message::ReplicaLease(lease) => {
                sink.replica_lease(&lease);
                self.replica_receiving = false;
                self.replica_next_request_ms = now_ms.saturating_add(REPLICA_SYNC_INTERVAL_MS);
                Ok(Vec::new())
            }
            Message::Assign(assign) => {
                self.on_assign(assign, meter, sink);
                Ok(Vec::new())
            }
            Message::AssignmentsComplete => {
                self.on_assignments_complete(sink);
                Ok(Vec::new())
            }
            Message::Unassign(unassign) => {
                self.on_unassign(unassign, sink);
                Ok(Vec::new())
            }
            Message::Snapshot(snapshot) => {
                self.on_snapshot(snapshot, now_ms, sink)?;
                Ok(Vec::new())
            }
            Message::Resync(resync) => self.on_resync(resync, now_ms, sink),
            Message::MetricsAck(ack) => {
                if ack.node_id == self.config.node_id {
                    sink.metrics_uploaded(ack.through_minute);
                }
                Ok(Vec::new())
            }
            Message::HeartbeatAck(ack) => {
                self.on_heartbeat_ack(ack);
                Ok(Vec::new())
            }
            Message::Inbounds(set) => {
                self.on_inbounds(set, sink)?;
                Ok(Vec::new())
            }
            Message::Policy(policy) => {
                self.on_policy(*policy, sink)?;
                Ok(Vec::new())
            }
            Message::Drain(drain) => {
                if drain.epoch != self.epoch {
                    return Err(NodeError::StaleDrain {
                        expected: self.epoch,
                        got: drain.epoch,
                    });
                }
                Err(NodeError::Drain(drain))
            }
            Message::Error(error) => Err(NodeError::Remote(error)),
            other => Err(NodeError::Unexpected(kind(&other))),
        }
    }

    /// Sample meters, update estimates, apply throttles, and emit reports and
    /// heartbeats that are due. Sampling continues while unregistered so usage
    /// and minute metrics during a disconnect are not lost.
    pub fn on_tick<M: Meter, S: ThrottleSink>(
        &mut self,
        now_ms: u64,
        meter: &mut M,
        sink: &mut S,
    ) -> Vec<Message> {
        let now_secs = now_ms / 1000;
        let policy = &self.config.throttle_policy;
        for (subscription_id, runtime) in self.subscriptions.iter_mut() {
            let sample = meter.sample(*subscription_id);
            let delta = sample.saturating_sub(runtime.last_sample);
            runtime.last_sample = sample;
            if delta > 0 {
                runtime.estimate.record_usage(delta);
            }
            apply_subscription_throttle(*subscription_id, runtime, policy, sink, now_secs);
        }

        // Metrics are recorded even during handshake/backoff. The local
        // rollup store is the durable buffer; the message can only be sent
        // once the session is registered.
        let sampled_metrics = if now_ms >= self.next_metrics_ms {
            let metrics = sink.metrics(now_ms);
            self.next_metrics_ms = now_ms.saturating_add(1_000);
            metrics
        } else {
            None
        };

        if !self.registered {
            return Vec::new();
        }

        let mut out = Vec::new();
        if now_ms >= self.next_report_ms {
            let mut entries = Vec::new();
            for (subscription_id, runtime) in self.subscriptions.iter_mut() {
                // During the assignment replay, do not report an unconfirmed
                // subscription: the master may have unassigned it while we
                // were offline, and a report would race the barrier.
                if !runtime.confirmed {
                    continue;
                }
                if runtime.estimate.unreported_bytes() > 0 {
                    let report = runtime.estimate.take_report();
                    entries.push(ReportEntry {
                        subscription_id: *subscription_id,
                        seq: report.seq,
                        bytes: report.bytes,
                    });
                }
            }
            if !entries.is_empty() {
                out.push(Message::Report(Report {
                    epoch: self.epoch,
                    entries,
                }));
            }
            self.next_report_ms = now_ms.saturating_add(u64::from(self.report_interval_ms));
        }

        if let Some(mut metrics) = sampled_metrics {
            self.metrics_seq = self.metrics_seq.wrapping_add(1);
            metrics.node_id = self.config.node_id;
            metrics.epoch = self.epoch;
            metrics.seq = self.metrics_seq;
            metrics.sampled_at = now_ms / 1000;
            out.push(Message::NodeMetrics(Box::new(metrics)));
        }

        if now_ms >= self.next_state_ms
            && let Some(mut state) = sink.state(now_ms)
        {
            state.node_id = self.config.node_id;
            state.epoch = self.epoch;
            state.sampled_at = now_ms / 1000;
            out.push(Message::NodeState(Box::new(state)));
            self.next_state_ms = now_ms.saturating_add(1_000);
        }

        if now_ms >= self.next_metrics_upload_ms
            && let Some(batch) = sink.metrics_batch(now_ms)
        {
            out.push(Message::MetricsBatch(Box::new(batch)));
            self.next_metrics_upload_ms =
                now_ms.saturating_add(u64::from(METRICS_UPLOAD_INTERVAL_MS));
        }

        if self.replica_ready && sink.replica_enabled() && now_ms >= self.replica_next_request_ms {
            let (resume_generation, resume_offset) = sink.replica_resume().unwrap_or((0, 0));
            out.push(Message::ReplicaHello(ReplicaHello {
                have_generation: sink.replica_generation(),
                resume_generation,
                resume_offset,
            }));
            self.replica_next_request_ms = now_ms.saturating_add(REPLICA_SYNC_INTERVAL_MS);
        }

        if now_ms >= self.next_heartbeat_ms {
            self.heartbeat_nonce = self.heartbeat_nonce.wrapping_add(1);
            out.push(Message::Heartbeat(Heartbeat {
                epoch: self.epoch,
                nonce: self.heartbeat_nonce,
            }));
            self.next_heartbeat_ms = now_ms.saturating_add(u64::from(self.heartbeat_interval_ms));
        }
        out
    }

    /// Flush a final report during a drain, regardless of the report interval.
    ///
    /// The report may or may not be acknowledged before the old master exits;
    /// in-flight reports are dropped on reconnect, which is the documented
    /// bounded undercharge. Unreported usage is preserved for the next epoch.
    pub fn flush_report<M: Meter, S: ThrottleSink>(
        &mut self,
        now_ms: u64,
        meter: &mut M,
        sink: &mut S,
    ) -> Vec<Message> {
        let policy = &self.config.throttle_policy;
        let now_secs = now_ms / 1000;
        for (subscription_id, runtime) in self.subscriptions.iter_mut() {
            let sample = meter.sample(*subscription_id);
            let delta = sample.saturating_sub(runtime.last_sample);
            runtime.last_sample = sample;
            if delta > 0 {
                runtime.estimate.record_usage(delta);
            }
            apply_subscription_throttle(*subscription_id, runtime, policy, sink, now_secs);
        }
        if !self.registered {
            return Vec::new();
        }
        let mut entries = Vec::new();
        for (subscription_id, runtime) in self.subscriptions.iter_mut() {
            if runtime.estimate.unreported_bytes() > 0 {
                let report = runtime.estimate.take_report();
                entries.push(ReportEntry {
                    subscription_id: *subscription_id,
                    seq: report.seq,
                    bytes: report.bytes,
                });
            }
        }
        let _ = now_ms;
        if entries.is_empty() {
            Vec::new()
        } else {
            vec![Message::Report(Report {
                epoch: self.epoch,
                entries,
            })]
        }
    }

    fn on_welcome(&mut self, welcome: Welcome, now_ms: u64) -> Result<(), NodeError> {
        if welcome.protocol_version != PROTOCOL_VERSION {
            return Err(NodeError::UnsupportedVersion(welcome.protocol_version));
        }
        if welcome.node_id != self.config.node_id {
            return Err(NodeError::NodeId {
                expected: self.config.node_id,
                got: welcome.node_id,
            });
        }
        if welcome.epoch != self.epoch {
            return Err(NodeError::Epoch {
                expected: self.epoch,
                got: welcome.epoch,
            });
        }
        if self.registered {
            // A duplicate Welcome on a live session must not invalidate the
            // confirmed assignment set.
            return Ok(());
        }
        self.registered = true;
        self.report_interval_ms = welcome
            .report_interval_ms
            .clamp(MIN_REPORT_INTERVAL_MS, MAX_REPORT_INTERVAL_MS);
        self.heartbeat_interval_ms = welcome
            .heartbeat_interval_ms
            .clamp(MIN_HEARTBEAT_INTERVAL_MS, MAX_HEARTBEAT_INTERVAL_MS);
        self.next_report_ms = now_ms.saturating_add(u64::from(self.report_interval_ms));
        self.next_heartbeat_ms = now_ms.saturating_add(u64::from(self.heartbeat_interval_ms));
        self.last_master_time = Some(welcome.master_time);
        // The master now replays the authoritative assignment set. Anything
        // left unconfirmed when `AssignmentsComplete` arrives is stale.
        self.sync_pending = true;
        for runtime in self.subscriptions.values_mut() {
            runtime.confirmed = false;
        }
        Ok(())
    }

    /// Whether the master is still replaying the authoritative assignment set.
    pub fn is_syncing(&self) -> bool {
        self.sync_pending
    }

    /// Request id attached to the latest Assign/Snapshot for a subscription.
    pub fn request_id_for(&self, subscription_id: SubscriptionId) -> Option<&str> {
        self.subscriptions
            .get(&subscription_id)
            .and_then(|runtime| runtime.request_id.as_deref())
    }

    fn on_assign<M: Meter, S: ThrottleSink>(
        &mut self,
        assign: Assign,
        meter: &mut M,
        sink: &mut S,
    ) {
        if let Some(runtime) = self.subscriptions.get_mut(&assign.subscription_id) {
            runtime.confirmed = true;
            runtime.request_id = assign.request_id;
            return;
        }
        let baseline = meter.sample(assign.subscription_id);
        sink.assigned(assign.subscription_id);
        self.subscriptions.insert(
            assign.subscription_id,
            SubscriptionRuntime {
                estimate: NodeEstimate::new(SoftSnapshot {
                    remaining_bytes: 0,
                    version: 0,
                    acked_report_seq: 0,
                }),
                last_sample: baseline,
                enabled: false,
                applied_rate_bps: 0,
                applied_enabled: false,
                confirmed: true,
                request_id: assign.request_id,
                lease: None,
            },
        );
        sink.apply(assign.subscription_id, 0, false);
    }

    fn on_assignments_complete<S: ThrottleSink>(&mut self, sink: &mut S) {
        if !self.sync_pending {
            return;
        }
        self.sync_pending = false;
        let stale: Vec<_> = self
            .subscriptions
            .iter()
            .filter(|(_, runtime)| !runtime.confirmed)
            .map(|(subscription_id, _)| *subscription_id)
            .collect();
        for subscription_id in stale {
            self.subscriptions.remove(&subscription_id);
            sink.apply(subscription_id, 0, false);
            sink.unassigned(subscription_id);
        }
        sink.assignments_end();
    }

    fn on_unassign<S: ThrottleSink>(&mut self, unassign: Unassign, sink: &mut S) {
        if self
            .subscriptions
            .remove(&unassign.subscription_id)
            .is_some()
        {
            sink.apply(unassign.subscription_id, 0, false);
            sink.unassigned(unassign.subscription_id);
        }
    }

    fn on_snapshot<S: ThrottleSink>(
        &mut self,
        snapshot: Snapshot,
        now_ms: u64,
        sink: &mut S,
    ) -> Result<(), NodeError> {
        if snapshot.epoch != self.epoch {
            return Err(NodeError::StaleSnapshot {
                expected: self.epoch,
                got: snapshot.epoch,
            });
        }
        let Some(runtime) = self.subscriptions.get_mut(&snapshot.subscription_id) else {
            // Assign precedes Snapshot on the wire. Ignore a stray snapshot
            // rather than tearing down a healthy session.
            return Ok(());
        };
        let applied = runtime.estimate.observe(SoftSnapshot {
            remaining_bytes: snapshot.remaining_bytes,
            version: snapshot.version,
            acked_report_seq: snapshot.acked_report_seq,
        });
        if !applied {
            return Ok(());
        }
        runtime.enabled = snapshot.enabled;
        runtime.request_id = snapshot.request_id;
        // A snapshot is the base state. A lease that follows it re-arms the
        // local expiry; if the panel is too old to send leases, the snapshot
        // remains authoritative on its own.
        runtime.lease = None;
        apply_subscription_throttle(
            snapshot.subscription_id,
            runtime,
            &self.config.throttle_policy,
            sink,
            now_ms / 1000,
        );
        Ok(())
    }

    fn on_lease<S: ThrottleSink>(
        &mut self,
        lease: Lease,
        now_ms: u64,
        sink: &mut S,
    ) -> Result<(), NodeError> {
        if lease.node_id != self.config.node_id {
            return Err(NodeError::NodeId {
                expected: self.config.node_id,
                got: lease.node_id,
            });
        }
        let Some(runtime) = self.subscriptions.get_mut(&lease.subscription_id) else {
            return Ok(());
        };
        if lease.version < runtime.estimate.snapshot_version()
            || runtime.lease.as_ref().is_some_and(|current| {
                lease.version < current.version
                    || (lease.version == current.version
                        && lease.active_until < current.active_until)
            })
        {
            return Ok(());
        }
        runtime.lease = Some(PersistedLease {
            version: lease.version,
            active_until: lease.active_until,
        });
        apply_subscription_throttle(
            lease.subscription_id,
            runtime,
            &self.config.throttle_policy,
            sink,
            now_ms / 1000,
        );
        Ok(())
    }

    fn on_resync<S: ThrottleSink>(
        &mut self,
        resync: Resync,
        now_ms: u64,
        sink: &mut S,
    ) -> Result<Vec<Message>, NodeError> {
        if resync.epoch != self.epoch {
            return Err(NodeError::StaleResync {
                expected: self.epoch,
                got: resync.epoch,
            });
        }
        let Some(runtime) = self.subscriptions.get_mut(&resync.subscription_id) else {
            return Ok(Vec::new());
        };
        let pending = runtime.estimate.resync(resync.acked_report_seq);
        apply_subscription_throttle(
            resync.subscription_id,
            runtime,
            &self.config.throttle_policy,
            sink,
            now_ms / 1000,
        );
        if pending.is_empty() {
            return Ok(Vec::new());
        }
        Ok(vec![Message::Report(Report {
            epoch: self.epoch,
            entries: pending
                .into_iter()
                .map(|report| ReportEntry {
                    subscription_id: resync.subscription_id,
                    seq: report.seq,
                    bytes: report.bytes,
                })
                .collect(),
        })])
    }

    fn on_heartbeat_ack(&mut self, ack: HeartbeatAck) {
        self.last_master_time = Some(ack.master_time);
    }

    fn on_inbounds<S: ThrottleSink>(
        &mut self,
        set: InboundSet,
        sink: &mut S,
    ) -> Result<(), NodeError> {
        if set.node_id != self.config.node_id {
            return Err(NodeError::NodeId {
                expected: self.config.node_id,
                got: set.node_id,
            });
        }
        if set.epoch != self.epoch {
            return Err(NodeError::Epoch {
                expected: self.epoch,
                got: set.epoch,
            });
        }
        self.inbound_generation = set.generation;
        sink.inbounds(&set);
        Ok(())
    }

    fn on_policy<S: ThrottleSink>(
        &mut self,
        policy: NodePolicy,
        sink: &mut S,
    ) -> Result<(), NodeError> {
        if policy.node_id != self.config.node_id {
            return Err(NodeError::NodeId {
                expected: self.config.node_id,
                got: policy.node_id,
            });
        }
        if policy.epoch != self.epoch {
            return Err(NodeError::Epoch {
                expected: self.epoch,
                got: policy.epoch,
            });
        }
        self.policy_generation = policy.generation;
        sink.policy(&policy);
        Ok(())
    }
}

fn apply_subscription_throttle<S: ThrottleSink>(
    subscription_id: SubscriptionId,
    runtime: &mut SubscriptionRuntime,
    policy: &ThrottlePolicy,
    sink: &mut S,
    now_secs: u64,
) {
    let lease_open = runtime
        .lease
        .as_ref()
        .is_none_or(|lease| lease.active_until == u64::MAX || now_secs < lease.active_until);
    let rate = if runtime.enabled && lease_open {
        policy.rate_for(runtime.estimate.estimated_remaining())
    } else {
        0
    };
    let enabled = rate > 0;
    if rate != runtime.applied_rate_bps || enabled != runtime.applied_enabled {
        sink.apply(subscription_id, rate, enabled);
        runtime.applied_rate_bps = rate;
        runtime.applied_enabled = enabled;
    }
}

fn kind(message: &Message) -> &'static str {
    match message {
        Message::Hello(_) => "Hello",
        Message::Welcome(_) => "Welcome",
        Message::Assign(_) => "Assign",
        Message::AssignmentsComplete => "AssignmentsComplete",
        Message::Unassign(_) => "Unassign",
        Message::Snapshot(_) => "Snapshot",
        Message::Report(_) => "Report",
        Message::Heartbeat(_) => "Heartbeat",
        Message::HeartbeatAck(_) => "HeartbeatAck",
        Message::Resync(_) => "Resync",
        Message::Error(_) => "Error",
        Message::Drain(_) => "Drain",
        Message::NodeLog(_) => "NodeLog",
        Message::Inbounds(_) => "Inbounds",
        Message::Policy(_) => "Policy",
        Message::NodeMetrics(_) => "NodeMetrics",
        Message::MetricsBatch(_) => "MetricsBatch",
        Message::MetricsAck(_) => "MetricsAck",
        Message::NodeState(_) => "NodeState",
        Message::IngestReady => "IngestReady",
        Message::NodeIngest(_) => "NodeIngest",
        Message::NodeLogAck(_) => "NodeLogAck",
        Message::Lease(_) => "Lease",
        Message::ReplicaReady => "ReplicaReady",
        Message::ReplicaHello(_) => "ReplicaHello",
        Message::ReplicaManifest(_) => "ReplicaManifest",
        Message::ReplicaChunk(_) => "ReplicaChunk",
        Message::ReplicaAck(_) => "ReplicaAck",
        Message::ReplicaDelta(_) => "ReplicaDelta",
        Message::ReplicaLease(_) => "ReplicaLease",
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("invalid node config: {0}")]
    InvalidConfig(&'static str),
    #[error("protocol error: {0}")]
    Protocol(#[from] crate::control::protocol::ProtocolError),
    #[error("remote error {0:?}")]
    Remote(ErrorMessage),
    #[error("unexpected message: {0}")]
    Unexpected(&'static str),
    #[error("session epoch mismatch: expected {expected}, got {got}")]
    Epoch {
        expected: SessionEpoch,
        got: SessionEpoch,
    },
    #[error("node id mismatch: expected {expected}, got {got}")]
    NodeId { expected: NodeId, got: NodeId },
    #[error("master sent unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("snapshot epoch mismatch: expected {expected}, got {got}")]
    StaleSnapshot {
        expected: SessionEpoch,
        got: SessionEpoch,
    },
    #[error("resync epoch mismatch: expected {expected}, got {got}")]
    StaleResync {
        expected: SessionEpoch,
        got: SessionEpoch,
    },
    #[error("drain epoch mismatch: expected {expected}, got {got}")]
    StaleDrain {
        expected: SessionEpoch,
        got: SessionEpoch,
    },
    #[error("master requested drain: {0:?}")]
    Drain(Drain),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("invalid persisted session state: {0}")]
    InvalidState(&'static str),
}

impl NodeError {
    /// A remote protocol error that the runtime may want to surface separately
    /// from a local/protocol failure.
    pub fn remote_code(&self) -> Option<ErrorCode> {
        match self {
            NodeError::Remote(error) => Some(error.code),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests_support {
    use super::*;
    use crate::billing::ThrottleTier;
    use crate::control::protocol::{MetricsBatch, NodeMetrics};
    use std::collections::{BTreeMap, BTreeSet};

    pub(super) const EPOCH: SessionEpoch = 7;
    pub(super) const SUB: SubscriptionId = 42;

    #[derive(Default)]
    pub(super) struct FakeMeter {
        pub(super) bytes: BTreeMap<SubscriptionId, u64>,
    }

    impl FakeMeter {
        pub(super) fn add(&mut self, subscription_id: SubscriptionId, bytes: u64) {
            *self.bytes.entry(subscription_id).or_default() += bytes;
        }
    }

    impl Meter for FakeMeter {
        fn sample(&mut self, subscription_id: SubscriptionId) -> u64 {
            self.bytes.get(&subscription_id).copied().unwrap_or(0)
        }
    }

    #[derive(Default)]
    pub(super) struct FakeSink {
        pub(super) applied: BTreeMap<SubscriptionId, (u64, bool)>,
        pub(super) assigned: BTreeSet<SubscriptionId>,
        pub(super) unassigned: BTreeSet<SubscriptionId>,
        pub(super) inbounds: Option<InboundSet>,
        pub(super) policy: Option<NodePolicy>,
        pub(super) metrics: Option<NodeMetrics>,
        pub(super) state: Option<crate::control::protocol::NodeStateReport>,
        pub(super) batch: Option<MetricsBatch>,
        pub(super) uploaded: Option<u64>,
        pub(super) metric_samples: u64,
        pub(super) replica_enabled: bool,
        pub(super) replica_generation: u64,
        pub(super) replica_manifest: Option<ReplicaManifest>,
        pub(super) replica_chunks: usize,
        pub(super) replica_delta_generation: Option<u64>,
        pub(super) replica_lease_generation: Option<u64>,
        pub(super) batches_begun: u32,
        pub(super) batches_ended: u32,
    }

    impl ThrottleSink for FakeSink {
        fn apply(&mut self, subscription_id: SubscriptionId, rate_bps: u64, enabled: bool) {
            self.applied.insert(subscription_id, (rate_bps, enabled));
        }

        fn assigned(&mut self, subscription_id: SubscriptionId) {
            self.assigned.insert(subscription_id);
        }

        fn unassigned(&mut self, subscription_id: SubscriptionId) {
            self.unassigned.insert(subscription_id);
        }

        fn assignments_begin(&mut self) {
            self.batches_begun = self.batches_begun.saturating_add(1);
        }

        fn assignments_end(&mut self) {
            self.batches_ended = self.batches_ended.saturating_add(1);
        }

        fn inbounds(&mut self, set: &InboundSet) {
            self.inbounds = Some(set.clone());
        }

        fn policy(&mut self, policy: &NodePolicy) {
            self.policy = Some(policy.clone());
        }

        fn metrics(&mut self, _now_ms: u64) -> Option<NodeMetrics> {
            self.metric_samples = self.metric_samples.saturating_add(1);
            self.metrics.clone()
        }

        fn state(&mut self, _now_ms: u64) -> Option<crate::control::protocol::NodeStateReport> {
            self.state.take()
        }

        fn metrics_batch(&mut self, _now_ms: u64) -> Option<MetricsBatch> {
            self.batch.take()
        }

        fn metrics_uploaded(&mut self, through_minute: u64) {
            self.uploaded = Some(through_minute);
        }

        fn replica_enabled(&self) -> bool {
            self.replica_enabled
        }

        fn replica_generation(&self) -> u64 {
            self.replica_generation
        }

        fn replica_begin(&mut self, manifest: &ReplicaManifest) -> bool {
            self.replica_manifest = Some(manifest.clone());
            true
        }

        fn replica_chunk(&mut self, _chunk: &ReplicaChunk) -> bool {
            self.replica_chunks += 1;
            false
        }

        fn replica_delta(&mut self, delta: &ReplicaDelta) {
            self.replica_delta_generation = Some(delta.generation);
        }

        fn replica_lease(&mut self, lease: &ReplicaLease) {
            self.replica_lease_generation = Some(lease.generation);
        }
    }

    pub(super) fn policy() -> ThrottlePolicy {
        ThrottlePolicy::new(
            1000,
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
        .unwrap()
    }

    pub(super) fn config() -> NodeConfig {
        let mut config = NodeConfig::new(crate::id::Id::from(1u128));
        config.report_interval_ms = 1_000;
        config.heartbeat_interval_ms = 5_000;
        config.tick_interval_ms = 100;
        config.throttle_policy = policy();
        config
    }

    pub(super) fn welcome(epoch: SessionEpoch) -> Message {
        Message::Welcome(Welcome {
            protocol_version: PROTOCOL_VERSION,
            node_id: crate::id::Id::from(1u128),
            epoch,
            master_time: 1_800_000_000,
            report_interval_ms: 1_000,
            heartbeat_interval_ms: 5_000,
        })
    }

    pub(super) fn assign(subscription_id: SubscriptionId) -> Message {
        Message::Assign(Assign {
            subscription_id,
            request_id: None,
        })
    }

    pub(super) fn snapshot(
        subscription_id: SubscriptionId,
        epoch: SessionEpoch,
        version: u64,
        remaining_bytes: u64,
        acked_report_seq: u64,
        enabled: bool,
    ) -> Message {
        Message::Snapshot(Snapshot {
            subscription_id,
            epoch,
            version,
            remaining_bytes,
            acked_report_seq,
            enabled,
            request_id: None,
        })
    }

    pub(super) fn test_session() -> NodeSession {
        NodeSession::new(config(), EPOCH).unwrap()
    }

    pub(super) fn register(session: &mut NodeSession, meter: &mut FakeMeter, sink: &mut FakeSink) {
        session.on_message(welcome(EPOCH), 0, meter, sink).unwrap();
        session.on_message(assign(SUB), 0, meter, sink).unwrap();
        session
            .on_message(snapshot(SUB, EPOCH, 1, 1000, 0, true), 0, meter, sink)
            .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::tests_support::*;
    use super::*;
    use crate::control::protocol::{
        Drain, DrainReason, MetricRollup, MetricsBatch, NodeMetrics, UnassignReason,
    };

    #[test]
    fn welcome_assign_snapshot_sets_up_throttling() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);

        assert!(session.registered());
        assert_eq!(session.assignment_count(), 1);
        assert_eq!(session.estimated_remaining(SUB), Some(1000));
        assert_eq!(session.rate_bps(SUB), Some(1000));
        assert_eq!(sink.applied.get(&SUB), Some(&(1000, true)));
        assert!(sink.assigned.contains(&SUB));
    }

    #[test]
    fn assignment_replay_batches_sink_writes() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        assert!(!session.is_syncing());
        session
            .on_message(welcome(EPOCH), 0, &mut meter, &mut sink)
            .unwrap();
        assert!(session.is_syncing());
        assert_eq!(sink.batches_begun, 1);
        assert_eq!(sink.batches_ended, 0);
        session
            .on_message(Message::AssignmentsComplete, 1_000, &mut meter, &mut sink)
            .unwrap();
        assert!(!session.is_syncing());
        assert_eq!(sink.batches_ended, 1);
        session
            .on_message(Message::AssignmentsComplete, 2_000, &mut meter, &mut sink)
            .unwrap();
        assert_eq!(sink.batches_ended, 1);
    }

    #[test]
    fn desired_inbounds_update_the_sink_and_generation() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);
        let set = InboundSet {
            node_id: crate::id::Id::from(1u128),
            epoch: EPOCH,
            generation: 4,
            inbounds: vec![crate::control::protocol::InboundSpec {
                id: "inbound-1".into(),
                name: "wg-main".into(),
                protocol: "wireguard".into(),
                enabled: true,
                settings: "{}".into(),
                users: vec![],
            }],
        };
        session
            .on_message(Message::Inbounds(set.clone()), 1_000, &mut meter, &mut sink)
            .unwrap();
        assert_eq!(session.inbound_generation(), 4);
        assert_eq!(sink.inbounds, Some(set));
    }

    #[test]
    fn node_policy_updates_the_sink_and_generation() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);
        let policy = NodePolicy {
            node_id: crate::id::Id::from(1u128),
            epoch: EPOCH,
            generation: 9,
            inbounds: vec![],
            outbounds: vec![],
            routes: vec![crate::control::protocol::PolicyRoute {
                subscription_id: SUB,
                fwmark: 1000,
                inbound_id: None,
                outbound_id: "outbound-1".into(),
                blackhole: true,
            }],

            groups: Vec::new(),
        };
        session
            .on_message(
                Message::Policy(Box::new(policy.clone())),
                1_000,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        assert_eq!(session.policy_generation(), 9);
        assert_eq!(sink.policy, Some(policy));
    }

    #[test]
    fn on_tick_sends_metrics_and_stamps_session_fields() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);
        sink.metrics = Some(NodeMetrics {
            node_id: crate::id::Id::from(9u128),
            epoch: 99,
            boot_id: "boot-1".into(),
            seq: 99,
            sampled_at: 0,
            health: crate::control::protocol::NodeHealth {
                load1_centi: 1,
                mem_used_bytes: 2,
                mem_total_bytes: 3,
                process_rss_bytes: 4,
                uptime_secs: 5,
            },
            cores: vec![],
            routes: vec![],
        });
        let out = session.on_tick(1_000, &mut meter, &mut sink);
        let metrics = out
            .iter()
            .find_map(|message| match message {
                Message::NodeMetrics(metrics) => Some(metrics.clone()),
                _ => None,
            })
            .expect("node metrics");
        assert_eq!(metrics.node_id, session.config.node_id);
        assert_eq!(metrics.epoch, session.epoch());
        assert_eq!(metrics.seq, 1);
        assert_eq!(metrics.sampled_at, 1);
    }

    #[test]
    fn on_tick_sends_applied_state_with_session_fields() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);
        sink.state = Some(crate::control::protocol::NodeStateReport {
            node_id: crate::id::Id::from(9u128),
            epoch: 99,
            sampled_at: 0,
            applied_policy_generation: 12,
            applied_inbound_generation: 4,
            policy_checksum: 0xdead_beef,
            last_error: None,
            apply_ms: 0,
            blackholed_routes: 0,
            capabilities: crate::control::protocol::NodeCapabilities {
                protocol_version: crate::control::protocol::PROTOCOL_VERSION,
                os: "linux".into(),
                arch: "x86_64".into(),
                kernel_release: "test".into(),
                features: vec!["nftables".into()],
                cores: vec![],
            },
        });
        let out = session.on_tick(1_000, &mut meter, &mut sink);
        let state = out
            .iter()
            .find_map(|message| match message {
                Message::NodeState(state) => Some(state.clone()),
                _ => None,
            })
            .expect("node state");
        assert_eq!(state.node_id, session.config.node_id);
        assert_eq!(state.epoch, session.epoch());
        assert_eq!(state.sampled_at, 1);
        assert_eq!(state.applied_policy_generation, 12);
        assert_eq!(state.capabilities.features, vec!["nftables".to_owned()]);
        // The sink returns `None` afterwards, so no duplicate is queued.
        let out = session.on_tick(2_000, &mut meter, &mut sink);
        assert!(!out.iter().any(|m| matches!(m, Message::NodeState(_))));
    }

    #[test]
    fn on_tick_uploads_metrics_batches_and_ack_advances_the_watermark() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);
        sink.batch = Some(MetricsBatch {
            node_id: crate::id::Id::from(9u128),
            boot_id: "boot-1".into(),
            samples: vec![MetricRollup {
                minute: 100,
                scope: "route".into(),
                key: "1000".into(),
                metric: "rx_bytes".into(),
                value: 10,
            }],
        });
        let out = session.on_tick(1_000, &mut meter, &mut sink);
        let batch = out
            .iter()
            .find_map(|message| match message {
                Message::MetricsBatch(batch) => Some(batch.clone()),
                _ => None,
            })
            .expect("metrics batch");
        assert_eq!(batch.samples[0].minute, 100);

        let out = session
            .on_message(
                Message::MetricsAck(crate::control::protocol::MetricsAck {
                    node_id: session.config.node_id,
                    through_minute: 100,
                }),
                1_001,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        assert!(out.is_empty());
        assert_eq!(sink.uploaded, Some(100));
    }

    #[test]
    fn assignment_samples_a_baseline() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        meter.add(SUB, 500); // historical bytes before assignment

        session
            .on_message(welcome(EPOCH), 0, &mut meter, &mut sink)
            .unwrap();
        session
            .on_message(assign(SUB), 0, &mut meter, &mut sink)
            .unwrap();
        session
            .on_message(
                snapshot(SUB, EPOCH, 1, 1000, 0, true),
                0,
                &mut meter,
                &mut sink,
            )
            .unwrap();

        let out = session.on_tick(100, &mut meter, &mut sink);
        assert!(out.is_empty());
        assert_eq!(session.estimated_remaining(SUB), Some(1000));
    }

    #[test]
    fn ticks_sample_and_throttle_before_reporting() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);

        meter.add(SUB, 950);
        let out = session.on_tick(500, &mut meter, &mut sink);
        assert!(out.is_empty()); // no report until 1000 ms
        assert_eq!(session.estimated_remaining(SUB), Some(50));
        assert_eq!(session.rate_bps(SUB), Some(100)); // <= 100 byte tier
        assert_eq!(sink.applied.get(&SUB), Some(&(100, true)));

        let out = session.on_tick(1_000, &mut meter, &mut sink);
        assert_eq!(out.len(), 1);
        match &out[0] {
            Message::Report(report) => {
                assert_eq!(report.epoch, EPOCH);
                assert_eq!(
                    report.entries,
                    vec![ReportEntry {
                        subscription_id: SUB,
                        seq: 1,
                        bytes: 950
                    }]
                );
            }
            other => panic!("unexpected: {other:?}"),
        }

        // The local estimate hits zero before the next master snapshot. The
        // node must turn that into a hard block, not an unshaped zero rate.
        meter.add(SUB, 50);
        session.on_tick(1_500, &mut meter, &mut sink);
        assert_eq!(session.estimated_remaining(SUB), Some(0));
        assert_eq!(sink.applied.get(&SUB), Some(&(0, false)));
    }

    #[test]
    fn ack_snapshot_clears_in_flight_and_updates_throttle() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);

        meter.add(SUB, 200);
        session.on_tick(1_000, &mut meter, &mut sink);
        assert_eq!(session.estimated_remaining(SUB), Some(800));

        session
            .on_message(
                snapshot(SUB, EPOCH, 2, 800, 1, true),
                1_000,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        assert_eq!(session.estimated_remaining(SUB), Some(800));
        assert_eq!(session.rate_bps(SUB), Some(1000));
    }

    #[test]
    fn stale_snapshot_is_ignored() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);

        session
            .on_message(
                snapshot(SUB, EPOCH, 1, 1, 0, false),
                0,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        assert_eq!(session.estimated_remaining(SUB), Some(1000));
        assert_eq!(session.rate_bps(SUB), Some(1000));
        assert_eq!(session.is_enabled(SUB), Some(true));
    }

    #[test]
    fn snapshot_from_another_epoch_is_rejected() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);
        assert!(matches!(
            session.on_message(
                snapshot(SUB, EPOCH + 1, 2, 1, 0, true),
                0,
                &mut meter,
                &mut sink
            ),
            Err(NodeError::StaleSnapshot { .. })
        ));
    }

    #[test]
    fn unassign_stops_traffic_and_removes_the_subscription() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);

        session
            .on_message(
                Message::Unassign(Unassign {
                    subscription_id: SUB,
                    reason: UnassignReason::Expired,
                    request_id: None,
                }),
                0,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        assert_eq!(session.assignment_count(), 0);
        assert_eq!(sink.applied.get(&SUB), Some(&(0, false)));
        assert!(sink.unassigned.contains(&SUB));
    }

    #[test]
    fn resync_resends_pending_reports() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);

        meter.add(SUB, 100);
        session.on_tick(1_000, &mut meter, &mut sink);
        meter.add(SUB, 100);
        session.on_tick(2_000, &mut meter, &mut sink);

        let out = session
            .on_message(
                Message::Resync(Resync {
                    subscription_id: SUB,
                    epoch: EPOCH,
                    acked_report_seq: 1,
                }),
                2_000,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        assert_eq!(out.len(), 1);
        match &out[0] {
            Message::Report(report) => {
                assert_eq!(
                    report.entries,
                    vec![ReportEntry {
                        subscription_id: SUB,
                        seq: 2,
                        bytes: 100
                    }]
                );
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn reconnect_drops_in_flight_but_reports_new_usage() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);

        meter.add(SUB, 100);
        session.on_tick(1_000, &mut meter, &mut sink);
        session.begin_session(EPOCH + 1, 1_500);
        assert!(!session.registered());
        // The in-flight report is dropped; the next authoritative snapshot
        // will tell us whether the master applied it.
        assert_eq!(session.estimated_remaining(SUB), Some(1000));

        meter.add(SUB, 50);
        let out = session.on_tick(2_000, &mut meter, &mut sink);
        assert!(out.is_empty()); // unregistered: sample but do not report

        session
            .on_message(welcome(EPOCH + 1), 2_000, &mut meter, &mut sink)
            .unwrap();
        session
            .on_message(assign(SUB), 2_000, &mut meter, &mut sink)
            .unwrap();
        session
            .on_message(Message::AssignmentsComplete, 2_000, &mut meter, &mut sink)
            .unwrap();
        let out = session.on_tick(3_000, &mut meter, &mut sink);
        match &out[0] {
            Message::Report(report) => {
                assert_eq!(report.epoch, EPOCH + 1);
                assert_eq!(
                    report.entries,
                    vec![ReportEntry {
                        subscription_id: SUB,
                        seq: 1,
                        bytes: 50
                    }]
                );
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn assignment_sync_removes_stale_subscriptions() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);
        assert_eq!(session.assignment_count(), 1);

        // Reconnect with a new epoch. The master's Welcome invalidates the
        // previous assignment set until it replays it.
        session.begin_session(EPOCH + 1, 0);
        session
            .on_message(welcome(EPOCH + 1), 0, &mut meter, &mut sink)
            .unwrap();
        session
            .on_message(Message::AssignmentsComplete, 0, &mut meter, &mut sink)
            .unwrap();
        assert_eq!(session.assignment_count(), 0);
        assert_eq!(sink.applied.get(&SUB), Some(&(0, false)));
        assert!(sink.unassigned.contains(&SUB));
    }

    #[test]
    fn assignment_sync_keeps_reassigned_subscriptions() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);

        session.begin_session(EPOCH + 1, 0);
        session
            .on_message(welcome(EPOCH + 1), 0, &mut meter, &mut sink)
            .unwrap();
        session
            .on_message(assign(SUB), 0, &mut meter, &mut sink)
            .unwrap();
        session
            .on_message(
                snapshot(SUB, EPOCH + 1, 2, 900, 0, true),
                0,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        session
            .on_message(Message::AssignmentsComplete, 0, &mut meter, &mut sink)
            .unwrap();
        assert_eq!(session.assignment_count(), 1);
        assert_eq!(session.estimated_remaining(SUB), Some(900));
    }

    #[test]
    fn drain_is_reported_and_flushes_final_usage() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);
        meter.add(SUB, 50);

        let drain = Drain {
            epoch: EPOCH,
            deadline: 1_800_000_030,
            jitter_ms: 100,
            reason: DrainReason::Upgrade,
        };
        let error = session
            .on_message(Message::Drain(drain), 1_000, &mut meter, &mut sink)
            .unwrap_err();
        assert!(matches!(error, NodeError::Drain(request) if request == drain));

        let out = session.flush_report(1_000, &mut meter, &mut sink);
        assert!(matches!(
            out[0],
            Message::Report(ref report)
                if report.entries
                    == vec![ReportEntry {
                        subscription_id: SUB,
                        seq: 1,
                        bytes: 50
                    }]
        ));
    }

    #[test]
    fn stale_drain_epoch_is_rejected() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);
        let error = session
            .on_message(
                Message::Drain(Drain {
                    epoch: EPOCH + 1,
                    deadline: 1_800_000_030,
                    jitter_ms: 100,
                    reason: DrainReason::Shutdown,
                }),
                1_000,
                &mut meter,
                &mut sink,
            )
            .unwrap_err();
        assert!(matches!(error, NodeError::StaleDrain { .. }));
    }

    #[test]
    fn heartbeat_is_emitted_on_schedule() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);

        assert!(session.on_tick(4_999, &mut meter, &mut sink).is_empty());
        let out = session.on_tick(5_000, &mut meter, &mut sink);
        assert_eq!(out.len(), 1);
        assert!(matches!(out[0], Message::Heartbeat(_)));
    }

    #[test]
    fn invalid_config_is_rejected() {
        let mut config = config();
        config.report_interval_ms = 0;
        assert!(matches!(
            NodeSession::new(config, EPOCH),
            Err(NodeError::InvalidConfig(_))
        ));
    }

    #[test]
    fn clock_or_epoch_mismatches_are_not_silently_accepted() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        assert!(matches!(
            session.on_message(welcome(EPOCH + 1), 0, &mut meter, &mut sink),
            Err(NodeError::Epoch { .. })
        ));
    }
}

#[cfg(test)]
mod assignment_sync_tests {
    use super::tests_support::*;
    use super::*;

    #[test]
    fn reports_are_suppressed_until_the_assignment_is_confirmed() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);
        assert_eq!(session.assignment_count(), 1);

        session.begin_session(EPOCH + 1, 0);
        session
            .on_message(welcome(EPOCH + 1), 0, &mut meter, &mut sink)
            .unwrap();
        meter.add(SUB, 100);

        // Unconfirmed: usage is sampled but not reported.
        let out = session.on_tick(1_000, &mut meter, &mut sink);
        assert!(out.is_empty());
        assert_eq!(session.estimated_remaining(SUB), Some(900));

        // Re-assign, snapshot, and complete the sync; the accumulated usage is
        // then reportable.
        session
            .on_message(assign(SUB), 1_000, &mut meter, &mut sink)
            .unwrap();
        session
            .on_message(
                snapshot(SUB, EPOCH + 1, 2, 900, 0, true),
                1_000,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        session
            .on_message(Message::AssignmentsComplete, 1_000, &mut meter, &mut sink)
            .unwrap();
        let out = session.on_tick(2_000, &mut meter, &mut sink);
        assert!(matches!(out[0], Message::Report(ref report) if report.entries[0].bytes == 100));
    }

    #[test]
    fn duplicate_welcome_does_not_invalidate_assignments() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);
        let before = session.assignment_count();

        session
            .on_message(welcome(EPOCH), 0, &mut meter, &mut sink)
            .unwrap();
        assert_eq!(session.assignment_count(), before);
        assert!(session.registered());
    }
}

#[cfg(test)]
mod request_trace_tests {
    use super::tests_support::*;
    use super::*;

    #[test]
    fn tracks_request_ids_from_assign_and_snapshot() {
        let mut session = NodeSession::new(config(), 1).unwrap();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        session
            .on_message(welcome(1), 0, &mut meter, &mut sink)
            .unwrap();
        session
            .on_message(
                Message::Assign(Assign {
                    subscription_id: SUB,
                    request_id: Some("req-assign".into()),
                }),
                0,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        assert_eq!(session.request_id_for(SUB), Some("req-assign"));
        session
            .on_message(
                Message::Snapshot(Snapshot {
                    subscription_id: SUB,
                    epoch: 1,
                    version: 1,
                    remaining_bytes: 100,
                    acked_report_seq: 0,
                    enabled: true,
                    request_id: Some("req-snapshot".into()),
                }),
                0,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        assert_eq!(session.request_id_for(SUB), Some("req-snapshot"));
    }

    #[test]
    fn metrics_are_sampled_while_unregistered() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        session.on_tick(1_000, &mut meter, &mut sink);
        assert_eq!(sink.metric_samples, 1);
        session.on_tick(1_500, &mut meter, &mut sink);
        assert_eq!(sink.metric_samples, 1);
        session.on_tick(2_000, &mut meter, &mut sink);
        assert_eq!(sink.metric_samples, 2);
    }

    #[test]
    fn lease_closes_and_reopens_a_subscription_locally() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);
        assert_eq!(sink.applied.get(&SUB), Some(&(1000, true)));

        session
            .on_message(
                Message::Lease(Lease {
                    node_id: crate::id::Id::from(1u128),
                    subscription_id: SUB,
                    version: 1,
                    active_until: 10,
                }),
                1_000,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        session.on_tick(9_999, &mut meter, &mut sink);
        assert_eq!(sink.applied.get(&SUB), Some(&(1000, true)));

        // The panel is gone and the lease expires even with zero new bytes.
        session.on_tick(10_000, &mut meter, &mut sink);
        assert_eq!(sink.applied.get(&SUB), Some(&(0, false)));

        // A stale lease must not reopen it.
        session
            .on_message(
                Message::Lease(Lease {
                    node_id: crate::id::Id::from(1u128),
                    subscription_id: SUB,
                    version: 0,
                    active_until: u64::MAX,
                }),
                10_000,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        assert_eq!(sink.applied.get(&SUB), Some(&(0, false)));

        // A fresh snapshot is authoritative and clears the old lease.
        session
            .on_message(
                snapshot(SUB, EPOCH, 2, 1000, 0, true),
                10_000,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        assert_eq!(sink.applied.get(&SUB), Some(&(1000, true)));
    }

    #[test]
    fn exported_state_restores_quota_and_throttle_while_offline() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);
        session
            .on_message(
                Message::Lease(Lease {
                    node_id: crate::id::Id::from(1u128),
                    subscription_id: SUB,
                    version: 1,
                    active_until: 100,
                }),
                1_000,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        meter.add(SUB, 300);
        session.on_tick(1_000, &mut meter, &mut sink);

        let state = session.export_state(1_000);
        let mut restored = test_session();
        restored.restore_state(state).unwrap();
        let mut restored_sink = FakeSink::default();
        restored.reapply_restored(&mut restored_sink, 50_000);
        assert_eq!(restored.assignment_count(), 1);
        assert_eq!(restored.estimated_remaining(SUB), Some(700));
        assert_eq!(restored_sink.applied.get(&SUB), Some(&(1000, true)));
        assert!(restored_sink.assigned.contains(&SUB));

        // The runtime starts a fresh control session before ticking.
        restored.begin_session(EPOCH + 1, 50_000);
        restored.on_tick(100_000, &mut meter, &mut restored_sink);
        assert_eq!(restored_sink.applied.get(&SUB), Some(&(0, false)));
    }

    #[test]
    fn restoring_another_nodes_state_is_rejected() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink::default();
        register(&mut session, &mut meter, &mut sink);
        let mut state = session.export_state(1_000);
        state.node_id = crate::id::Id::from(9u128);
        assert!(matches!(
            session.restore_state(state),
            Err(NodeError::NodeId { .. })
        ));
    }

    #[test]
    fn replica_ready_drives_hello_chunk_acks_and_leases() {
        let mut session = test_session();
        let mut meter = FakeMeter::default();
        let mut sink = FakeSink {
            replica_enabled: true,
            replica_generation: 7,
            ..FakeSink::default()
        };
        register(&mut session, &mut meter, &mut sink);
        session
            .on_message(Message::ReplicaReady, 1_000, &mut meter, &mut sink)
            .unwrap();
        let out = session.on_tick(1_000, &mut meter, &mut sink);
        assert!(out.iter().any(|message| matches!(
            message,
            Message::ReplicaHello(hello) if hello.have_generation == 7
        )));
        let out = session.on_tick(2_000, &mut meter, &mut sink);
        assert!(
            !out.iter()
                .any(|message| matches!(message, Message::ReplicaHello(_)))
        );

        session
            .on_message(
                Message::ReplicaManifest(ReplicaManifest {
                    generation: 8,
                    total_bytes: 3,
                    sha256: "abc".into(),
                    lease_until: 100,
                    upstream_url: "https://panel.example".into(),
                    min_generation: 8,
                    resume_offset: 0,
                }),
                3_000,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        assert_eq!(
            sink.replica_manifest.as_ref().map(|m| m.generation),
            Some(8)
        );
        let out = session
            .on_message(
                Message::ReplicaChunk(ReplicaChunk {
                    generation: 8,
                    offset: 0,
                    data: b"abc".to_vec(),
                }),
                3_000,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        assert!(matches!(
            out.as_slice(),
            [Message::ReplicaAck(ack)] if ack.next_offset == 3
        ));
        assert_eq!(sink.replica_chunks, 1);

        session
            .on_message(
                Message::ReplicaDelta(Box::new(crate::replica::ReplicaDelta {
                    from_generation: 7,
                    generation: 8,
                    templates: vec![],
                    pages: vec![],
                    subscriptions: vec![],
                    deletes: vec![],
                    lease_until: 100,
                    upstream_url: "https://panel.example".into(),
                    min_generation: 8,
                })),
                4_000,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        assert_eq!(sink.replica_delta_generation, Some(8));
        session
            .on_message(
                Message::ReplicaLease(ReplicaLease {
                    generation: 8,
                    lease_until: 100,
                    upstream_url: "https://panel.example".into(),
                    min_generation: 8,
                }),
                4_000,
                &mut meter,
                &mut sink,
            )
            .unwrap();
        assert_eq!(sink.replica_lease_generation, Some(8));
    }
}
