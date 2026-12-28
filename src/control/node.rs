//! Node-side session state and poll loop.
//!
//! This module is deliberately synchronous and transport-free. The runtime
//! calls [`NodeSession::on_tick`] on a timer and [`NodeSession::on_message`]
//! for decoded frames. All timing is passed in milliseconds, so tests can
//! drive days of behavior instantly.

use std::collections::BTreeMap;

use crate::billing::{NodeEstimate, SoftSnapshot, ThrottlePolicy};

use crate::control::protocol::{
    AccessObservationAck, AccessObservationBatch, Assign, Drain, ErrorCode, ErrorMessage,
    Heartbeat, HeartbeatAck, Hello, InboundSet, Lease, MAX_FRAME_BYTES, MAX_STRING_BYTES, Message,
    NodeId, NodeIngestBatch, NodeLogAck, NodeLogEntry, NodePolicy, NodeUpdateCommand,
    PROTOCOL_VERSION, Report, ReportEntry, Resync, SessionEpoch, Snapshot, SubscriptionId,
    Unassign, Welcome,
};
use crate::control::session_state::{
    NodeSessionState, PersistedLease, PersistedSubscription, SESSION_STATE_VERSION,
};
use crate::replica::{
    MAX_CHUNK_BYTES, ReplicaAck, ReplicaChunk, ReplicaChunkOutcome, ReplicaDelta, ReplicaDeltaV2,
    ReplicaHello, ReplicaLease, ReplicaManifest, ReplicaManifestV2,
};

pub const MIN_REPORT_INTERVAL_MS: u32 = 100;
pub const MAX_REPORT_INTERVAL_MS: u32 = 300_000;
pub const MIN_HEARTBEAT_INTERVAL_MS: u32 = 1_000;
/// How often buffered rollups are offered to the master.
pub const METRICS_UPLOAD_INTERVAL_MS: u32 = 30_000;
/// How often buffered source-IP observation windows are offered to the master.
pub const OBSERVATION_UPLOAD_INTERVAL_MS: u32 = 30_000;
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

    /// A new control connection has started. Sinks with transport-scoped
    /// upload progress must discard it so unacknowledged data is replayed.
    fn begin_control_session(&mut self) {}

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

    /// Take buffered source-IP observation windows for upload. `None` skips
    /// this interval or means another batch is still awaiting acknowledgement.
    fn observation_batch(&mut self, _now_ms: u64) -> Option<AccessObservationBatch> {
        None
    }

    /// The master accepted the identified observation batch.
    fn observation_uploaded(&mut self, _ack: &AccessObservationAck) {}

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

    /// Begin receiving a v2 compressed snapshot stream with a contract header.
    fn replica_begin_v2(&mut self, _manifest: &ReplicaManifestV2) -> bool {
        false
    }

    /// Apply one snapshot chunk and report whether it was partial, complete, or
    /// rejected by the local replica store.
    fn replica_chunk(&mut self, _chunk: &ReplicaChunk) -> ReplicaChunkOutcome {
        ReplicaChunkOutcome::Rejected
    }

    fn replica_delta(&mut self, _delta: &ReplicaDelta) -> bool {
        false
    }

    fn replica_delta_v2(&mut self, _delta: &ReplicaDeltaV2) -> bool {
        false
    }

    fn replica_lease(&mut self, _lease: &ReplicaLease) -> bool {
        false
    }

    /// A partially received snapshot that can continue after reconnect.
    fn replica_resume(&self) -> Option<(u64, u64)> {
        None
    }

    /// Accept a dashboard-triggered update command from the panel.
    fn update_command(&mut self, _command: &NodeUpdateCommand) -> bool {
        false
    }

    /// Drain update progress messages produced by the node updater.
    fn poll_update_messages(&mut self) -> Vec<Message> {
        Vec::new()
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

    /// Peek one legacy batch without acknowledging it. Durable sinks return
    /// the highest sequence in the batch so the runtime can acknowledge only
    /// after the frame is written.
    fn peek_legacy_batch(&mut self, _max_entries: usize) -> (Vec<NodeLogEntry>, Option<u64>) {
        (self.drain(), None)
    }

    /// Acknowledge a legacy batch after its frame reached the socket.
    fn ack_legacy_batch(&mut self, _through_seq: u64) {}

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
            software_version: format!("sheed-control/{}", crate::update::VERSION),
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
    inbound_seen: bool,
    policy_generation: u64,
    policy_seen: bool,
    next_metrics_ms: u64,
    next_state_ms: u64,
    next_metrics_upload_ms: u64,
    metrics_seq: u64,
    ingest_ready: bool,
    observation_ready: bool,
    next_observation_upload_ms: u64,
    update_ready: bool,
    replica_ready: bool,
    replica_next_request_ms: u64,
    replica_receiving: bool,
    replica_stream_generation: u64,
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
            inbound_seen: false,
            policy_generation: 0,
            policy_seen: false,
            next_metrics_ms: 0,
            next_state_ms: 0,
            next_metrics_upload_ms: 0,
            metrics_seq: 0,
            ingest_ready: false,
            observation_ready: false,
            next_observation_upload_ms: 0,
            update_ready: false,
            replica_ready: false,
            replica_next_request_ms: 0,
            replica_receiving: false,
            replica_stream_generation: 0,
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
        self.observation_ready = false;
        self.update_ready = false;
        self.replica_ready = false;
        self.replica_receiving = false;
        self.replica_stream_generation = 0;
        self.replica_expected_bytes = 0;
        self.replica_received_bytes = 0;
        self.replica_last_chunk_ms = 0;
        self.inbound_seen = false;
        self.policy_seen = false;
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

    fn accept_replica_manifest<S: ThrottleSink>(
        &mut self,
        sink: &mut S,
        generation: u64,
        total_bytes: u64,
        resume_offset: u64,
        now_ms: u64,
        begin: impl FnOnce(&mut S) -> bool,
    ) {
        if generation < sink.replica_generation() || resume_offset > total_bytes {
            self.replica_receiving = false;
            self.replica_next_request_ms = now_ms;
            return;
        }
        if !begin(sink) {
            self.replica_receiving = false;
            self.replica_next_request_ms = now_ms.saturating_add(REPLICA_SYNC_INTERVAL_MS);
            return;
        }
        self.replica_receiving = true;
        self.replica_stream_generation = generation;
        self.replica_expected_bytes = total_bytes;
        self.replica_received_bytes = resume_offset;
        self.replica_last_chunk_ms = now_ms;
    }

    fn apply_replica_delta<S: ThrottleSink>(
        &mut self,
        sink: &mut S,
        from_generation: u64,
        generation: u64,
        now_ms: u64,
        apply: impl FnOnce(&mut S) -> bool,
    ) {
        let current = sink.replica_generation();
        if from_generation != current || generation < current {
            self.replica_next_request_ms = now_ms;
            return;
        }
        let applied = apply(sink);
        self.replica_receiving = false;
        self.replica_stream_generation = if applied {
            generation
        } else {
            self.replica_stream_generation
        };
        self.replica_received_bytes = 0;
        self.replica_expected_bytes = 0;
        self.replica_next_request_ms = if applied {
            now_ms.saturating_add(REPLICA_SYNC_INTERVAL_MS)
        } else {
            now_ms
        };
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
                self.accept_replica_manifest(
                    sink,
                    manifest.generation,
                    manifest.total_bytes,
                    manifest.resume_offset,
                    now_ms,
                    |sink| sink.replica_begin(&manifest),
                );
                Ok(Vec::new())
            }
            Message::ReplicaManifestV2(manifest) => {
                if manifest.contract.validate().is_err() {
                    return Err(NodeError::Unexpected("ReplicaManifestV2"));
                }
                self.accept_replica_manifest(
                    sink,
                    manifest.generation,
                    manifest.total_bytes,
                    manifest.resume_offset,
                    now_ms,
                    |sink| sink.replica_begin_v2(&manifest),
                );
                Ok(Vec::new())
            }
            Message::ReplicaChunk(chunk) => {
                if !self.replica_receiving
                    || chunk.generation != self.replica_stream_generation
                    || chunk.offset != self.replica_received_bytes
                    || chunk.data.is_empty()
                    || chunk.data.len() > MAX_CHUNK_BYTES
                {
                    return Err(NodeError::Unexpected("ReplicaChunk"));
                }
                let next_offset = chunk
                    .offset
                    .checked_add(chunk.data.len() as u64)
                    .ok_or(NodeError::Unexpected("ReplicaChunk"))?;
                if next_offset > self.replica_expected_bytes {
                    return Err(NodeError::Unexpected("ReplicaChunk"));
                }
                match sink.replica_chunk(&chunk) {
                    ReplicaChunkOutcome::Rejected => {
                        self.replica_receiving = false;
                        self.replica_received_bytes = 0;
                        self.replica_expected_bytes = 0;
                        self.replica_next_request_ms = now_ms;
                        Ok(Vec::new())
                    }
                    ReplicaChunkOutcome::Partial => {
                        if next_offset >= self.replica_expected_bytes {
                            return Err(NodeError::Unexpected("ReplicaChunk"));
                        }
                        self.replica_received_bytes = next_offset;
                        self.replica_last_chunk_ms = now_ms;
                        Ok(vec![Message::ReplicaAck(ReplicaAck {
                            generation: chunk.generation,
                            next_offset,
                        })])
                    }
                    ReplicaChunkOutcome::Complete => {
                        if next_offset != self.replica_expected_bytes {
                            return Err(NodeError::Unexpected("ReplicaChunk"));
                        }
                        self.replica_received_bytes = next_offset;
                        self.replica_last_chunk_ms = now_ms;
                        self.replica_receiving = false;
                        self.replica_next_request_ms =
                            now_ms.saturating_add(REPLICA_SYNC_INTERVAL_MS);
                        Ok(vec![Message::ReplicaAck(ReplicaAck {
                            generation: chunk.generation,
                            next_offset,
                        })])
                    }
                }
            }
            Message::ReplicaDelta(delta) => {
                self.apply_replica_delta(
                    sink,
                    delta.from_generation,
                    delta.generation,
                    now_ms,
                    |sink| sink.replica_delta(&delta),
                );
                Ok(Vec::new())
            }
            Message::ReplicaDeltaV2(delta) => {
                if delta.contract.validate().is_err() {
                    return Err(NodeError::Unexpected("ReplicaDeltaV2"));
                }
                self.apply_replica_delta(
                    sink,
                    delta.from_generation,
                    delta.generation,
                    now_ms,
                    |sink| sink.replica_delta_v2(&delta),
                );
                Ok(Vec::new())
            }
            Message::ReplicaLease(lease) => {
                if lease.generation != sink.replica_generation()
                    || lease.min_generation > lease.generation
                {
                    self.replica_next_request_ms = now_ms;
                    return Ok(Vec::new());
                }
                let applied = sink.replica_lease(&lease);
                self.replica_receiving = false;
                self.replica_received_bytes = 0;
                self.replica_expected_bytes = 0;
                self.replica_next_request_ms = if applied {
                    now_ms.saturating_add(REPLICA_SYNC_INTERVAL_MS)
                } else {
                    now_ms
                };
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
            Message::ObservationReady => {
                self.observation_ready = true;
                self.next_observation_upload_ms = now_ms;
                Ok(Vec::new())
            }
            Message::UpdateReady => {
                self.update_ready = true;
                Ok(Vec::new())
            }
            Message::NodeUpdate(command) => {
                if !self.registered || !self.update_ready || !sink.update_command(&command) {
                    return Err(NodeError::Unexpected("NodeUpdate"));
                }
                Ok(Vec::new())
            }
            Message::NodeUpdateProgress(_) => Err(NodeError::Unexpected("NodeUpdateProgress")),
            Message::AccessObservationAck(ack) => {
                if ack.node_id != self.config.node_id {
                    return Err(NodeError::NodeId {
                        expected: self.config.node_id,
                        got: ack.node_id,
                    });
                }
                sink.observation_uploaded(&ack);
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
            other => Err(NodeError::Unexpected(other.kind())),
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

        if self.observation_ready && now_ms >= self.next_observation_upload_ms {
            if let Some(batch) = sink.observation_batch(now_ms) {
                out.push(Message::AccessObservations(Box::new(batch)));
            }
            self.next_observation_upload_ms =
                now_ms.saturating_add(u64::from(OBSERVATION_UPLOAD_INTERVAL_MS));
        }

        if self.replica_receiving
            && now_ms.saturating_sub(self.replica_last_chunk_ms) >= REPLICA_STALL_TIMEOUT_MS
        {
            self.replica_receiving = false;
            self.replica_received_bytes = 0;
            self.replica_expected_bytes = 0;
            self.replica_next_request_ms = now_ms;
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
        out.extend(sink.poll_update_messages());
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
        if self.inbound_seen && set.generation <= self.inbound_generation {
            return Ok(());
        }
        self.inbound_generation = set.generation;
        self.inbound_seen = true;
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
        if self.policy_seen && policy.generation <= self.policy_generation {
            return Ok(());
        }
        self.policy_generation = policy.generation;
        self.policy_seen = true;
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
mod tests_support;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod assignment_sync_tests;

#[cfg(test)]
mod request_trace_tests;
