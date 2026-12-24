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
    pub(super) replica_chunk_outcome: Option<ReplicaChunkOutcome>,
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

    fn replica_chunk(&mut self, _chunk: &ReplicaChunk) -> ReplicaChunkOutcome {
        self.replica_chunks += 1;
        self.replica_chunk_outcome
            .unwrap_or(ReplicaChunkOutcome::Complete)
    }

    fn replica_delta(&mut self, delta: &ReplicaDelta) -> bool {
        self.replica_delta_generation = Some(delta.generation);
        self.replica_generation = delta.generation;
        true
    }

    fn replica_lease(&mut self, lease: &ReplicaLease) -> bool {
        self.replica_lease_generation = Some(lease.generation);
        true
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
