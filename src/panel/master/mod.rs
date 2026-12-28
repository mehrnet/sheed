//! Postgres-authoritative master service state and session handling.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::billing::{Quota, Subscription};
use crate::control::{
    AccessObservationBatch, Assign, ConnectionId, ErrorCode, HeartbeatAck, Hello, InboundSpec,
    InboundUser, LEASE_FEATURE, LOG_INGEST_FEATURE, Lease, ListenerGroup, MAX_METRICS_BATCH,
    MAX_REPORTS_PER_MESSAGE, MAX_STRING_BYTES, MasterConfig, Message, MetricsAck, MetricsBatch,
    NodeId, NodeIngestBatch, NodeLogAck, NodeMetrics, NodePolicy, NodeStateReport, OutboundSpec,
    PROTOCOL_VERSION, PolicyRoute, Report, Resync, SessionEpoch, Snapshot, SubscriptionId,
    Unassign, UnassignReason, Welcome,
};
use crate::muv::MasterKey;
use crate::panel::{LiveMetrics, ServiceError};
use crate::replica::REPLICA_FEATURE;
use crate::store::{
    ASSIGNMENTS_CHANNEL, JournalAppend, ListenerGroupInput, NODE_SESSION_CHANNEL,
    NODE_SYNC_CHANNEL, NodeIngestInput, PersistedSubscription, PgStore, RedeemResult, RedeemTarget,
    ReplicaRefresh, ReportApply, ReportUpdate, RequestContext, SUBSCRIPTION_CHANNEL, StoreError,
    node_ingest_max_rows,
};

mod handshake;
mod ingest;
mod sync;

const TICK_BATCH: usize = 1024;
const REPLICA_LEASE_SECS: u64 = 45;

#[derive(Debug, Clone)]
struct Session {
    node_id: NodeId,
    epoch: SessionEpoch,
    assignments: BTreeSet<SubscriptionId>,
    sent_versions: BTreeMap<SubscriptionId, u64>,
    lease_ready: bool,
    update_ready: bool,
    replica_ready: bool,
    replica_version: u32,
    replica_generation: u64,
    replica_stream: Option<ReplicaStream>,
    replica_job: Option<u64>,
    auth_token_hash: [u8; 32],
    auth_fingerprint: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
struct ReplicaStream {
    generation: u64,
    payload: Arc<Vec<u8>>,
    upstream_url: String,
    lease_until: u64,
    next_offset: usize,
}

struct EncodedReplicaSnapshot {
    generation: u64,
    payload: Arc<Vec<u8>>,
    sha256: String,
    contract: Option<crate::replica::ReplicaContract>,
}

struct ReplicaSnapshotJob {
    connection_id: ConnectionId,
    job_id: u64,
    resume_generation: u64,
    resume_offset: u64,
    version: u32,
    encoded: Result<EncodedReplicaSnapshot, String>,
}

/// Asynchronous change notification delivered by the Postgres listener.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceEvent {
    SubscriptionChanged {
        subscription_id: SubscriptionId,
        request_id: Option<String>,
    },
    AssignmentsChanged(NodeId),
    NodeSync(NodeId),
    NodeSessionInvalidated(NodeId),
}

impl ServiceEvent {
    /// Decode a `PgListener` notification.
    pub fn from_notification(channel: &str, payload: &str) -> Option<Self> {
        match channel {
            SUBSCRIPTION_CHANNEL => {
                let mut parts = payload.splitn(3, ':');
                let subscription_id = parts.next()?.parse().ok()?;
                let _version = parts.next();
                let request_id = parts
                    .next()
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned);
                Some(Self::SubscriptionChanged {
                    subscription_id,
                    request_id,
                })
            }
            ASSIGNMENTS_CHANNEL => payload.parse().ok().map(Self::AssignmentsChanged),
            NODE_SYNC_CHANNEL => payload.parse().ok().map(Self::NodeSync),
            NODE_SESSION_CHANNEL => payload.parse().ok().map(Self::NodeSessionInvalidated),
            _ => None,
        }
    }
}

/// Identity established by the transport before the application handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerIdentity {
    Unverified,
    /// SHA-256 of the client's leaf certificate DER.
    Certificate([u8; 32]),
}

impl PeerIdentity {
    pub fn fingerprint(self) -> Option<[u8; 32]> {
        match self {
            PeerIdentity::Unverified => None,
            PeerIdentity::Certificate(fingerprint) => Some(fingerprint),
        }
    }
}

pub struct MasterService {
    store: PgStore,
    key: MasterKey,
    config: MasterConfig,
    sessions: BTreeMap<ConnectionId, Session>,
    node_connections: BTreeMap<NodeId, ConnectionId>,
    acks: BTreeMap<(ConnectionId, SubscriptionId), u64>,
    peers: BTreeMap<ConnectionId, PeerIdentity>,
    node_metrics: BTreeMap<NodeId, NodeMetrics>,
    node_state: BTreeMap<NodeId, NodeStateReport>,
    metrics_dirty_nodes: BTreeSet<NodeId>,
    close_requests: BTreeSet<ConnectionId>,
    replica_snapshot_tx: tokio::sync::mpsc::Sender<ReplicaSnapshotJob>,
    replica_snapshot_rx: tokio::sync::mpsc::Receiver<ReplicaSnapshotJob>,
    replica_snapshot_limit: Arc<tokio::sync::Semaphore>,
    replica_tasks: BTreeMap<u64, tokio::task::AbortHandle>,
    next_replica_snapshot_job: u64,
    live: LiveMetrics,
    next_connection_id: ConnectionId,
    last_now: u64,
}

impl MasterService {
    pub async fn open(
        database_url: &str,
        key: MasterKey,
        config: MasterConfig,
    ) -> Result<Self, ServiceError> {
        Ok(Self::with_store(
            PgStore::connect(database_url).await?,
            key,
            config,
        ))
    }

    pub fn with_store(store: PgStore, key: MasterKey, config: MasterConfig) -> Self {
        let (replica_snapshot_tx, replica_snapshot_rx) = tokio::sync::mpsc::channel(64);
        Self {
            store,
            key,
            config,
            sessions: BTreeMap::new(),
            node_connections: BTreeMap::new(),
            acks: BTreeMap::new(),
            peers: BTreeMap::new(),
            node_metrics: BTreeMap::new(),
            node_state: BTreeMap::new(),
            metrics_dirty_nodes: BTreeSet::new(),
            close_requests: BTreeSet::new(),
            replica_snapshot_tx,
            replica_snapshot_rx,
            replica_snapshot_limit: Arc::new(tokio::sync::Semaphore::new(2)),
            replica_tasks: BTreeMap::new(),
            next_replica_snapshot_job: 1,
            live: LiveMetrics::new(),
            next_connection_id: 1,
            last_now: 0,
        }
    }

    pub fn store(&self) -> &PgStore {
        &self.store
    }

    pub fn now(&self) -> u64 {
        self.last_now
    }

    pub fn observe_time(&mut self, now: u64) -> u64 {
        self.clamp_now(now)
    }

    fn clamp_now(&mut self, now: u64) -> u64 {
        self.last_now = self.last_now.max(now);
        self.last_now
    }

    pub fn connect(&mut self) -> ConnectionId {
        self.connect_peer(PeerIdentity::Unverified)
    }

    /// Register a connection with the identity verified by the TLS layer.
    pub fn connect_peer(&mut self, peer: PeerIdentity) -> ConnectionId {
        let id = self.next_connection_id;
        self.next_connection_id = self.next_connection_id.saturating_add(1);
        self.peers.insert(id, peer);
        id
    }

    /// Remove a session and every in-memory resource tied to its connection.
    /// Used by disconnect, session invalidation, revocation checks, and
    /// reconnect replacement so stale replica work or live state cannot leak.
    fn drop_session(&mut self, connection_id: ConnectionId) -> Option<Session> {
        let session = self.sessions.remove(&connection_id)?;
        if let Some(job) = session.replica_job
            && let Some(task) = self.replica_tasks.remove(&job)
        {
            task.abort();
        }
        self.node_metrics.remove(&session.node_id);
        self.node_state.remove(&session.node_id);
        self.live.clear_node(session.node_id);
        self.acks
            .retain(|(connection, _), _| *connection != connection_id);
        if self.node_connections.get(&session.node_id) == Some(&connection_id) {
            self.node_connections.remove(&session.node_id);
        }
        Some(session)
    }

    pub fn disconnect(&mut self, connection_id: ConnectionId) {
        self.peers.remove(&connection_id);
        let Some(session) = self.drop_session(connection_id) else {
            return;
        };
        let store = self.store.clone();
        let node_id = session.node_id;
        tokio::spawn(async move {
            let mut entry = JournalAppend::new("system", "info", "Node disconnected", unix_now());
            entry.source_id = Some(node_id.to_string());
            entry.context = Some(serde_json::json!({
                "node_id": node_id.to_string(),
                "epoch": session.epoch,
            }));
            let _ = store.append_journal(entry).await;
        });
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Drain connections whose replacement or invalidation was finalized by a
    /// service call. The server actor closes their writer queues immediately
    /// after delivering any final error frame.
    pub fn take_close_requests(&mut self) -> Vec<ConnectionId> {
        std::mem::take(&mut self.close_requests)
            .into_iter()
            .collect()
    }

    pub fn session_epoch(&self, connection_id: ConnectionId) -> Option<SessionEpoch> {
        self.sessions
            .get(&connection_id)
            .map(|session| session.epoch)
    }

    pub fn connection_for(&self, node_id: NodeId) -> Option<ConnectionId> {
        self.node_connections.get(&node_id).copied()
    }

    pub fn node_metrics(&self, node_id: NodeId) -> Option<&NodeMetrics> {
        self.node_metrics.get(&node_id)
    }

    /// Last desired-state acknowledgement received from a node.
    pub fn node_state(&self, node_id: NodeId) -> Option<&NodeStateReport> {
        self.node_state.get(&node_id)
    }

    pub fn live_metrics(&self) -> LiveMetrics {
        self.live.clone()
    }

    /// Whether a connected node negotiated dashboard-triggered updates.
    pub fn node_update_ready(&self, node_id: NodeId) -> Option<bool> {
        let connection_id = self.node_connections.get(&node_id)?;
        self.sessions
            .get(connection_id)
            .map(|session| session.update_ready)
    }

    pub async fn handle(
        &mut self,
        connection_id: ConnectionId,
        message: Message,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let now = self.clamp_now(now);
        let mut produced = match message {
            Message::Hello(hello) => self.on_hello(connection_id, hello, now).await?,
            Message::Report(report) => self.on_report(connection_id, report, now).await?,
            Message::Heartbeat(heartbeat) => {
                self.on_heartbeat(connection_id, heartbeat, now).await?
            }
            Message::NodeLog(batch) => self.on_node_log(connection_id, batch, now).await?,
            Message::NodeIngest(batch) => self.on_node_ingest(connection_id, batch, now).await?,
            Message::ReplicaHello(hello) => {
                self.on_replica_hello(connection_id, hello, now).await?
            }
            Message::ReplicaAck(ack) => self.on_replica_ack(connection_id, ack, now).await?,
            Message::NodeMetrics(metrics) => {
                self.on_node_metrics(connection_id, *metrics, now).await?
            }
            Message::NodeState(state) => self.on_node_state(connection_id, *state, now).await?,
            Message::MetricsBatch(batch) => {
                self.on_metrics_batch(connection_id, *batch, now).await?
            }
            Message::AccessObservations(batch) => {
                self.on_access_observations(connection_id, *batch, now)
                    .await?
            }
            Message::NodeUpdateProgress(progress) => {
                self.on_node_update_progress(connection_id, progress, now)
                    .await?
            }
            Message::Error(_) => Vec::new(),
            other => vec![(
                connection_id,
                Message::error(
                    ErrorCode::UnexpectedMessage,
                    format!("unexpected {}", other.kind()),
                ),
            )],
        };
        // Poll after dispatch so a new ReplicaHello cancels a stale pending
        // snapshot job before its completed result can be delivered.
        let mut out = self.poll_replica_jobs(now);
        out.append(&mut produced);
        Ok(out)
    }

    /// Advance due subscriptions. `FOR UPDATE SKIP LOCKED` in the store makes
    /// this safe with another master process.
    pub async fn tick(&mut self, now: u64) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let now = self.clamp_now(now);
        let processed = match self.store.process_node_ingest(16, now).await {
            Ok(processed) => processed,
            Err(error) => {
                eprintln!("processing node ingest queue: {error}");
                Default::default()
            }
        };
        let mut out = self.poll_replica_jobs(now);
        self.metrics_dirty_nodes.extend(processed.metrics_nodes);
        let dirty = std::mem::take(&mut self.metrics_dirty_nodes);
        for node_id in dirty {
            let Some(connection_id) = self.node_connections.get(&node_id).copied() else {
                continue;
            };
            let Some(epoch) = self
                .sessions
                .get(&connection_id)
                .map(|session| session.epoch)
            else {
                continue;
            };
            let previous = self
                .live
                .expected_policy(node_id)
                .map(|(_, checksum)| checksum);
            let policy = match self.policy_message(node_id, epoch).await {
                Ok(policy) => policy,
                Err(error) => {
                    // Keep the node dirty so the next tick retries the re-plan.
                    self.metrics_dirty_nodes.insert(node_id);
                    eprintln!("re-planning node {node_id} after metrics: {error}");
                    continue;
                }
            };
            let checksum = match &policy {
                Message::Policy(policy) => crate::control::policy_checksum(policy),
                _ => 0,
            };
            if previous != Some(checksum) {
                out.push((connection_id, policy));
            }
        }
        out.extend(self.reconcile_sessions(now).await);
        crate::panel::notifications::spawn_pending(self.store.clone(), now);
        let changed = self.store.tick_due(now, TICK_BATCH).await?;
        if !changed.is_empty() {
            for item in &changed {
                let mut entry =
                    JournalAppend::new("schedule", "info", "Subscription event applied", now);
                entry.source_id = Some(item.id.to_string());
                entry.context = Some(serde_json::json!({
                    "subscription_id": item.id,
                    "control_version": item.control_version,
                    "next_event_at": item.next_event_at,
                }));
                let _ = self.store.append_journal(entry).await;
            }
            out.extend(self.snapshots_for_many(&changed, None).await?);
        }
        Ok(out)
    }

    /// Reconcile every connected node from durable Postgres state. This is
    /// the backstop for missed LISTEN/NOTIFY delivery: assignments, snapshot
    /// control versions, policy checksums, and session credentials are all
    /// compared and repaired from authoritative rows.
    async fn reconcile_sessions(&mut self, now: u64) -> Vec<(ConnectionId, Message)> {
        let connections: Vec<ConnectionId> = self.sessions.keys().copied().collect();
        let mut out = Vec::new();
        for connection_id in connections {
            match self.revalidate_session(connection_id, now).await {
                Ok(Some(messages)) => {
                    out.extend(messages);
                    continue;
                }
                Ok(None) => {}
                Err(error) => {
                    eprintln!("revalidating node session {connection_id}: {error}");
                    continue;
                }
            }
            match self.reconcile_session(connection_id).await {
                Ok(messages) => out.extend(messages),
                Err(error) => {
                    eprintln!("reconciling node session {connection_id}: {error}");
                }
            }
        }
        out
    }

    async fn reconcile_session(
        &mut self,
        connection_id: ConnectionId,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(Vec::new());
        };
        let (assigned, versions) = self.store.node_reconcile_state(session.node_id).await?;
        let mut out = Vec::new();
        if assigned != session.assignments {
            out.extend(self.on_assignments_changed(session.node_id).await?);
        } else {
            let changed: Vec<SubscriptionId> = versions
                .iter()
                .filter(|(id, version)| {
                    let expected = u64::try_from(**version).unwrap_or(0);
                    session.sent_versions.get(id).copied() != Some(expected)
                })
                .map(|(id, _)| *id)
                .collect();
            if !changed.is_empty() {
                out.extend(self.snapshots_for_ids(&changed, None).await?);
            }
        }
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(out);
        };
        let previous = self
            .live
            .expected_policy(session.node_id)
            .map(|(_, checksum)| checksum);
        let policy = self.policy_message(session.node_id, session.epoch).await?;
        let checksum = match &policy {
            Message::Policy(policy) => crate::control::policy_checksum(policy),
            _ => 0,
        };
        if previous != Some(checksum) {
            out.push((connection_id, policy));
        }
        Ok(out)
    }

    /// Apply a cross-process change notification.
    pub async fn handle_event(
        &mut self,
        event: ServiceEvent,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let now = self.clamp_now(now);
        let mut out = self.poll_replica_jobs(now);
        let mut produced = match event {
            ServiceEvent::SubscriptionChanged {
                subscription_id,
                request_id,
            } => {
                self.snapshots_for(subscription_id, request_id.as_deref())
                    .await?
            }
            ServiceEvent::AssignmentsChanged(node_id) => {
                self.on_assignments_changed(node_id).await?
            }
            ServiceEvent::NodeSync(node_id) => self.on_node_sync(node_id).await?,
            ServiceEvent::NodeSessionInvalidated(node_id) => {
                self.on_node_session_invalidated(node_id).await?
            }
        };
        out.append(&mut produced);
        Ok(out)
    }

    pub async fn redeem(
        &mut self,
        token: &str,
        target: RedeemTarget,
        now: u64,
    ) -> Result<(RedeemResult, Vec<(ConnectionId, Message)>), ServiceError> {
        let result = self.store.redeem(&self.key, token, target, now).await?;
        self.clamp_now(now.max(result.subscription.last_event_at()));
        let item = PersistedSubscription {
            id: result.subscription_id,
            subscription: result.subscription.clone(),
            control_version: result.control_version,
            next_event_at: None,
        };
        let messages = self.snapshots_for_item(&item, None).await?;
        Ok((result, messages))
    }

    pub async fn insert_subscription(
        &mut self,
        subscription_id: SubscriptionId,
        subscription: Subscription,
        now: u64,
    ) -> Result<(), ServiceError> {
        if subscription.id() != subscription_id {
            return Err(ServiceError::Corrupt("subscription id mismatch"));
        }
        self.store.save_subscription(&subscription, 1, now).await?;
        Ok(())
    }

    pub async fn insert_empty_subscription(
        &mut self,
        subscription_id: SubscriptionId,
        now: u64,
    ) -> Result<(), ServiceError> {
        self.insert_subscription(subscription_id, Subscription::new(subscription_id), now)
            .await
    }

    pub async fn assign(
        &mut self,
        node_id: NodeId,
        subscription_id: SubscriptionId,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let _ = self.clamp_now(now);
        self.store.save_assignment(node_id, subscription_id).await?;
        self.on_assignments_changed(node_id).await
    }

    pub async fn unassign(
        &mut self,
        node_id: NodeId,
        subscription_id: SubscriptionId,
        _reason: UnassignReason,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        self.store
            .remove_assignment(node_id, subscription_id)
            .await?;
        self.on_assignments_changed(node_id).await
    }

    pub async fn activate(
        &mut self,
        subscription_id: SubscriptionId,
        quota: Quota,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let item = self
            .store
            .activate(subscription_id, quota, now)
            .await?
            .ok_or(ServiceError::UnknownSubscription(subscription_id))?;
        self.snapshots_for_item(&item, None).await
    }

    pub async fn burn_quota(
        &mut self,
        subscription_id: SubscriptionId,
        quota_id: u64,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        match self
            .store
            .burn_quota(subscription_id, quota_id, now)
            .await?
        {
            Some(item) => self.snapshots_for_item(&item, None).await,
            None => Ok(Vec::new()),
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
