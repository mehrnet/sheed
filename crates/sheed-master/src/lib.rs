//! Postgres-authoritative master service.
//!
//! There is no authoritative in-memory ledger. Every report, tick, admin
//! mutation, and redemption runs against Postgres under row locks. The service
//! keeps only session state, per-session report sequences, and connection
//! routing; two processes can overlap safely during a blue/green rollout.
//!
//! Cross-process fan-out uses Postgres `LISTEN/NOTIFY`:
//! * `sheed_subscription` — a subscription's control version changed;
//! * `sheed_assignments` — a node's assignment set changed.
//!
//! The server actor feeds decoded notifications into [`MasterService::handle_event`].

pub mod actions;
pub mod alerts;
pub mod api;
pub mod api_contract;
pub mod backup;
pub mod checkpoints;
pub mod docs;
pub mod events;
pub mod links;
pub mod live;
pub mod metrics;
pub mod notifications;
pub mod openvpn;
pub mod otlp;
pub mod policy;
pub mod provision;
pub mod ratelimit;
pub mod rollups;
pub mod server;
pub mod sinks;
mod subscription_devices;
mod subscription_files;
mod subscription_headers;
mod subscription_links;
mod subscription_names;
pub mod subscription_page;
pub mod telemetry;
pub mod totp;
pub mod xray;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub use live::{LiveMetrics, LiveNode, LivePoint, LiveSnapshot};

use muv::MasterKey;
use sheed_billing::{BillingError, Quota, Subscription};
use sheed_control::{
    Assign, ConnectionId, ErrorCode, ErrorMessage, HeartbeatAck, Hello, InboundSpec, InboundUser,
    LEASE_FEATURE, LOG_INGEST_FEATURE, Lease, ListenerGroup, MAX_METRICS_BATCH,
    MAX_REPORTS_PER_MESSAGE, MAX_STRING_BYTES, MasterConfig, Message, MetricsAck, MetricsBatch,
    NodeId, NodeIngestBatch, NodeLogAck, NodeMetrics, NodePolicy, NodeStateReport, OutboundSpec,
    PROTOCOL_VERSION, PolicyRoute, Report, Resync, SessionEpoch, Snapshot, SubscriptionId,
    Unassign, UnassignReason, Welcome,
};
use sheed_replica::REPLICA_FEATURE;
use sheed_store::{
    ASSIGNMENTS_CHANNEL, JournalAppend, ListenerGroupInput, NODE_SYNC_CHANNEL, NodeIngestInput,
    PersistedSubscription, PgStore, RedeemResult, RedeemTarget, ReplicaUpdate, ReportApply,
    ReportUpdate, RequestContext, SUBSCRIPTION_CHANNEL, StoreError, node_ingest_max_rows,
};

const TICK_BATCH: usize = 1024;
const REPLICA_LEASE_SECS: u64 = 45;

#[derive(Debug, Clone)]
struct Session {
    node_id: NodeId,
    epoch: SessionEpoch,
    assignments: BTreeSet<SubscriptionId>,
    lease_ready: bool,
    replica_ready: bool,
    replica_generation: u64,
    replica_stream: Option<ReplicaStream>,
}

#[derive(Debug, Clone)]
struct ReplicaStream {
    generation: u64,
    payload: Arc<Vec<u8>>,
    upstream_url: String,
    lease_until: u64,
    next_offset: usize,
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

    pub fn disconnect(&mut self, connection_id: ConnectionId) {
        self.peers.remove(&connection_id);
        let Some(session) = self.sessions.remove(&connection_id) else {
            return;
        };
        self.acks
            .retain(|(connection, _), _| *connection != connection_id);
        if self.node_connections.get(&session.node_id) == Some(&connection_id) {
            self.node_connections.remove(&session.node_id);
        }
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

    pub async fn handle(
        &mut self,
        connection_id: ConnectionId,
        message: Message,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let now = self.clamp_now(now);
        match message {
            Message::Hello(hello) => self.on_hello(connection_id, hello, now).await,
            Message::Report(report) => self.on_report(connection_id, report, now).await,
            Message::Heartbeat(heartbeat) => self.on_heartbeat(connection_id, heartbeat, now).await,
            Message::NodeLog(batch) => self.on_node_log(connection_id, batch, now).await,
            Message::NodeIngest(batch) => self.on_node_ingest(connection_id, batch, now).await,
            Message::ReplicaHello(hello) => self.on_replica_hello(connection_id, hello, now).await,
            Message::ReplicaAck(ack) => self.on_replica_ack(connection_id, ack, now),
            Message::NodeMetrics(metrics) => {
                self.on_node_metrics(connection_id, *metrics, now)?;
                Ok(Vec::new())
            }
            Message::NodeState(state) => {
                self.on_node_state(connection_id, *state, now);
                Ok(Vec::new())
            }
            Message::MetricsBatch(batch) => self.on_metrics_batch(connection_id, *batch, now).await,
            Message::Error(_) => Ok(Vec::new()),
            other => Ok(vec![(
                connection_id,
                protocol_error(
                    ErrorCode::UnexpectedMessage,
                    format!("unexpected {}", message_kind(&other)),
                ),
            )]),
        }
    }

    fn on_node_metrics(
        &mut self,
        connection_id: ConnectionId,
        metrics: NodeMetrics,
        now: u64,
    ) -> Result<(), ServiceError> {
        if self.node_connections.get(&metrics.node_id) != Some(&connection_id) {
            return Ok(());
        }
        self.live.publish(metrics.clone(), now);
        self.node_metrics.insert(metrics.node_id, metrics);
        Ok(())
    }

    fn on_node_state(&mut self, connection_id: ConnectionId, state: NodeStateReport, now: u64) {
        if self.node_connections.get(&state.node_id) != Some(&connection_id) {
            return;
        }
        self.live.publish_state(state.clone(), now);
        self.node_state.insert(state.node_id, state);
    }

    async fn on_metrics_batch(
        &mut self,
        connection_id: ConnectionId,
        batch: MetricsBatch,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        if self.node_connections.get(&batch.node_id) != Some(&connection_id) {
            return Ok(Vec::new());
        }
        let max_minute = batch
            .samples
            .iter()
            .map(|sample| sample.minute)
            .max()
            .unwrap_or(0);
        // A full batch may have been cut mid-minute. Only acknowledge whole
        // minutes so the node re-sends the partial tail.
        let through_minute = if batch.samples.len() >= MAX_METRICS_BATCH {
            max_minute.saturating_sub(1)
        } else {
            max_minute
        };
        let payload = serde_json::to_vec(&batch)
            .map_err(|_| ServiceError::Corrupt("encoding metrics batch"))?;
        let input = NodeIngestInput {
            node_id: batch.node_id.to_string(),
            // An empty boot id disables sequence dedup; metric rolls are
            // idempotently upserted and only acked after the durable insert.
            boot_id: String::new(),
            first_seq: 0,
            last_seq: 0,
            kind: "metrics".to_owned(),
            payload,
            records: batch.samples.len(),
            received_at: now,
        };
        match self
            .store
            .enqueue_node_ingest(input, node_ingest_max_rows())
            .await
        {
            Ok(_) => Ok(vec![(
                connection_id,
                Message::MetricsAck(MetricsAck {
                    node_id: batch.node_id,
                    through_minute,
                }),
            )]),
            Err(StoreError::Backpressure(_)) => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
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
        let mut out = Vec::new();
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
                Message::Policy(policy) => sheed_control::policy_checksum(policy),
                _ => 0,
            };
            if previous != Some(checksum) {
                out.push((connection_id, policy));
            }
        }
        let changed = self.store.tick_due(now, TICK_BATCH).await?;
        for item in changed {
            let mut entry =
                JournalAppend::new("schedule", "info", "Subscription event applied", now);
            entry.source_id = Some(item.id.to_string());
            entry.context = Some(serde_json::json!({
                "subscription_id": item.id,
                "control_version": item.control_version,
                "next_event_at": item.next_event_at,
            }));
            let _ = self.store.append_journal(entry).await;
            out.extend(self.snapshots_for_item(&item, None).await?);
        }
        Ok(out)
    }

    /// Apply a cross-process change notification.
    pub async fn handle_event(
        &mut self,
        event: ServiceEvent,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let _now = self.clamp_now(now);
        match event {
            ServiceEvent::SubscriptionChanged {
                subscription_id,
                request_id,
            } => {
                self.snapshots_for(subscription_id, request_id.as_deref())
                    .await
            }
            ServiceEvent::AssignmentsChanged(node_id) => self.on_assignments_changed(node_id).await,
            ServiceEvent::NodeSync(node_id) => self.on_node_sync(node_id).await,
        }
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

    pub async fn credit(
        &mut self,
        subscription_id: SubscriptionId,
        centi: u64,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let item = self
            .store
            .credit(subscription_id, centi, now)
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

    pub async fn set_active_devices(
        &mut self,
        subscription_id: SubscriptionId,
        devices: u32,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let item = self
            .store
            .set_active_devices(subscription_id, devices, now)
            .await?
            .ok_or(ServiceError::UnknownSubscription(subscription_id))?;
        self.snapshots_for_item(&item, None).await
    }

    async fn on_hello(
        &mut self,
        connection_id: ConnectionId,
        hello: Hello,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        if hello.protocol_version != self.config.protocol_version {
            self.audit(
                "security",
                "warn",
                "Node handshake rejected",
                Some(hello.node_id.to_string()),
                Some("protocol"),
                None,
                "denied",
                serde_json::json!({
                    "reason": "unsupported protocol version",
                    "protocol_version": hello.protocol_version,
                    "expected": self.config.protocol_version,
                }),
                now,
            )
            .await;
            return Ok(vec![(
                connection_id,
                protocol_error(
                    ErrorCode::ProtocolVersion,
                    format!("unsupported protocol version {}", hello.protocol_version),
                ),
            )]);
        }
        if hello.software_version.len() > MAX_STRING_BYTES {
            return Ok(vec![(
                connection_id,
                protocol_error(ErrorCode::InvalidMessage, "software_version too long"),
            )]);
        }
        if self.config.require_node_auth {
            let peer = self
                .peers
                .get(&connection_id)
                .copied()
                .unwrap_or(PeerIdentity::Unverified);
            let Some(fingerprint) = peer.fingerprint() else {
                return Ok(vec![(
                    connection_id,
                    protocol_error(ErrorCode::Unauthorized, "client certificate is required"),
                )]);
            };
            let authenticated = self
                .store
                .authenticate_node(hello.node_id, &hello.auth_token, &fingerprint)
                .await?;
            if !authenticated {
                self.audit(
                    "security",
                    "warn",
                    "Node authentication failed",
                    Some(hello.node_id.to_string()),
                    Some("node-token"),
                    None,
                    "failure",
                    serde_json::json!({
                        "reason": "token or certificate mismatch",
                        "fingerprint": peer.fingerprint().map(hex::encode),
                    }),
                    now,
                )
                .await;
                return Ok(vec![(
                    connection_id,
                    protocol_error(ErrorCode::Unauthorized, "node authentication failed"),
                )]);
            }
            self.store.touch_node(hello.node_id, now).await?;
        }
        if self.sessions.contains_key(&connection_id) {
            return Ok(vec![(
                connection_id,
                protocol_error(
                    ErrorCode::UnexpectedMessage,
                    "connection already registered",
                ),
            )]);
        }

        let mut out = Vec::new();
        if let Some(old_connection) = self.node_connections.remove(&hello.node_id) {
            self.sessions.remove(&old_connection);
            self.acks
                .retain(|(connection, _), _| *connection != old_connection);
            if old_connection != connection_id {
                self.audit(
                    "system",
                    "warn",
                    "Node session replaced",
                    Some(hello.node_id.to_string()),
                    None,
                    None,
                    "success",
                    serde_json::json!({ "old_connection": old_connection }),
                    now,
                )
                .await;
                out.push((
                    old_connection,
                    protocol_error(ErrorCode::Internal, "replaced by a new session"),
                ));
            }
        }
        self.acks
            .retain(|(connection, _), _| *connection != connection_id);

        let assignments: BTreeSet<SubscriptionId> = self
            .store
            .assignments_for(hello.node_id)
            .await?
            .into_iter()
            .collect();

        self.sessions.insert(
            connection_id,
            Session {
                node_id: hello.node_id,
                epoch: hello.epoch,
                assignments: assignments.clone(),
                lease_ready: hello.software_version.contains(LEASE_FEATURE),
                replica_ready: hello.software_version.contains(REPLICA_FEATURE),
                replica_generation: 0,
                replica_stream: None,
            },
        );
        self.node_connections.insert(hello.node_id, connection_id);
        self.audit(
            "system",
            "info",
            "Node connected",
            Some(hello.node_id.to_string()),
            Some(if self.config.require_node_auth {
                "node-token"
            } else {
                "insecure"
            }),
            None,
            "success",
            serde_json::json!({
                "epoch": hello.epoch,
                "software_version": hello.software_version,
                "connection_id": connection_id,
                "assignments": assignments.len(),
            }),
            now,
        )
        .await;

        if hello.software_version.contains(LOG_INGEST_FEATURE) {
            // Send capability before Welcome so the node switches to the
            // acknowledged path before its first log flush.
            out.push((connection_id, Message::IngestReady));
        }
        if hello.software_version.contains(REPLICA_FEATURE) {
            out.push((connection_id, Message::ReplicaReady));
        }
        out.push((
            connection_id,
            Message::Welcome(Welcome {
                protocol_version: PROTOCOL_VERSION,
                node_id: hello.node_id,
                epoch: hello.epoch,
                master_time: now,
                report_interval_ms: self.config.report_interval_ms,
                heartbeat_interval_ms: self.config.heartbeat_interval_ms,
            }),
        ));

        let ids: Vec<_> = assignments.into_iter().collect();
        let subscriptions = self.store.load_subscriptions(&ids).await?;
        for item in subscriptions {
            out.push((
                connection_id,
                Message::Assign(Assign {
                    subscription_id: item.id,
                    request_id: None,
                }),
            ));
            out.push((
                connection_id,
                Message::Snapshot(self.snapshot_for(&item, connection_id, None)),
            ));
            if self
                .sessions
                .get(&connection_id)
                .is_some_and(|session| session.lease_ready)
            {
                out.push((
                    connection_id,
                    Message::Lease(self.lease_for(&item, connection_id)),
                ));
            }
        }
        out.push((connection_id, Message::AssignmentsComplete));
        out.push((
            connection_id,
            self.policy_message(hello.node_id, hello.epoch).await?,
        ));
        Ok(out)
    }

    async fn on_replica_hello(
        &mut self,
        connection_id: ConnectionId,
        hello: sheed_replica::ReplicaHello,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(session) = self.sessions.get(&connection_id) else {
            return Ok(vec![(
                connection_id,
                protocol_error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
        };
        if !session.replica_ready {
            return Ok(vec![(
                connection_id,
                protocol_error(ErrorCode::UnexpectedMessage, "replica role not negotiated"),
            )]);
        }
        let generation = self.store.replica_generation().await?;
        if hello.resume_generation == generation && hello.resume_offset > 0 {
            let projection = self.store.replica_projection().await?;
            if projection.generation == generation {
                return self
                    .start_replica_snapshot_with(
                        connection_id,
                        projection,
                        now,
                        hello.resume_offset,
                    )
                    .await;
            }
        }
        if hello.have_generation == 0 || hello.have_generation > generation {
            return self.start_replica_snapshot(connection_id, now).await;
        }
        let update = self.store.replica_update(hello.have_generation).await?;
        let lease_until = now.saturating_add(REPLICA_LEASE_SECS);
        let upstream_url = self.config.public_url.clone();
        match update {
            ReplicaUpdate::Unchanged { generation } => {
                if let Some(session) = self.sessions.get_mut(&connection_id) {
                    session.replica_generation = generation;
                }
                Ok(vec![(
                    connection_id,
                    Message::ReplicaLease(sheed_replica::ReplicaLease {
                        generation,
                        lease_until,
                        upstream_url,
                        min_generation: generation,
                    }),
                )])
            }
            ReplicaUpdate::Snapshot(projection) => {
                self.start_replica_snapshot_with(connection_id, projection, now, 0)
                    .await
            }
            ReplicaUpdate::Delta(delta) => {
                if let Some(session) = self.sessions.get_mut(&connection_id) {
                    session.replica_generation = delta.generation;
                }
                Ok(vec![(
                    connection_id,
                    Message::ReplicaDelta(Box::new(sheed_replica::ReplicaDelta {
                        from_generation: delta.from_generation,
                        generation: delta.generation,
                        templates: Vec::new(),
                        pages: delta.pages,
                        packages: delta.packages,
                        deletes: delta.deletes,
                        lease_until,
                        upstream_url,
                        min_generation: delta.generation,
                    })),
                )])
            }
        }
    }

    async fn start_replica_snapshot(
        &mut self,
        connection_id: ConnectionId,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let projection = self.store.replica_projection().await?;
        self.start_replica_snapshot_with(connection_id, projection, now, 0)
            .await
    }

    async fn start_replica_snapshot_with(
        &mut self,
        connection_id: ConnectionId,
        projection: sheed_replica::ReplicaProjection,
        now: u64,
        resume_offset: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let generation = projection.generation;
        let payload = sheed_replica::encode_snapshot(&projection)
            .map_err(|_| ServiceError::Corrupt("encoding replica snapshot"))?;
        let sha256 = sheed_replica::sha256_hex(&payload);
        let resume_offset = if resume_offset as usize <= payload.len() {
            resume_offset
        } else {
            0
        };
        let lease_until = now.saturating_add(REPLICA_LEASE_SECS);
        let upstream_url = self.config.public_url.clone();
        let Some(session) = self.sessions.get_mut(&connection_id) else {
            return Ok(Vec::new());
        };
        session.replica_stream = Some(ReplicaStream {
            generation,
            payload: Arc::new(payload),
            upstream_url: upstream_url.clone(),
            lease_until,
            next_offset: resume_offset as usize,
        });
        let Some(stream) = session.replica_stream.as_ref() else {
            return Ok(Vec::new());
        };
        let manifest = sheed_replica::ReplicaManifest {
            generation,
            total_bytes: stream.payload.len() as u64,
            sha256,
            lease_until,
            upstream_url,
            min_generation: generation,
            resume_offset,
        };
        let mut out = vec![(connection_id, Message::ReplicaManifest(manifest))];
        out.extend(self.replica_next_chunk(connection_id));
        Ok(out)
    }

    fn on_replica_ack(
        &mut self,
        connection_id: ConnectionId,
        ack: sheed_replica::ReplicaAck,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(session) = self.sessions.get_mut(&connection_id) else {
            return Ok(vec![(
                connection_id,
                protocol_error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
        };
        let Some(stream) = &session.replica_stream else {
            return Ok(Vec::new());
        };
        if ack.generation != stream.generation || ack.next_offset != stream.next_offset as u64 {
            return Ok(vec![(
                connection_id,
                protocol_error(
                    ErrorCode::InvalidMessage,
                    "replica chunk acknowledgement mismatch",
                ),
            )]);
        }
        if ack.next_offset as usize >= stream.payload.len() {
            let generation = stream.generation;
            let upstream_url = stream.upstream_url.clone();
            let lease_until = stream
                .lease_until
                .max(now.saturating_add(REPLICA_LEASE_SECS));
            session.replica_generation = generation;
            session.replica_stream = None;
            return Ok(vec![(
                connection_id,
                Message::ReplicaLease(sheed_replica::ReplicaLease {
                    generation,
                    lease_until,
                    upstream_url,
                    min_generation: generation,
                }),
            )]);
        }
        Ok(self.replica_next_chunk(connection_id))
    }

    fn replica_next_chunk(&mut self, connection_id: ConnectionId) -> Vec<(ConnectionId, Message)> {
        let Some(session) = self.sessions.get_mut(&connection_id) else {
            return Vec::new();
        };
        let Some(stream) = &mut session.replica_stream else {
            return Vec::new();
        };
        if stream.next_offset >= stream.payload.len() {
            return Vec::new();
        }
        let end = (stream.next_offset + sheed_replica::MAX_CHUNK_BYTES).min(stream.payload.len());
        let data = stream.payload[stream.next_offset..end].to_vec();
        let chunk = sheed_replica::ReplicaChunk {
            generation: stream.generation,
            offset: stream.next_offset as u64,
            data,
        };
        stream.next_offset = end;
        vec![(connection_id, Message::ReplicaChunk(chunk))]
    }

    async fn on_report(
        &mut self,
        connection_id: ConnectionId,
        report: Report,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(vec![(
                connection_id,
                protocol_error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
        };
        if report.epoch != session.epoch {
            return Ok(vec![(
                connection_id,
                protocol_error(ErrorCode::StaleEpoch, "report epoch does not match session"),
            )]);
        }
        self.store.touch_node(session.node_id, now).await?;
        if report.entries.len() > MAX_REPORTS_PER_MESSAGE {
            return Ok(vec![(
                connection_id,
                protocol_error(ErrorCode::InvalidMessage, "too many report entries"),
            )]);
        }

        let mut pending: Vec<(ReportUpdate, u64)> = Vec::new();
        let mut affected = BTreeSet::new();
        let mut gapped = BTreeSet::new();
        let mut out = Vec::new();

        for entry in report.entries {
            if gapped.contains(&entry.subscription_id) {
                continue;
            }
            if !session.assignments.contains(&entry.subscription_id) {
                out.push((
                    connection_id,
                    protocol_error(
                        ErrorCode::UnknownSubscription,
                        format!("node is not assigned to {}", entry.subscription_id),
                    ),
                ));
                continue;
            }
            let acked = self
                .acks
                .get(&(connection_id, entry.subscription_id))
                .copied()
                .unwrap_or(0);
            if entry.seq <= acked {
                affected.insert(entry.subscription_id);
                continue;
            }
            if entry.seq != acked.saturating_add(1) {
                gapped.insert(entry.subscription_id);
                out.push((
                    connection_id,
                    Message::Resync(Resync {
                        subscription_id: entry.subscription_id,
                        epoch: session.epoch,
                        acked_report_seq: acked,
                    }),
                ));
                continue;
            }
            pending.push((
                ReportUpdate {
                    subscription_id: entry.subscription_id,
                    bytes: entry.bytes,
                },
                entry.seq,
            ));
        }

        if !pending.is_empty() {
            let updates: Vec<ReportUpdate> = pending.iter().map(|(update, _)| *update).collect();
            let results = self.store.apply_reports(&updates, now).await?;
            for (result, (_, seq)) in results.into_iter().zip(pending) {
                match result {
                    ReportApply::Applied(applied) => {
                        self.acks
                            .insert((connection_id, applied.subscription_id), seq);
                        affected.insert(applied.subscription_id);
                    }
                    ReportApply::UnknownSubscription(subscription_id) => {
                        out.push((
                            connection_id,
                            protocol_error(
                                ErrorCode::UnknownSubscription,
                                format!("unknown subscription {subscription_id}"),
                            ),
                        ));
                    }
                }
            }
        }

        for subscription_id in affected {
            out.extend(self.snapshots_for(subscription_id, None).await?);
        }
        Ok(out)
    }

    async fn on_node_log(
        &mut self,
        connection_id: ConnectionId,
        batch: sheed_control::NodeLogBatch,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(vec![(
                connection_id,
                protocol_error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
        };
        let entries = node_log_journal_entries(session.node_id, &batch.entries, now);
        let payload = serde_json::to_vec(&entries)
            .map_err(|_| ServiceError::Corrupt("encoding node log batch"))?;
        let input = NodeIngestInput {
            node_id: session.node_id.to_string(),
            boot_id: String::new(),
            first_seq: 0,
            last_seq: 0,
            kind: "log".to_owned(),
            payload,
            records: batch.entries.len(),
            received_at: now,
        };
        let _ = self
            .store
            .enqueue_node_ingest(input, node_ingest_max_rows())
            .await;
        Ok(Vec::new())
    }

    async fn on_node_ingest(
        &mut self,
        connection_id: ConnectionId,
        batch: NodeIngestBatch,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(vec![(
                connection_id,
                protocol_error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
        };
        if session.node_id != batch.node_id {
            return Ok(vec![(
                connection_id,
                protocol_error(ErrorCode::Unauthorized, "node id does not match session"),
            )]);
        }
        let entries = node_log_journal_entries(session.node_id, &batch.entries, now);
        let payload = serde_json::to_vec(&entries)
            .map_err(|_| ServiceError::Corrupt("encoding node ingest batch"))?;
        let input = NodeIngestInput {
            node_id: session.node_id.to_string(),
            boot_id: batch.boot_id.clone(),
            first_seq: batch.first_seq,
            last_seq: batch.last_seq,
            kind: "log".to_owned(),
            payload,
            records: batch.entries.len(),
            received_at: now,
        };
        let ack = match self
            .store
            .enqueue_node_ingest(input, node_ingest_max_rows())
            .await
        {
            Ok(_) => NodeLogAck {
                node_id: session.node_id,
                boot_id: batch.boot_id,
                through_seq: batch.last_seq,
                accepted: true,
                retry_after_ms: 0,
            },
            Err(StoreError::Backpressure(_)) => NodeLogAck {
                node_id: session.node_id,
                boot_id: batch.boot_id,
                through_seq: batch.first_seq.saturating_sub(1),
                accepted: false,
                retry_after_ms: 1_000,
            },
            Err(error) => return Err(error.into()),
        };
        Ok(vec![(connection_id, Message::NodeLogAck(ack))])
    }

    async fn on_heartbeat(
        &mut self,
        connection_id: ConnectionId,
        heartbeat: sheed_control::Heartbeat,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(session) = self.sessions.get(&connection_id) else {
            return Ok(vec![(
                connection_id,
                protocol_error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
        };
        if heartbeat.epoch != session.epoch {
            return Ok(vec![(
                connection_id,
                protocol_error(
                    ErrorCode::StaleEpoch,
                    "heartbeat epoch does not match session",
                ),
            )]);
        }
        self.store.touch_node(session.node_id, now).await?;
        Ok(vec![(
            connection_id,
            Message::HeartbeatAck(HeartbeatAck {
                nonce: heartbeat.nonce,
                master_time: now,
            }),
        )])
    }

    #[allow(clippy::too_many_arguments)]
    async fn audit(
        &self,
        source: &str,
        level: &str,
        message: &str,
        source_id: Option<String>,
        auth_method: Option<&str>,
        request_id: Option<&str>,
        status: &str,
        context: serde_json::Value,
        now: u64,
    ) {
        let mut entry = JournalAppend::new(source, level, message, now);
        entry.source_id = source_id;
        entry.auth_method = auth_method.map(str::to_owned);
        entry.request_id = request_id.map(str::to_owned);
        entry.status = Some(status.to_owned());
        entry.context = Some(context);
        let _ = self.store.append_journal(entry).await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn audit_attributed(
        &self,
        source: &str,
        level: &str,
        message: &str,
        source_id: Option<String>,
        request_id: Option<&str>,
        status: &str,
        context: serde_json::Value,
        attribution: &RequestContext,
        now: u64,
    ) {
        let mut entry = JournalAppend::new(source, level, message, now);
        entry.source_id = source_id;
        entry.actor = attribution.actor.clone();
        entry.request_id = request_id
            .map(str::to_owned)
            .or_else(|| attribution.request_id.clone());
        entry.actor_ip = attribution.actor_ip.clone();
        entry.user_agent = attribution.user_agent.clone();
        entry.client_type = attribution.client_type.clone();
        entry.client_version = attribution.client_version.clone();
        entry.status = Some(status.to_owned());
        entry.context = Some(context);
        let _ = self.store.append_journal(entry).await;
    }

    async fn snapshots_for(
        &self,
        subscription_id: SubscriptionId,
        request_id: Option<&str>,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(item) = self.store.load_subscription(subscription_id).await? else {
            return Ok(Vec::new());
        };
        self.snapshots_for_item(&item, request_id).await
    }

    async fn snapshots_for_item(
        &self,
        item: &PersistedSubscription,
        request_id: Option<&str>,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let mut out = Vec::new();
        for node_id in self.store.nodes_for(item.id).await? {
            let Some(connection_id) = self.node_connections.get(&node_id).copied() else {
                continue;
            };
            if self.sessions.contains_key(&connection_id) {
                if let Some(request_id) = request_id {
                    let attribution = self
                        .store
                        .request_context(request_id)
                        .await?
                        .unwrap_or_default();
                    self.audit_attributed(
                        "system",
                        "info",
                        "Snapshot dispatch",
                        Some(node_id.to_string()),
                        Some(request_id),
                        "success",
                        serde_json::json!({
                            "kind": "snapshot",
                            "node_id": node_id.to_string(),
                            "subscription_id": item.id,
                            "request_id": request_id,
                            "control_version": item.control_version,
                        }),
                        &attribution,
                        self.last_now,
                    )
                    .await;
                }
                out.push((
                    connection_id,
                    Message::Snapshot(self.snapshot_for(item, connection_id, request_id)),
                ));
                if self
                    .sessions
                    .get(&connection_id)
                    .is_some_and(|session| session.lease_ready)
                {
                    out.push((
                        connection_id,
                        Message::Lease(self.lease_for(item, connection_id)),
                    ));
                }
                let epoch = self
                    .sessions
                    .get(&connection_id)
                    .map(|session| session.epoch)
                    .unwrap_or_default();
                out.push((connection_id, self.policy_message(node_id, epoch).await?));
            }
        }
        Ok(out)
    }

    fn snapshot_for(
        &self,
        item: &PersistedSubscription,
        connection_id: ConnectionId,
        request_id: Option<&str>,
    ) -> Snapshot {
        let session = self
            .sessions
            .get(&connection_id)
            .expect("snapshot for a registered session");
        let enabled = item.subscription.active().is_some();
        Snapshot {
            subscription_id: item.id,
            epoch: session.epoch,
            version: u64::try_from(item.control_version).unwrap_or(0),
            remaining_bytes: if enabled {
                item.subscription.estimated_remaining_bytes()
            } else {
                0
            },
            acked_report_seq: self
                .acks
                .get(&(connection_id, item.id))
                .copied()
                .unwrap_or(0),
            enabled,
            request_id: request_id.map(str::to_owned),
        }
    }

    fn lease_for(&self, item: &PersistedSubscription, connection_id: ConnectionId) -> Lease {
        let session = self
            .sessions
            .get(&connection_id)
            .expect("lease for a registered session");
        let now = self.last_now;
        let active_until = match item.subscription.active() {
            Some(active) => {
                let mut until = u64::MAX;
                if !active.queued() {
                    if active.expires_at() <= now {
                        until = now;
                    } else {
                        until = until.min(active.expires_at());
                    }
                }
                if let Some(schedule) = active.terms().schedule {
                    if !schedule.is_open(now) {
                        until = now;
                    } else if let Some(next) = schedule.next_transition(now) {
                        until = until.min(next);
                    }
                }
                until
            }
            None => 0,
        };
        Lease {
            node_id: session.node_id,
            subscription_id: item.id,
            version: u64::try_from(item.control_version).unwrap_or(0),
            active_until,
        }
    }

    async fn policy_message(
        &self,
        node_id: NodeId,
        epoch: SessionEpoch,
    ) -> Result<Message, ServiceError> {
        let inbound_records = self.store.inbounds_for_node(node_id).await?;
        let outbound_records = self.store.outbounds_for_node(node_id).await?;
        let generation = inbound_records
            .iter()
            .map(|inbound| inbound.generation)
            .chain(outbound_records.iter().map(|outbound| outbound.generation))
            .max()
            .unwrap_or(0);
        let inbounds: Vec<InboundSpec> = inbound_records
            .into_iter()
            .map(|inbound| InboundSpec {
                id: inbound.id,
                name: inbound.name,
                protocol: inbound.protocol,
                enabled: inbound.enabled,
                settings: inbound.settings.to_string(),
                users: inbound
                    .users
                    .into_iter()
                    .map(|user| InboundUser {
                        subscription_id: user.subscription_id,
                        enabled: user.enabled,
                        credentials: user.credentials.to_string(),
                    })
                    .collect(),
            })
            .collect();
        let outbound_ids: BTreeSet<String> = outbound_records
            .iter()
            .map(|outbound| outbound.id.clone())
            .collect();
        let outbounds = outbound_records
            .into_iter()
            .map(|outbound| OutboundSpec {
                id: outbound.id,
                name: outbound.name,
                protocol: outbound.protocol,
                enabled: outbound.enabled,
                settings: outbound.settings.to_string(),
            })
            .collect();
        let mut by_subscription: BTreeMap<u64, Vec<sheed_store::NodeRoute>> = BTreeMap::new();
        for route in self.store.routes_for_node(node_id).await? {
            by_subscription
                .entry(route.subscription_id)
                .or_default()
                .push(route);
        }
        let assigned_marks = self.store.assigned_marks_for_node(node_id).await?;
        let ids = assigned_marks
            .iter()
            .map(|assigned| assigned.subscription_id)
            .collect::<Vec<_>>();
        // Billing is the source of truth for quota exhaustion now that group
        // marks are shared and no longer identify a package.
        let persisted = self.store.load_subscriptions(&ids).await?;
        let by_id: BTreeMap<u64, &PersistedSubscription> =
            persisted.iter().map(|item| (item.id, item)).collect();
        // Direct quota packages have no catalog outbound binding; when one is
        // active it must top up every route instead of being ignored by the
        // route's older package binding.
        let bound_quota_ids = self.store.quota_ids_for_subscriptions(&ids).await?;
        let remaining = persisted
            .iter()
            .map(|item| (item.id, item.subscription.estimated_remaining_bytes()))
            .collect::<BTreeMap<_, _>>();
        let mut routes = Vec::new();
        for assigned in assigned_marks {
            let entries = by_subscription
                .remove(&assigned.subscription_id)
                .unwrap_or_default();
            let exhausted = remaining
                .get(&assigned.subscription_id)
                .copied()
                .unwrap_or(0)
                == 0;
            let active_quota_id = by_id
                .get(&assigned.subscription_id)
                .and_then(|item| item.subscription.active())
                .map(|quota| quota.id());
            let active_is_bound = active_quota_id.is_some_and(|quota_id| {
                bound_quota_ids
                    .get(&assigned.subscription_id)
                    .is_some_and(|ids| ids.contains(&quota_id))
            });
            let active_is_generic = active_quota_id.is_some() && !active_is_bound;
            if !entries.iter().any(|route| route.inbound_id.is_none()) {
                routes.push(PolicyRoute {
                    subscription_id: assigned.subscription_id,
                    fwmark: assigned.fwmark,
                    inbound_id: None,
                    outbound_id: "blackhole".into(),
                    blackhole: true,
                });
            }
            routes.extend(entries.into_iter().map(|route| {
                // A route stays up when any package that allows its outbound
                // still has quota. Access-only packages count as open.
                let quota_exhausted = !active_is_generic
                    && !route.quota_ids.is_empty()
                    && route.quota_ids.iter().all(|quota_id| {
                        quota_id.is_some_and(|quota_id| {
                            by_id
                                .get(&route.subscription_id)
                                .and_then(|item| item.subscription.quota_remaining_bytes(quota_id))
                                .is_some_and(|remaining| remaining == 0)
                        })
                    });
                PolicyRoute {
                    subscription_id: route.subscription_id,
                    fwmark: route.fwmark,
                    inbound_id: route.inbound_id,
                    blackhole: exhausted
                        || quota_exhausted
                        || !route.outbound_enabled
                        || !outbound_ids.contains(&route.outbound_id),
                    outbound_id: route.outbound_id,
                }
            }));
        }
        // Expand subscription-wide routes per inbound so the node can pick the
        // egress group mark for each inbound without a default fallback.
        let mut inbound_ids_by_sub: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        for inbound in &inbounds {
            for user in inbound.users.iter().filter(|user| user.enabled) {
                let entry = inbound_ids_by_sub.entry(user.subscription_id).or_default();
                if !entry.contains(&inbound.id) {
                    entry.push(inbound.id.clone());
                }
            }
        }
        let mut expanded = Vec::with_capacity(routes.len());
        for route in routes.drain(..) {
            if route.inbound_id.is_some() {
                expanded.push(route);
                continue;
            }
            let mut emitted = false;
            if let Some(inbound_ids) = inbound_ids_by_sub.get(&route.subscription_id) {
                for inbound_id in inbound_ids {
                    let mut route = route.clone();
                    route.inbound_id = Some(inbound_id.clone());
                    expanded.push(route);
                    emitted = true;
                }
            }
            if !emitted {
                expanded.push(route);
            }
        }
        let routes = expanded;
        // One shared listener per (inbound, outbound) egress group. The panel
        // allocates stable ports and tunnel subnets so links and listeners
        // agree across reconnects.
        let mut group_inputs: BTreeMap<(String, String), ListenerGroupInput> = BTreeMap::new();
        for inbound in &inbounds {
            if !inbound.enabled {
                continue;
            }
            let Some(base_port) = listener_base_port(inbound) else {
                continue;
            };
            let base_address = listener_base_address(inbound);
            for user in inbound.users.iter().filter(|user| user.enabled) {
                let route = routes
                    .iter()
                    .find(|route| {
                        route.subscription_id == user.subscription_id
                            && route.inbound_id.as_deref() == Some(inbound.id.as_str())
                    })
                    .or_else(|| {
                        routes.iter().find(|route| {
                            route.subscription_id == user.subscription_id
                                && route.inbound_id.is_none()
                        })
                    });
                let Some(route) = route else {
                    continue;
                };
                if route.blackhole {
                    continue;
                }
                group_inputs
                    .entry((inbound.id.clone(), route.outbound_id.clone()))
                    .or_insert_with(|| ListenerGroupInput {
                        inbound_id: inbound.id.clone(),
                        outbound_id: route.outbound_id.clone(),
                        base_port,
                        base_address: base_address.clone(),
                    });
            }
        }
        let groups = self
            .store
            .ensure_listener_groups(
                node_id,
                &group_inputs.into_values().collect::<Vec<_>>(),
                self.now(),
            )
            .await?
            .into_iter()
            .map(|group| {
                let marked = inbounds.iter().any(|inbound| {
                    inbound.id == group.inbound_id
                        && matches!(
                            inbound.protocol.as_str(),
                            "wireguard"
                                | "openvpn"
                                | "shadowsocks"
                                | "socks"
                                | "http"
                                | "mixed"
                                | "trojan"
                        )
                });
                ListenerGroup {
                    fwmark: if marked { group_fwmark(group.port) } else { 0 },
                    inbound_id: group.inbound_id,
                    outbound_id: group.outbound_id,
                    port: group.port,
                    address: group.address,
                }
            })
            .collect();
        let policy = NodePolicy {
            node_id,
            epoch,
            generation,
            inbounds,
            outbounds,
            routes,
            groups,
        };
        self.live.expect_policy(
            node_id,
            policy.generation,
            sheed_control::policy_checksum(&policy),
        );
        Ok(Message::Policy(Box::new(policy)))
    }

    async fn on_assignments_changed(
        &mut self,
        node_id: NodeId,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(connection_id) = self.node_connections.get(&node_id).copied() else {
            return Ok(Vec::new());
        };
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(Vec::new());
        };

        let latest: BTreeSet<SubscriptionId> = self
            .store
            .assignments_for(node_id)
            .await?
            .into_iter()
            .collect();
        let added: Vec<_> = latest.difference(&session.assignments).copied().collect();
        let removed: Vec<_> = session.assignments.difference(&latest).copied().collect();

        if added.is_empty() && removed.is_empty() {
            return Ok(Vec::new());
        }

        let mut changed = added.clone();
        changed.extend(removed.iter().copied());
        let requests = self
            .store
            .latest_assignment_requests(node_id, &changed)
            .await?;

        self.audit(
            "system",
            "info",
            "Node assignments changed",
            Some(node_id.to_string()),
            None,
            None,
            "success",
            serde_json::json!({
                "added": added,
                "removed": removed,
                "total": latest.len(),
            }),
            self.last_now,
        )
        .await;

        let mut out = Vec::new();
        if !added.is_empty() {
            let subscriptions = self.store.load_subscriptions(&added).await?;
            for item in subscriptions {
                let request_id = requests.get(&item.id).cloned().flatten();
                let attribution = match request_id.as_deref() {
                    Some(id) => self.store.request_context(id).await?.unwrap_or_default(),
                    None => RequestContext::default(),
                };
                self.audit_attributed(
                    "system",
                    "info",
                    "Control dispatch",
                    Some(node_id.to_string()),
                    request_id.as_deref(),
                    "success",
                    serde_json::json!({
                        "kind": "assign",
                        "node_id": node_id.to_string(),
                        "subscription_id": item.id,
                        "request_id": request_id,
                    }),
                    &attribution,
                    self.last_now,
                )
                .await;
                out.push((
                    connection_id,
                    Message::Assign(Assign {
                        subscription_id: item.id,
                        request_id: request_id.clone(),
                    }),
                ));
                out.push((
                    connection_id,
                    Message::Snapshot(self.snapshot_for(
                        &item,
                        connection_id,
                        request_id.as_deref(),
                    )),
                ));
                if self
                    .sessions
                    .get(&connection_id)
                    .is_some_and(|session| session.lease_ready)
                {
                    out.push((
                        connection_id,
                        Message::Lease(self.lease_for(&item, connection_id)),
                    ));
                }
            }
        }
        for subscription_id in removed {
            let request_id = requests.get(&subscription_id).cloned().flatten();
            let attribution = match request_id.as_deref() {
                Some(id) => self.store.request_context(id).await?.unwrap_or_default(),
                None => RequestContext::default(),
            };
            self.audit_attributed(
                "system",
                "info",
                "Control dispatch",
                Some(node_id.to_string()),
                request_id.as_deref(),
                "success",
                serde_json::json!({
                    "kind": "unassign",
                    "node_id": node_id.to_string(),
                    "subscription_id": subscription_id,
                    "request_id": request_id,
                }),
                &attribution,
                self.last_now,
            )
            .await;
            self.acks.remove(&(connection_id, subscription_id));
            out.push((
                connection_id,
                Message::Unassign(Unassign {
                    subscription_id,
                    reason: UnassignReason::Other,
                    request_id,
                }),
            ));
        }
        if let Some(session) = self.sessions.get_mut(&connection_id) {
            session.assignments = latest;
        }
        Ok(out)
    }

    /// Replay the full assignment and snapshot set to one connected node.
    ///
    /// Unlike [`on_assignments_changed`], this does not diff against the
    /// session's known set for additions; it resends every current assignment
    /// so a node that missed a notification can recover.
    async fn on_node_sync(
        &mut self,
        node_id: NodeId,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(connection_id) = self.node_connections.get(&node_id).copied() else {
            return Ok(Vec::new());
        };
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(Vec::new());
        };

        let latest: BTreeSet<SubscriptionId> = self
            .store
            .assignments_for(node_id)
            .await?
            .into_iter()
            .collect();
        let ids: Vec<u64> = latest.iter().copied().collect();
        let subscriptions = self.store.load_subscriptions(&ids).await?;
        let request_id = self.store.latest_control_request(node_id, "sync").await?;
        let attribution = match request_id.as_deref() {
            Some(id) => self.store.request_context(id).await?.unwrap_or_default(),
            None => RequestContext::default(),
        };
        self.audit_attributed(
            "system",
            "info",
            "Node sync replayed",
            Some(node_id.to_string()),
            request_id.as_deref(),
            "success",
            serde_json::json!({
                "assignments": latest.len(),
                "node_id": node_id.to_string(),
                "request_id": request_id,
            }),
            &attribution,
            self.last_now,
        )
        .await;
        let mut out = Vec::new();
        for item in subscriptions {
            out.push((
                connection_id,
                Message::Assign(Assign {
                    subscription_id: item.id,
                    request_id: request_id.clone(),
                }),
            ));
            out.push((
                connection_id,
                Message::Snapshot(self.snapshot_for(&item, connection_id, request_id.as_deref())),
            ));
            if self
                .sessions
                .get(&connection_id)
                .is_some_and(|session| session.lease_ready)
            {
                out.push((
                    connection_id,
                    Message::Lease(self.lease_for(&item, connection_id)),
                ));
            }
        }
        for subscription_id in session.assignments.difference(&latest).copied() {
            self.acks.remove(&(connection_id, subscription_id));
            out.push((
                connection_id,
                Message::Unassign(Unassign {
                    subscription_id,
                    reason: UnassignReason::Other,
                    request_id: request_id.clone(),
                }),
            ));
        }
        if let Some(session) = self.sessions.get_mut(&connection_id) {
            session.assignments = latest;
        }
        out.push((
            connection_id,
            self.policy_message(node_id, session.epoch).await?,
        ));
        Ok(out)
    }
}

/// First port to try for a shared listener group.
fn listener_base_port(inbound: &InboundSpec) -> Option<u16> {
    let settings: serde_json::Value = serde_json::from_str(&inbound.settings).ok()?;
    // Only protocols whose node renderer understands groups are enabled here.
    let port = match inbound.protocol.as_str() {
        "wireguard" => settings.get("interface")?.get("listen_port")?.as_u64()?,
        "openvpn" => settings.get("port")?.as_u64()?,
        "hysteria2" => settings.get("port")?.as_u64()?,
        "shadowsocks" => settings.get("port")?.as_u64()?,
        "trojan" => settings.get("port")?.as_u64()?,
        "socks" | "http" | "mixed" => settings.get("port")?.as_u64()?,
        _ => return None,
    };
    u16::try_from(port).ok()
}

/// Kernel mark for a process-global egress group (Shadowsocks).
fn group_fwmark(port: u16) -> u64 {
    10_000_000 + u64::from(port)
}

/// Tunnel subnet template for a shared listener group.
fn listener_base_address(inbound: &InboundSpec) -> Option<String> {
    let settings: serde_json::Value = serde_json::from_str(&inbound.settings).ok()?;
    match inbound.protocol.as_str() {
        "wireguard" => settings
            .get("interface")?
            .get("address")?
            .as_str()
            .map(str::to_owned),
        "openvpn" => settings
            .get("server")?
            .as_str()
            .and_then(openvpn_base_address),
        _ => None,
    }
}

/// Turn an OpenVPN `server` line (`10.8.0.0 255.255.255.0`) into a /24 base.
fn openvpn_base_address(server: &str) -> Option<String> {
    let network = server.split_whitespace().next()?;
    let ip: std::net::Ipv4Addr = network.parse().ok()?;
    let octets = ip.octets();
    Some(format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]))
}

pub use api::{ApiState, router as api_router, serve_api};
pub use server::{
    DEFAULT_CONTROL_ADDR, DEFAULT_DRAIN_TIMEOUT, DEFAULT_HTTP_ADDR, DRAIN_JITTER_MS,
    LifecycleState, ServerError, ServerHandle, serve_connection, serve_connection_with_peer,
    serve_health, serve_listener_with_shutdown, serve_tcp_insecure,
    serve_tcp_insecure_with_shutdown, serve_tls_with_shutdown, shutdown_signal,
};

#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("billing error: {0}")]
    Billing(#[from] BillingError),
    #[error("unknown subscription {0}")]
    UnknownSubscription(u64),
    #[error("corrupt service state: {0}")]
    Corrupt(&'static str),
}

/// Resolve the node CA signing key, allowing a secret kept outside the
/// world-readable instance directory.
pub fn node_ca_key_path(certs_dir: &std::path::Path) -> std::path::PathBuf {
    std::env::var_os("SHEED_NODE_CA_KEY")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| certs_dir.join("ca.key"))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn protocol_error(code: ErrorCode, detail: impl Into<String>) -> Message {
    Message::Error(ErrorMessage {
        code,
        detail: detail.into(),
    })
}

fn node_log_journal_entries(
    node_id: NodeId,
    entries: &[sheed_control::NodeLogEntry],
    now: u64,
) -> Vec<JournalAppend> {
    entries
        .iter()
        .map(|entry| {
            let level = match entry.level.as_str() {
                "debug" | "warn" | "error" => entry.level.clone(),
                _ => "info".to_owned(),
            };
            let context = entry.context.as_ref().map(|raw| {
                serde_json::from_str::<serde_json::Value>(raw)
                    .unwrap_or_else(|_| serde_json::Value::String(raw.clone()))
            });
            let mut journal = JournalAppend::new("node", level, entry.message.clone(), now);
            journal.source_id = Some(node_id.to_string());
            journal.context = context;
            journal.status = Some("info".into());
            journal
        })
        .collect()
}

fn message_kind(message: &Message) -> &'static str {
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
