//! Master-side control hub.
//!
//! The hub owns the authoritative [`Subscription`] ledgers. A transport server
//! maps sockets to [`ConnectionId`]s, calls [`MasterHub::handle`] for decoded
//! messages, and writes the returned `(connection, message)` pairs. A timer
//! calls [`MasterHub::tick`] at [`MasterHub::next_deadline`] (and periodically)
//! so window/validity transitions are broadcast as fresh snapshots.
//!
//! This milestone deliberately keeps the registry in memory. Persistence is a
//! separate layer; the protocol and snapshot/ack rules are already shaped for
//! it.

use std::collections::{BTreeMap, BTreeSet};

use sheed_billing::{BillingError, ChargeReport, Quota, Subscription};

use crate::node::{
    DEFAULT_HEARTBEAT_INTERVAL_MS, DEFAULT_REPORT_INTERVAL_MS, MAX_HEARTBEAT_INTERVAL_MS,
    MAX_REPORT_INTERVAL_MS, MIN_HEARTBEAT_INTERVAL_MS, MIN_REPORT_INTERVAL_MS,
};
use crate::protocol::{
    Assign, ConnectionId, ErrorCode, ErrorMessage, Heartbeat, HeartbeatAck, Hello,
    MAX_REPORTS_PER_MESSAGE, MAX_STRING_BYTES, Message, NodeId, PROTOCOL_VERSION, Report, Resync,
    SessionEpoch, Snapshot, SubscriptionId, Unassign, UnassignReason, Welcome,
};

#[derive(Debug, Clone)]
pub struct MasterConfig {
    pub protocol_version: u16,
    pub report_interval_ms: u32,
    pub heartbeat_interval_ms: u32,
    pub max_subscriptions_per_node: usize,
    /// Reject `Hello` unless the TLS peer certificate and per-node token
    /// match the Postgres node record. Tests may disable this explicitly.
    pub require_node_auth: bool,
    /// Public panel URL replicated nodes use for config links.
    pub public_url: String,
}

impl Default for MasterConfig {
    fn default() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            report_interval_ms: DEFAULT_REPORT_INTERVAL_MS,
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            max_subscriptions_per_node: 100_000,
            require_node_auth: true,
            public_url: String::new(),
        }
    }
}

impl MasterConfig {
    fn validate(&self) -> Result<(), MasterError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(MasterError::InvalidConfig(
                "protocol_version must match PROTOCOL_VERSION",
            ));
        }
        if !(MIN_REPORT_INTERVAL_MS..=MAX_REPORT_INTERVAL_MS).contains(&self.report_interval_ms) {
            return Err(MasterError::InvalidConfig("report interval out of range"));
        }
        if !(MIN_HEARTBEAT_INTERVAL_MS..=MAX_HEARTBEAT_INTERVAL_MS)
            .contains(&self.heartbeat_interval_ms)
        {
            return Err(MasterError::InvalidConfig(
                "heartbeat interval out of range",
            ));
        }
        if self.max_subscriptions_per_node == 0 {
            return Err(MasterError::InvalidConfig(
                "max_subscriptions_per_node must be positive",
            ));
        }
        Ok(())
    }
}

/// Result of applying one usage report to the ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportOutcome {
    Applied { acked: u64, report: ChargeReport },
    Duplicate { acked: u64 },
}

/// In-memory authoritative state.
#[derive(Debug, Default)]
pub struct Registry {
    subscriptions: BTreeMap<SubscriptionId, Subscription>,
    versions: BTreeMap<SubscriptionId, u64>,
    assignments: BTreeMap<SubscriptionId, BTreeSet<NodeId>>,
    acks: BTreeMap<(NodeId, SubscriptionId), u64>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(
        &mut self,
        subscription_id: SubscriptionId,
        subscription: Subscription,
    ) -> Result<(), MasterError> {
        if self.subscriptions.contains_key(&subscription_id) {
            return Err(MasterError::DuplicateSubscription(subscription_id));
        }
        if subscription.id() != subscription_id {
            return Err(MasterError::SubscriptionIdMismatch {
                expected: subscription_id,
                got: subscription.id(),
            });
        }
        self.subscriptions.insert(subscription_id, subscription);
        self.versions.insert(subscription_id, 1);
        Ok(())
    }

    /// Replace or insert a subscription with a known control version. Used by
    /// the persistence layer when loading the master.
    pub fn insert_with_version(
        &mut self,
        subscription_id: SubscriptionId,
        subscription: Subscription,
        version: u64,
    ) -> Result<(), MasterError> {
        if subscription.id() != subscription_id {
            return Err(MasterError::SubscriptionIdMismatch {
                expected: subscription_id,
                got: subscription.id(),
            });
        }
        if version == 0 {
            return Err(MasterError::InvalidSnapshotVersion(version));
        }
        self.subscriptions.insert(subscription_id, subscription);
        self.versions.insert(subscription_id, version);
        Ok(())
    }

    pub fn contains(&self, subscription_id: SubscriptionId) -> bool {
        self.subscriptions.contains_key(&subscription_id)
    }

    pub fn subscription(&self, subscription_id: SubscriptionId) -> Option<&Subscription> {
        self.subscriptions.get(&subscription_id)
    }

    pub fn version(&self, subscription_id: SubscriptionId) -> Option<u64> {
        self.versions.get(&subscription_id).copied()
    }

    pub fn assign(&mut self, node_id: NodeId, subscription_id: SubscriptionId) -> bool {
        let inserted = self
            .assignments
            .entry(subscription_id)
            .or_default()
            .insert(node_id);
        self.acks.entry((node_id, subscription_id)).or_insert(0);
        inserted
    }

    pub fn unassign(&mut self, node_id: NodeId, subscription_id: SubscriptionId) -> bool {
        self.acks.remove(&(node_id, subscription_id));
        self.assignments
            .get_mut(&subscription_id)
            .is_some_and(|nodes| nodes.remove(&node_id))
    }

    pub fn is_assigned(&self, node_id: NodeId, subscription_id: SubscriptionId) -> bool {
        self.assignments
            .get(&subscription_id)
            .is_some_and(|nodes| nodes.contains(&node_id))
    }

    pub fn assigned_to(&self, node_id: NodeId) -> Vec<SubscriptionId> {
        self.assignments
            .iter()
            .filter(|(_, nodes)| nodes.contains(&node_id))
            .map(|(subscription_id, _)| *subscription_id)
            .collect()
    }

    pub fn nodes_for(&self, subscription_id: SubscriptionId) -> Vec<NodeId> {
        self.assignments
            .get(&subscription_id)
            .map(|nodes| nodes.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn acked(&self, node_id: NodeId, subscription_id: SubscriptionId) -> u64 {
        self.acks
            .get(&(node_id, subscription_id))
            .copied()
            .unwrap_or(0)
    }

    pub fn reset_node_acks(&mut self, node_id: NodeId) {
        self.acks.retain(|(node, _), _| *node != node_id);
    }

    pub fn remove_node_state(&mut self, node_id: NodeId) {
        self.acks.retain(|(node, _), _| *node != node_id);
    }

    pub fn activate(
        &mut self,
        subscription_id: SubscriptionId,
        quota: Quota,
        now: u64,
    ) -> Result<u64, MasterError> {
        {
            let subscription = self
                .subscriptions
                .get_mut(&subscription_id)
                .ok_or(MasterError::UnknownSubscription(subscription_id))?;
            subscription.activate(quota, now)?;
        }
        Ok(self.bump_version(subscription_id))
    }

    pub fn credit(
        &mut self,
        subscription_id: SubscriptionId,
        centi: u64,
        now: u64,
    ) -> Result<u64, MasterError> {
        {
            let subscription = self
                .subscriptions
                .get_mut(&subscription_id)
                .ok_or(MasterError::UnknownSubscription(subscription_id))?;
            subscription.credit(centi, now)?;
        }
        Ok(self.bump_version(subscription_id))
    }

    pub fn burn(
        &mut self,
        subscription_id: SubscriptionId,
        quota_id: u64,
        now: u64,
    ) -> Result<bool, MasterError> {
        let burned = {
            let subscription = self
                .subscriptions
                .get_mut(&subscription_id)
                .ok_or(MasterError::UnknownSubscription(subscription_id))?;
            subscription.burn(quota_id, now)?
        };
        if burned {
            self.bump_version(subscription_id);
        }
        Ok(burned)
    }

    pub fn set_active_devices(
        &mut self,
        subscription_id: SubscriptionId,
        devices: u32,
        now: u64,
    ) -> Result<(), MasterError> {
        {
            let subscription = self
                .subscriptions
                .get_mut(&subscription_id)
                .ok_or(MasterError::UnknownSubscription(subscription_id))?;
            subscription.set_active_devices(devices, now)?;
        }
        self.bump_version(subscription_id);
        Ok(())
    }

    /// Advance one subscription to `now` without charging bytes. Returns
    /// whether the externally visible state (active quota, remaining bytes,
    /// balance) changed and therefore needs a new snapshot.
    pub fn refresh(
        &mut self,
        subscription_id: SubscriptionId,
        now: u64,
    ) -> Result<bool, MasterError> {
        let changed = {
            let subscription = self
                .subscriptions
                .get_mut(&subscription_id)
                .ok_or(MasterError::UnknownSubscription(subscription_id))?;
            let before = fingerprint(subscription);
            subscription.advance(now, 0)?;
            before != fingerprint(subscription)
        };
        if changed {
            self.bump_version(subscription_id);
        }
        Ok(changed)
    }

    /// Advance subscriptions whose next event is due at `now`, returning the
    /// ones whose visible state changed. Subscriptions with no due event are
    /// left untouched; this keeps a one-second master tick cheap.
    pub fn tick(&mut self, now: u64) -> Vec<SubscriptionId> {
        let ids: Vec<_> = self.subscriptions.keys().copied().collect();
        let mut changed = Vec::new();
        for subscription_id in ids {
            let due = self.subscriptions.get(&subscription_id).is_some_and(|sub| {
                sub.next_event(sub.last_event_at())
                    .is_some_and(|event| event <= now)
            });
            if due && self.refresh(subscription_id, now).unwrap_or(false) {
                changed.push(subscription_id);
            }
        }
        changed
    }

    /// Earliest time at which some subscription's visible state can change.
    pub fn next_deadline(&self, now: u64) -> Option<u64> {
        self.subscriptions
            .values()
            .filter_map(|subscription| subscription.next_event(now))
            .min()
    }

    /// Apply one report entry. Sequence enforcement is per
    /// `(node_id, subscription_id)` within the current session epoch.
    pub fn apply_report(
        &mut self,
        node_id: NodeId,
        subscription_id: SubscriptionId,
        seq: u64,
        bytes: u64,
        now: u64,
    ) -> Result<ReportOutcome, MasterError> {
        if !self.subscriptions.contains_key(&subscription_id) {
            return Err(MasterError::UnknownSubscription(subscription_id));
        }
        if !self.is_assigned(node_id, subscription_id) {
            return Err(MasterError::NotAssigned {
                node: node_id,
                subscription_id,
            });
        }
        let acked = self.acked(node_id, subscription_id);
        if seq <= acked {
            return Ok(ReportOutcome::Duplicate { acked });
        }
        let expected = acked.saturating_add(1);
        if seq != expected {
            return Err(MasterError::SequenceGap {
                subscription_id,
                expected,
                got: seq,
            });
        }
        let report = {
            let subscription = self
                .subscriptions
                .get_mut(&subscription_id)
                .ok_or(MasterError::UnknownSubscription(subscription_id))?;
            subscription.advance(now, bytes)?
        };
        self.acks.insert((node_id, subscription_id), seq);
        self.bump_version(subscription_id);
        Ok(ReportOutcome::Applied { acked: seq, report })
    }

    /// Build a snapshot for one node. The caller must have refreshed the
    /// subscription to the current time first.
    pub fn snapshot(
        &self,
        node_id: NodeId,
        subscription_id: SubscriptionId,
        epoch: SessionEpoch,
    ) -> Option<Snapshot> {
        let subscription = self.subscriptions.get(&subscription_id)?;
        let version = self.version(subscription_id)?;
        let enabled = subscription.active().is_some();
        let remaining_bytes = if enabled {
            subscription.estimated_remaining_bytes()
        } else {
            0
        };
        Some(Snapshot {
            subscription_id,
            epoch,
            version,
            remaining_bytes,
            acked_report_seq: self.acked(node_id, subscription_id),
            enabled,
            request_id: None,
        })
    }

    fn bump_version(&mut self, subscription_id: SubscriptionId) -> u64 {
        let version = self.versions.entry(subscription_id).or_insert(0);
        *version = version.saturating_add(1);
        *version
    }
}

fn fingerprint(subscription: &Subscription) -> (Option<u64>, u64, u64) {
    (
        subscription.active().map(|quota| quota.id()),
        subscription.estimated_remaining_bytes(),
        subscription.balance_centi(),
    )
}

#[derive(Debug, Clone)]
struct Session {
    node_id: NodeId,
    epoch: SessionEpoch,
}

/// The master's control-plane brain. One hub serves many connections.
#[derive(Debug)]
pub struct MasterHub {
    config: MasterConfig,
    registry: Registry,
    sessions: BTreeMap<ConnectionId, Session>,
    node_connections: BTreeMap<NodeId, ConnectionId>,
    next_connection_id: ConnectionId,
    last_now: u64,
    dirty: BTreeSet<SubscriptionId>,
}

impl MasterHub {
    pub fn new(config: MasterConfig) -> Result<Self, MasterError> {
        config.validate()?;
        Ok(Self {
            config,
            registry: Registry::new(),
            sessions: BTreeMap::new(),
            node_connections: BTreeMap::new(),
            next_connection_id: 1,
            last_now: 0,
            dirty: BTreeSet::new(),
        })
    }

    pub fn config(&self) -> &MasterConfig {
        &self.config
    }

    /// Last accepted master time. All mutating entry points clamp to it, so a
    /// backwards wall-clock step can never rewind a subscription.
    pub fn now(&self) -> u64 {
        self.last_now
    }

    fn clamp_now(&mut self, now: u64) -> u64 {
        self.last_now = self.last_now.max(now);
        self.last_now
    }

    /// Raise the master clock to at least `now`. Used after loading persisted
    /// state or after a store transaction applied a later timestamp.
    pub fn observe_time(&mut self, now: u64) -> u64 {
        self.clamp_now(now)
    }

    fn mark_dirty(&mut self, subscription_id: SubscriptionId) {
        self.dirty.insert(subscription_id);
    }

    /// Take the set of subscriptions whose durable state changed since the
    /// last drain. A persistence layer saves these and then clears the set.
    pub fn take_dirty(&mut self) -> BTreeSet<SubscriptionId> {
        std::mem::take(&mut self.dirty)
    }

    /// Restore dirty markers after a failed persistence attempt.
    pub fn restore_dirty(&mut self, dirty: BTreeSet<SubscriptionId>) {
        self.dirty.extend(dirty);
    }

    /// Load a subscription with its persisted control version. Removes it from
    /// the dirty set because the caller has just read it from durable state.
    pub fn load_subscription(
        &mut self,
        subscription_id: SubscriptionId,
        subscription: Subscription,
        control_version: u64,
    ) -> Result<(), MasterError> {
        self.registry
            .insert_with_version(subscription_id, subscription, control_version)?;
        self.dirty.remove(&subscription_id);
        Ok(())
    }

    /// Load an assignment without generating control messages.
    pub fn load_assignment(&mut self, node_id: NodeId, subscription_id: SubscriptionId) {
        self.registry.assign(node_id, subscription_id);
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    pub fn connect(&mut self) -> ConnectionId {
        let id = self.next_connection_id;
        self.next_connection_id = self.next_connection_id.saturating_add(1);
        id
    }

    pub fn disconnect(&mut self, connection_id: ConnectionId) {
        let Some(session) = self.sessions.remove(&connection_id) else {
            return;
        };
        if self.node_connections.get(&session.node_id) == Some(&connection_id) {
            self.node_connections.remove(&session.node_id);
            self.registry.remove_node_state(session.node_id);
        }
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn connected_node_count(&self) -> usize {
        self.node_connections.len()
    }

    pub fn connection_for(&self, node_id: NodeId) -> Option<ConnectionId> {
        self.node_connections.get(&node_id).copied()
    }

    pub fn insert_subscription(
        &mut self,
        subscription_id: SubscriptionId,
        subscription: Subscription,
    ) -> Result<(), MasterError> {
        self.registry.insert(subscription_id, subscription)?;
        self.mark_dirty(subscription_id);
        Ok(())
    }

    pub fn insert_empty_subscription(
        &mut self,
        subscription_id: SubscriptionId,
    ) -> Result<(), MasterError> {
        self.insert_subscription(subscription_id, Subscription::new(subscription_id))
    }

    pub fn assign(
        &mut self,
        node_id: NodeId,
        subscription_id: SubscriptionId,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, MasterError> {
        let now = self.clamp_now(now);
        if !self.registry.contains(subscription_id) {
            return Err(MasterError::UnknownSubscription(subscription_id));
        }
        if !self.registry.is_assigned(node_id, subscription_id)
            && self.registry.assigned_to(node_id).len() >= self.config.max_subscriptions_per_node
        {
            return Err(MasterError::TooManySubscriptions { node: node_id });
        }
        self.registry.assign(node_id, subscription_id);
        if self.registry.refresh(subscription_id, now).unwrap_or(false) {
            self.mark_dirty(subscription_id);
        }
        Ok(self.push_assignment(node_id, subscription_id))
    }

    pub fn unassign(
        &mut self,
        node_id: NodeId,
        subscription_id: SubscriptionId,
        reason: UnassignReason,
    ) -> Vec<(ConnectionId, Message)> {
        if !self.registry.unassign(node_id, subscription_id) {
            return Vec::new();
        }
        match self.node_connections.get(&node_id).copied() {
            Some(connection_id) if self.sessions.contains_key(&connection_id) => vec![(
                connection_id,
                Message::Unassign(Unassign {
                    subscription_id,
                    reason,
                    request_id: None,
                }),
            )],
            _ => Vec::new(),
        }
    }

    pub fn activate(
        &mut self,
        subscription_id: SubscriptionId,
        quota: Quota,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, MasterError> {
        let now = self.clamp_now(now);
        self.registry.activate(subscription_id, quota, now)?;
        self.mark_dirty(subscription_id);
        Ok(self.broadcast(subscription_id, now))
    }

    pub fn credit(
        &mut self,
        subscription_id: SubscriptionId,
        centi: u64,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, MasterError> {
        let now = self.clamp_now(now);
        self.registry.credit(subscription_id, centi, now)?;
        self.mark_dirty(subscription_id);
        Ok(self.broadcast(subscription_id, now))
    }

    pub fn burn(
        &mut self,
        subscription_id: SubscriptionId,
        quota_id: u64,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, MasterError> {
        let now = self.clamp_now(now);
        if self.registry.burn(subscription_id, quota_id, now)? {
            self.mark_dirty(subscription_id);
        }
        Ok(self.broadcast(subscription_id, now))
    }

    pub fn set_active_devices(
        &mut self,
        subscription_id: SubscriptionId,
        devices: u32,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, MasterError> {
        let now = self.clamp_now(now);
        self.registry
            .set_active_devices(subscription_id, devices, now)?;
        self.mark_dirty(subscription_id);
        Ok(self.broadcast(subscription_id, now))
    }

    /// Broadcast the current snapshot for one subscription to every connected
    /// assigned node.
    pub fn broadcast(
        &mut self,
        subscription_id: SubscriptionId,
        now: u64,
    ) -> Vec<(ConnectionId, Message)> {
        let now = self.clamp_now(now);
        if self.registry.refresh(subscription_id, now).unwrap_or(false) {
            self.mark_dirty(subscription_id);
        }
        self.snapshots_for([subscription_id])
    }

    pub fn next_deadline(&self, now: u64) -> Option<u64> {
        self.registry.next_deadline(self.last_now.max(now))
    }

    /// Handle one decoded message from a connection.
    pub fn handle(
        &mut self,
        connection_id: ConnectionId,
        message: Message,
        now: u64,
    ) -> Vec<(ConnectionId, Message)> {
        let now = self.clamp_now(now);
        match message {
            Message::Hello(hello) => self.on_hello(connection_id, hello, now),
            Message::Report(report) => self.on_report(connection_id, report, now),
            Message::Heartbeat(heartbeat) => self.on_heartbeat(connection_id, heartbeat, now),
            Message::Error(_) => Vec::new(),
            other => vec![(
                connection_id,
                error(
                    ErrorCode::UnexpectedMessage,
                    format!("unexpected {} from node", kind(&other)),
                ),
            )],
        }
    }

    /// Process time-driven changes and broadcast snapshots. A runtime should
    /// call this at `next_deadline` and periodically as a safety net.
    pub fn tick(&mut self, now: u64) -> Vec<(ConnectionId, Message)> {
        let now = self.clamp_now(now);
        let changed = self.registry.tick(now);
        for subscription_id in &changed {
            self.mark_dirty(*subscription_id);
        }
        self.snapshots_for(changed)
    }

    fn on_hello(
        &mut self,
        connection_id: ConnectionId,
        hello: Hello,
        now: u64,
    ) -> Vec<(ConnectionId, Message)> {
        if hello.protocol_version != self.config.protocol_version {
            return vec![(
                connection_id,
                error(
                    ErrorCode::ProtocolVersion,
                    format!("unsupported protocol version {}", hello.protocol_version),
                ),
            )];
        }
        if hello.software_version.len() > MAX_STRING_BYTES {
            return vec![(
                connection_id,
                error(ErrorCode::InvalidMessage, "software_version too long"),
            )];
        }
        if self.sessions.contains_key(&connection_id) {
            return vec![(
                connection_id,
                error(
                    ErrorCode::UnexpectedMessage,
                    "connection already registered",
                ),
            )];
        }

        let mut out = Vec::new();
        if let Some(old_connection) = self.node_connections.remove(&hello.node_id) {
            self.sessions.remove(&old_connection);
            if old_connection != connection_id {
                out.push((
                    old_connection,
                    error(ErrorCode::Internal, "replaced by a new session"),
                ));
            }
        }

        // Refresh time-driven state before snapshotting, and let existing
        // sessions see any changes.
        out.extend(self.tick(now));

        self.sessions.insert(
            connection_id,
            Session {
                node_id: hello.node_id,
                epoch: hello.epoch,
            },
        );
        self.node_connections.insert(hello.node_id, connection_id);
        self.registry.reset_node_acks(hello.node_id);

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

        for subscription_id in self.registry.assigned_to(hello.node_id) {
            out.push((
                connection_id,
                Message::Assign(Assign {
                    subscription_id,
                    request_id: None,
                }),
            ));
            if let Some(snapshot) =
                self.registry
                    .snapshot(hello.node_id, subscription_id, hello.epoch)
            {
                out.push((connection_id, Message::Snapshot(snapshot)));
            }
        }
        out.push((connection_id, Message::AssignmentsComplete));
        out
    }

    fn on_report(
        &mut self,
        connection_id: ConnectionId,
        report: Report,
        now: u64,
    ) -> Vec<(ConnectionId, Message)> {
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return vec![(
                connection_id,
                error(ErrorCode::NotRegistered, "send Hello first"),
            )];
        };
        if report.epoch != session.epoch {
            return vec![(
                connection_id,
                error(ErrorCode::StaleEpoch, "report epoch does not match session"),
            )];
        }
        if report.entries.len() > MAX_REPORTS_PER_MESSAGE {
            return vec![(
                connection_id,
                error(ErrorCode::InvalidMessage, "too many report entries"),
            )];
        }

        let mut affected = BTreeSet::new();
        let mut gapped = BTreeSet::new();
        let mut out = Vec::new();

        for entry in report.entries {
            if gapped.contains(&entry.subscription_id) {
                continue;
            }
            if !self
                .registry
                .is_assigned(session.node_id, entry.subscription_id)
            {
                out.push((
                    connection_id,
                    error(
                        ErrorCode::UnknownSubscription,
                        format!("node is not assigned to {}", entry.subscription_id),
                    ),
                ));
                continue;
            }
            match self.registry.apply_report(
                session.node_id,
                entry.subscription_id,
                entry.seq,
                entry.bytes,
                now,
            ) {
                Ok(ReportOutcome::Applied { .. }) => {
                    affected.insert(entry.subscription_id);
                    self.mark_dirty(entry.subscription_id);
                }
                Ok(ReportOutcome::Duplicate { .. }) => {
                    affected.insert(entry.subscription_id);
                }
                Err(MasterError::SequenceGap { expected, .. }) => {
                    gapped.insert(entry.subscription_id);
                    out.push((
                        connection_id,
                        Message::Resync(Resync {
                            subscription_id: entry.subscription_id,
                            epoch: session.epoch,
                            acked_report_seq: expected.saturating_sub(1),
                        }),
                    ));
                }
                Err(MasterError::UnknownSubscription(_)) => {
                    out.push((
                        connection_id,
                        error(
                            ErrorCode::UnknownSubscription,
                            format!("unknown subscription {}", entry.subscription_id),
                        ),
                    ));
                }
                Err(err) => {
                    out.push((connection_id, error(ErrorCode::Internal, err.to_string())));
                }
            }
        }

        // A report changes the subscription's global remaining bytes, so every
        // assigned node needs the new snapshot, not just the reporter.
        out.extend(self.snapshots_for(affected));
        out
    }

    fn on_heartbeat(
        &mut self,
        connection_id: ConnectionId,
        heartbeat: Heartbeat,
        now: u64,
    ) -> Vec<(ConnectionId, Message)> {
        let Some(session) = self.sessions.get(&connection_id) else {
            return vec![(
                connection_id,
                error(ErrorCode::NotRegistered, "send Hello first"),
            )];
        };
        if heartbeat.epoch != session.epoch {
            return vec![(
                connection_id,
                error(
                    ErrorCode::StaleEpoch,
                    "heartbeat epoch does not match session",
                ),
            )];
        }
        vec![(
            connection_id,
            Message::HeartbeatAck(HeartbeatAck {
                nonce: heartbeat.nonce,
                master_time: now,
            }),
        )]
    }

    fn push_assignment(
        &self,
        node_id: NodeId,
        subscription_id: SubscriptionId,
    ) -> Vec<(ConnectionId, Message)> {
        let Some(connection_id) = self.node_connections.get(&node_id).copied() else {
            return Vec::new();
        };
        let Some(session) = self.sessions.get(&connection_id) else {
            return Vec::new();
        };
        let mut out = vec![(
            connection_id,
            Message::Assign(Assign {
                subscription_id,
                request_id: None,
            }),
        )];
        if let Some(snapshot) = self
            .registry
            .snapshot(node_id, subscription_id, session.epoch)
        {
            out.push((connection_id, Message::Snapshot(snapshot)));
        }
        out
    }

    fn snapshots_for(
        &self,
        subscription_ids: impl IntoIterator<Item = SubscriptionId>,
    ) -> Vec<(ConnectionId, Message)> {
        let mut out = Vec::new();
        for subscription_id in subscription_ids {
            for node_id in self.registry.nodes_for(subscription_id) {
                let Some(connection_id) = self.node_connections.get(&node_id).copied() else {
                    continue;
                };
                let Some(session) = self.sessions.get(&connection_id) else {
                    continue;
                };
                if let Some(snapshot) =
                    self.registry
                        .snapshot(node_id, subscription_id, session.epoch)
                {
                    out.push((connection_id, Message::Snapshot(snapshot)));
                }
            }
        }
        out
    }
}

fn error(code: ErrorCode, detail: impl Into<String>) -> Message {
    Message::Error(ErrorMessage {
        code,
        detail: detail.into(),
    })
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
pub enum MasterError {
    #[error("invalid master config: {0}")]
    InvalidConfig(&'static str),
    #[error("unknown subscription {0}")]
    UnknownSubscription(SubscriptionId),
    #[error("subscription {0} already exists")]
    DuplicateSubscription(SubscriptionId),
    #[error("invalid persisted snapshot version {0}")]
    InvalidSnapshotVersion(u64),
    #[error("subscription id mismatch: expected {expected}, got {got}")]
    SubscriptionIdMismatch {
        expected: SubscriptionId,
        got: SubscriptionId,
    },
    #[error("node {node} is not assigned to subscription {subscription_id}")]
    NotAssigned {
        node: NodeId,
        subscription_id: SubscriptionId,
    },
    #[error("node {node} has too many subscriptions")]
    TooManySubscriptions { node: NodeId },
    #[error("sequence gap for subscription {subscription_id}: expected {expected}, got {got}")]
    SequenceGap {
        subscription_id: SubscriptionId,
        expected: u64,
        got: u64,
    },
    #[error("billing error: {0}")]
    Billing(#[from] BillingError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        Heartbeat, Hello, PROTOCOL_VERSION, Report, ReportEntry, Snapshot, UnassignReason,
    };
    use sheed_billing::{Amount, GB, Quota, Schedule};

    const T0: u64 = 1_800_000_000;
    const MIB: u64 = 1024 * 1024;
    const SUB: SubscriptionId = 42;
    fn node_a() -> NodeId {
        NodeId::from(1u128)
    }
    fn node_b() -> NodeId {
        NodeId::from(2u128)
    }
    const EPOCH: SessionEpoch = 7;

    fn hub() -> MasterHub {
        MasterHub::new(MasterConfig::default()).unwrap()
    }

    fn quota(gb: u32, hours: u16, priority: u8) -> Quota {
        Quota {
            amount: Amount::Quota { gb },
            schedule: None,
            duration_h: hours,
            device_limit: 0,
            priority,
            burnable: true,
        }
    }

    fn nightly(gb: u32, hours: u16, priority: u8) -> Quota {
        Quota {
            amount: Amount::Quota { gb },
            schedule: Some(Schedule {
                tz_offset_15m: 14,
                days: 0x7f,
                start_slot: 8, // 02:00 Iran
                end_slot: 28,  // 07:00 Iran
            }),
            duration_h: hours,
            device_limit: 0,
            priority,
            burnable: true,
        }
    }

    fn hello(node_id: NodeId, epoch: SessionEpoch) -> Message {
        Message::Hello(Hello {
            protocol_version: PROTOCOL_VERSION,
            node_id,
            epoch,
            software_version: "test-node/1".into(),
            auth_token: "test-token".into(),
        })
    }

    fn report(
        epoch: SessionEpoch,
        subscription_id: SubscriptionId,
        seq: u64,
        bytes: u64,
    ) -> Message {
        Message::Report(Report {
            epoch,
            entries: vec![ReportEntry {
                subscription_id,
                seq,
                bytes,
            }],
        })
    }

    fn snapshot_for(
        out: &[(ConnectionId, Message)],
        connection: ConnectionId,
        subscription_id: SubscriptionId,
    ) -> Option<Snapshot> {
        out.iter().find_map(|(conn, message)| match message {
            Message::Snapshot(snapshot)
                if *conn == connection && snapshot.subscription_id == subscription_id =>
            {
                Some(snapshot.clone())
            }
            _ => None,
        })
    }

    fn setup(gb: u32) -> MasterHub {
        let mut hub = hub();
        hub.insert_empty_subscription(SUB).unwrap();
        hub.activate(SUB, quota(gb, 720, 0), T0).unwrap();
        hub
    }

    fn setup_and_hello(gb: u32) -> (MasterHub, ConnectionId) {
        let mut hub = setup(gb);
        hub.assign(node_a(), SUB, T0).unwrap();
        let conn = hub.connect();
        let _ = hub.handle(conn, hello(node_a(), EPOCH), T0);
        (hub, conn)
    }

    #[test]
    fn hello_sends_welcome_assign_and_snapshot() {
        let mut hub = setup(10);
        hub.assign(node_a(), SUB, T0).unwrap();
        let conn = hub.connect();
        let out = hub.handle(conn, hello(node_a(), EPOCH), T0);

        assert!(
            out.iter()
                .any(|(c, m)| *c == conn && matches!(m, Message::Welcome(_)))
        );
        assert!(out.iter().any(|(c, m)| *c == conn
            && matches!(m, Message::Assign(assign) if assign.subscription_id == SUB)));
        assert!(
            out.iter()
                .any(|(c, m)| *c == conn && matches!(m, Message::AssignmentsComplete))
        );
        let snapshot = snapshot_for(&out, conn, SUB).unwrap();
        assert_eq!(snapshot.epoch, EPOCH);
        assert_eq!(snapshot.remaining_bytes, 10 * GB);
        assert_eq!(snapshot.acked_report_seq, 0);
        assert!(snapshot.enabled);
        assert_eq!(hub.connection_for(node_a()), Some(conn));
    }

    #[test]
    fn report_applies_and_returns_an_acknowledging_snapshot() {
        let (mut hub, conn) = setup_and_hello(10);
        let out = hub.handle(conn, report(EPOCH, SUB, 1, 100), T0 + 1);
        let snapshot = snapshot_for(&out, conn, SUB).unwrap();
        assert_eq!(snapshot.remaining_bytes, 10 * GB - 100);
        assert_eq!(snapshot.acked_report_seq, 1);
        assert!(snapshot.enabled);
        assert_eq!(
            hub.registry()
                .subscription(SUB)
                .unwrap()
                .active()
                .unwrap()
                .remaining_bytes(),
            10 * GB - 100
        );
    }

    #[test]
    fn duplicate_report_is_idempotent_and_re_acknowledges() {
        let (mut hub, conn) = setup_and_hello(10);
        let _ = hub.handle(conn, report(EPOCH, SUB, 1, 100), T0 + 1);
        let out = hub.handle(conn, report(EPOCH, SUB, 1, 100), T0 + 2);
        let snapshot = snapshot_for(&out, conn, SUB).unwrap();
        assert_eq!(snapshot.remaining_bytes, 10 * GB - 100);
        assert_eq!(snapshot.acked_report_seq, 1);
    }

    #[test]
    fn sequence_gap_triggers_resync() {
        let (mut hub, conn) = setup_and_hello(10);
        let out = hub.handle(conn, report(EPOCH, SUB, 2, 100), T0 + 1);
        assert!(out.iter().any(|(c, m)| *c == conn
            && matches!(m, Message::Resync(resync) if resync.acked_report_seq == 0)));
        assert_eq!(
            hub.registry()
                .subscription(SUB)
                .unwrap()
                .estimated_remaining_bytes(),
            10 * GB
        );

        let out = hub.handle(conn, report(EPOCH, SUB, 1, 100), T0 + 2);
        assert_eq!(snapshot_for(&out, conn, SUB).unwrap().acked_report_seq, 1);
    }

    #[test]
    fn unregistered_and_stale_epoch_reports_are_rejected() {
        let mut hub = setup(10);
        hub.assign(node_a(), SUB, T0).unwrap();
        let conn = hub.connect();
        let out = hub.handle(conn, report(EPOCH, SUB, 1, 1), T0);
        assert!(matches!(
            out[0].1,
            Message::Error(ref error) if error.code == ErrorCode::NotRegistered
        ));

        let _ = hub.handle(conn, hello(node_a(), EPOCH), T0);
        let out = hub.handle(conn, report(EPOCH + 1, SUB, 1, 1), T0 + 1);
        assert!(matches!(
            out[0].1,
            Message::Error(ref error) if error.code == ErrorCode::StaleEpoch
        ));
    }

    #[test]
    fn two_nodes_overdraw_and_everyone_is_corrected() {
        let mut hub = setup(1);
        hub.assign(node_a(), SUB, T0).unwrap();
        hub.assign(node_b(), SUB, T0).unwrap();
        let conn_a = hub.connect();
        let _ = hub.handle(conn_a, hello(node_a(), EPOCH), T0);
        let conn_b = hub.connect();
        let _ = hub.handle(conn_b, hello(node_b(), EPOCH), T0);

        let out_a = hub.handle(conn_a, report(EPOCH, SUB, 1, 800 * MIB), T0 + 1);
        assert_eq!(
            snapshot_for(&out_a, conn_a, SUB).unwrap().remaining_bytes,
            GB - 800 * MIB
        );

        // B reports from the stale 1 GiB view. The ledger accepts only the
        // remaining 224 MiB and corrects both nodes.
        let out_b = hub.handle(conn_b, report(EPOCH, SUB, 1, 800 * MIB), T0 + 2);
        assert_eq!(
            snapshot_for(&out_b, conn_b, SUB).unwrap().remaining_bytes,
            0
        );
        assert_eq!(
            snapshot_for(&out_b, conn_a, SUB).unwrap().remaining_bytes,
            0
        );
        assert_eq!(
            hub.registry()
                .subscription(SUB)
                .unwrap()
                .estimated_remaining_bytes(),
            0
        );
        assert!(hub.registry().subscription(SUB).unwrap().active().is_none());
    }

    #[test]
    fn registry_never_charges_beyond_the_ledger() {
        let mut registry = Registry::new();
        registry.insert(SUB, Subscription::new(SUB)).unwrap();
        registry.activate(SUB, quota(1, 720, 0), T0).unwrap();
        registry.assign(node_a(), SUB);

        let outcome = registry
            .apply_report(node_a(), SUB, 1, 2 * GB, T0 + 1)
            .unwrap();
        match outcome {
            ReportOutcome::Applied { acked, report } => {
                assert_eq!(acked, 1);
                assert_eq!(report.total_bytes(), GB);
                assert_eq!(report.unconsumed, GB);
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert_eq!(
            registry
                .subscription(SUB)
                .unwrap()
                .estimated_remaining_bytes(),
            0
        );
    }

    #[test]
    fn window_ticks_broadcast_enable_then_disable() {
        let mut hub = hub();
        hub.insert_empty_subscription(SUB).unwrap();
        hub.activate(SUB, nightly(10, 720, 0), T0).unwrap();
        hub.assign(node_a(), SUB, T0).unwrap();
        let conn = hub.connect();
        let out = hub.handle(conn, hello(node_a(), EPOCH), T0);
        let snapshot = snapshot_for(&out, conn, SUB).unwrap();
        assert!(!snapshot.enabled);
        assert_eq!(snapshot.remaining_bytes, 0);

        // 22:30 UTC = 02:00 Iran; the nightly window opens.
        let open = T0 + 14 * 3600 + 1800;
        assert_eq!(hub.next_deadline(T0), Some(open));
        let out = hub.tick(open);
        let snapshot = snapshot_for(&out, conn, SUB).unwrap();
        assert!(snapshot.enabled);
        assert_eq!(snapshot.remaining_bytes, 10 * GB);

        // 03:30 UTC = 07:00 Iran; the window closes.
        let close = open + 5 * 3600;
        let out = hub.tick(close);
        let snapshot = snapshot_for(&out, conn, SUB).unwrap();
        assert!(!snapshot.enabled);
        assert_eq!(snapshot.remaining_bytes, 0);
    }

    #[test]
    fn tick_before_the_next_event_does_not_bump_the_version() {
        let mut hub = hub();
        hub.insert_empty_subscription(SUB).unwrap();
        hub.activate(SUB, nightly(10, 720, 0), T0).unwrap();
        hub.assign(node_a(), SUB, T0).unwrap();
        let conn = hub.connect();
        let _ = hub.handle(conn, hello(node_a(), EPOCH), T0);
        let version = hub.registry().version(SUB).unwrap();

        let out = hub.tick(T0 + 1);
        assert!(out.is_empty());
        assert_eq!(hub.registry().version(SUB), Some(version));

        let open = T0 + 14 * 3600 + 1800;
        let out = hub.tick(open);
        assert!(!out.is_empty());
        assert!(hub.registry().version(SUB).unwrap() > version);
    }

    #[test]
    fn assign_after_hello_pushes_the_assignment() {
        let mut hub = setup(10);
        let conn = hub.connect();
        let out = hub.handle(conn, hello(node_a(), EPOCH), T0);
        assert!(snapshot_for(&out, conn, SUB).is_none());

        let out = hub.assign(node_a(), SUB, T0).unwrap();
        assert!(out.iter().any(|(c, m)| *c == conn
            && matches!(m, Message::Assign(assign) if assign.subscription_id == SUB)));
        assert_eq!(
            snapshot_for(&out, conn, SUB).unwrap().remaining_bytes,
            10 * GB
        );
    }

    #[test]
    fn unassign_sends_a_message_and_rejects_later_reports() {
        let (mut hub, conn) = setup_and_hello(10);
        let out = hub.unassign(node_a(), SUB, UnassignReason::Revoked);
        assert!(matches!(out[0].1, Message::Unassign(_)));

        let out = hub.handle(conn, report(EPOCH, SUB, 1, 1), T0 + 1);
        assert!(matches!(
            out[0].1,
            Message::Error(ref error) if error.code == ErrorCode::UnknownSubscription
        ));
    }

    #[test]
    fn reconnect_replaces_the_old_session_without_losing_the_new_one() {
        let mut hub = setup(10);
        hub.assign(node_a(), SUB, T0).unwrap();
        let conn1 = hub.connect();
        let _ = hub.handle(conn1, hello(node_a(), EPOCH), T0);

        let conn2 = hub.connect();
        let out = hub.handle(conn2, hello(node_a(), EPOCH + 1), T0 + 1);
        assert!(
            out.iter()
                .any(|(c, m)| *c == conn1 && matches!(m, Message::Error(_)))
        );
        assert_eq!(hub.connection_for(node_a()), Some(conn2));

        let out = hub.handle(conn2, report(EPOCH + 1, SUB, 1, 100), T0 + 2);
        assert_eq!(snapshot_for(&out, conn2, SUB).unwrap().acked_report_seq, 1);

        hub.disconnect(conn1);
        assert_eq!(hub.connection_for(node_a()), Some(conn2));
        assert_eq!(hub.session_count(), 1);
    }

    #[test]
    fn heartbeat_is_acknowledged() {
        let (mut hub, conn) = setup_and_hello(10);
        let out = hub.handle(
            conn,
            Message::Heartbeat(Heartbeat {
                epoch: EPOCH,
                nonce: 5,
            }),
            T0 + 1,
        );
        assert!(matches!(
            out[0].1,
            Message::HeartbeatAck(ack) if ack.nonce == 5 && ack.master_time == T0 + 1
        ));
    }

    #[test]
    fn mismatched_subscription_id_is_rejected() {
        let mut hub = hub();
        assert!(matches!(
            hub.insert_subscription(SUB, Subscription::new(SUB + 1)),
            Err(MasterError::SubscriptionIdMismatch { .. })
        ));
    }

    #[test]
    fn assignment_cap_is_enforced() {
        let mut hub = MasterHub::new(MasterConfig {
            max_subscriptions_per_node: 1,
            ..MasterConfig::default()
        })
        .unwrap();
        hub.insert_empty_subscription(SUB).unwrap();
        hub.insert_empty_subscription(SUB + 1).unwrap();
        hub.assign(node_a(), SUB, T0).unwrap();
        assert!(matches!(
            hub.assign(node_a(), SUB + 1, T0),
            Err(MasterError::TooManySubscriptions { node }) if node == node_a()
        ));
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;
    use crate::protocol::ReportEntry;

    fn node_a() -> NodeId {
        NodeId::from(1u128)
    }

    #[test]
    fn backwards_clock_steps_are_clamped() {
        let mut hub = MasterHub::new(MasterConfig::default()).unwrap();
        hub.insert_empty_subscription(42).unwrap();
        hub.activate(
            42,
            sheed_billing::Quota {
                amount: sheed_billing::Amount::Quota { gb: 10 },
                schedule: None,
                duration_h: 720,
                device_limit: 0,
                priority: 0,
                burnable: true,
            },
            1_800_000_000,
        )
        .unwrap();
        hub.assign(node_a(), 42, 1_800_000_000).unwrap();
        let conn = hub.connect();
        let _ = hub.handle(
            conn,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id: node_a(),
                epoch: 7,
                software_version: "test".into(),
                auth_token: "test-token".into(),
            }),
            1_800_000_000,
        );

        let _ = hub.handle(
            conn,
            Message::Report(Report {
                epoch: 7,
                entries: vec![ReportEntry {
                    subscription_id: 42,
                    seq: 1,
                    bytes: 100,
                }],
            }),
            1_800_000_010,
        );
        assert_eq!(hub.now(), 1_800_000_010);

        // The system clock steps back, but the report still applies at the
        // last accepted time.
        let out = hub.handle(
            conn,
            Message::Report(Report {
                epoch: 7,
                entries: vec![ReportEntry {
                    subscription_id: 42,
                    seq: 2,
                    bytes: 100,
                }],
            }),
            1_800_000_005,
        );
        assert!(
            out.iter()
                .any(|(_, message)| matches!(message, Message::Snapshot(_)))
        );
        assert_eq!(hub.now(), 1_800_000_010);
        assert_eq!(
            hub.registry()
                .subscription(42)
                .unwrap()
                .active()
                .unwrap()
                .remaining_bytes(),
            10 * sheed_billing::GB - 200
        );
    }
}
