//! Test-only in-memory master reference implementation.
//!
//! Production runs the Postgres-authoritative `MasterService`; this hub is a
//! deterministic oracle for protocol and billing end-to-end tests. A transport
//! server maps sockets to [`ConnectionId`]s, calls [`MasterHub::handle`] for
//! decoded messages, and writes the returned `(connection, message)` pairs.

use std::collections::{BTreeMap, BTreeSet};

use crate::billing::{BillingError, ChargeReport, Quota, Subscription};

use super::MasterConfig;
use super::config::validate_master_config;

use crate::control::protocol::{
    Assign, ConnectionId, ErrorCode, Heartbeat, HeartbeatAck, Hello, MAX_REPORTS_PER_MESSAGE,
    MAX_STRING_BYTES, Message, NodeId, PROTOCOL_VERSION, Report, Resync, SessionEpoch, Snapshot,
    SubscriptionId, Unassign, UnassignReason, Welcome,
};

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

    /// Advance one subscription to `now` without charging bytes. Returns
    /// whether the externally visible state (active quota or remaining bytes)
    /// changed and therefore needs a new snapshot.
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
            subscription.control_remaining_bytes()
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

fn fingerprint(subscription: &Subscription) -> (Option<u64>, Option<u64>) {
    (
        subscription.active().map(|quota| quota.id()),
        subscription.estimated_remaining_bytes(),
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
}

impl MasterHub {
    pub fn new(config: MasterConfig) -> Result<Self, MasterError> {
        validate_master_config(&config)?;
        Ok(Self {
            config,
            registry: Registry::new(),
            sessions: BTreeMap::new(),
            node_connections: BTreeMap::new(),
            next_connection_id: 1,
            last_now: 0,
        })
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

    pub fn connection_for(&self, node_id: NodeId) -> Option<ConnectionId> {
        self.node_connections.get(&node_id).copied()
    }

    pub fn insert_subscription(
        &mut self,
        subscription_id: SubscriptionId,
        subscription: Subscription,
    ) -> Result<(), MasterError> {
        self.registry.insert(subscription_id, subscription)?;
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
        let _ = self.registry.refresh(subscription_id, now).unwrap_or(false);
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
        let _ = self.registry.refresh(subscription_id, now).unwrap_or(false);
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
                Message::error(
                    ErrorCode::UnexpectedMessage,
                    format!("unexpected {} from node", other.kind()),
                ),
            )],
        }
    }

    /// Process time-driven changes and broadcast snapshots. A runtime should
    /// call this at `next_deadline` and periodically as a safety net.
    pub fn tick(&mut self, now: u64) -> Vec<(ConnectionId, Message)> {
        let now = self.clamp_now(now);
        let changed = self.registry.tick(now);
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
                Message::error(
                    ErrorCode::ProtocolVersion,
                    format!("unsupported protocol version {}", hello.protocol_version),
                ),
            )];
        }
        if hello.software_version.len() > MAX_STRING_BYTES {
            return vec![(
                connection_id,
                Message::error(ErrorCode::InvalidMessage, "software_version too long"),
            )];
        }
        if self.sessions.contains_key(&connection_id) {
            return vec![(
                connection_id,
                Message::error(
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
                    Message::error(ErrorCode::Internal, "replaced by a new session"),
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
                Message::error(ErrorCode::NotRegistered, "send Hello first"),
            )];
        };
        if report.epoch != session.epoch {
            return vec![(
                connection_id,
                Message::error(ErrorCode::StaleEpoch, "report epoch does not match session"),
            )];
        }
        if report.entries.len() > MAX_REPORTS_PER_MESSAGE {
            return vec![(
                connection_id,
                Message::error(ErrorCode::InvalidMessage, "too many report entries"),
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
                    Message::error(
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
                        Message::error(
                            ErrorCode::UnknownSubscription,
                            format!("unknown subscription {}", entry.subscription_id),
                        ),
                    ));
                }
                Err(err) => {
                    out.push((
                        connection_id,
                        Message::error(ErrorCode::Internal, err.to_string()),
                    ));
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
                Message::error(ErrorCode::NotRegistered, "send Hello first"),
            )];
        };
        if heartbeat.epoch != session.epoch {
            return vec![(
                connection_id,
                Message::error(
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

#[derive(Debug, thiserror::Error)]
pub enum MasterError {
    #[error("invalid master config: {0}")]
    InvalidConfig(&'static str),
    #[error("unknown subscription {0}")]
    UnknownSubscription(SubscriptionId),
    #[error("subscription {0} already exists")]
    DuplicateSubscription(SubscriptionId),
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
mod tests;

#[cfg(test)]
mod clock_tests;
