//! Durable node-side session state.
//!
//! The node keeps its own soft accounting so a panel outage or node restart
//! cannot reset quotas. This is deliberately a bounded per-subscription view,
//! not a copy of the panel ledger.

use serde::{Deserialize, Serialize};

use crate::control::protocol::{NodeId, SubscriptionId};

pub const SESSION_STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSessionState {
    pub version: u32,
    pub node_id: NodeId,
    /// Unix milliseconds at which the state was written.
    pub saved_at: u64,
    pub subscriptions: Vec<PersistedSubscription>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedSubscription {
    pub subscription_id: SubscriptionId,
    pub remaining_bytes: u64,
    /// Panel snapshot version that produced `remaining_bytes`.
    pub snapshot_version: u64,
    /// Highest panel-acknowledged report sequence for that snapshot.
    pub acked_report_seq: u64,
    /// Usage recorded locally but not included in a report yet.
    pub unreported_bytes: u64,
    /// Reports that may already be in the panel ledger, or were in flight when
    /// the process stopped. They are subtracted locally until a fresh snapshot
    /// arrives, but are never reported a second time.
    pub reserved_bytes: u64,
    pub enabled: bool,
    pub request_id: Option<String>,
    /// Last cumulative meter reading, so usage during a node restart is not
    /// silently dropped when the counters survive.
    pub last_sample: u64,
    pub lease: Option<PersistedLease>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedLease {
    /// Snapshot version this lease belongs to.
    pub version: u64,
    /// Unix seconds. `u64::MAX` means no local expiry; `0` blocks now.
    pub active_until: u64,
}
