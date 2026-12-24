//! Versioned, serializable subscription state.
//!
//! The pure engine keeps everything in memory. The master persists this DTO
//! and reconstructs the exact engine state on startup: quota counters,
//! activation sequence, timestamps, burn/exhaust flags.
//!
//! `version` is the **snapshot schema** version, not the master's per-node
//! snapshot version used by the control protocol.

use serde::{Deserialize, Serialize};

use crate::billing::quota::Quota;

/// Version 3 removes the roaming balance and roaming remainder fields.
/// Version 2 snapshots are converted by the store, which discards their
/// balance and rejects roaming quotas.
pub const SNAPSHOT_VERSION: u16 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionSnapshot {
    pub version: u16,
    pub id: u64,
    pub last_event_at: u64,
    pub active_devices: u32,
    pub next_quota_id: u64,
    pub next_activation_seq: u64,
    pub quotas: Vec<QuotaSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaSnapshot {
    pub id: u64,
    pub terms: Quota,
    pub activated_at: u64,
    pub expires_at: u64,
    pub activation_seq: u64,
    pub remaining_bytes: u64,
    pub burned: bool,
    pub exhausted: bool,
}

#[cfg(test)]
mod tests;
