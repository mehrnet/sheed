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

/// Version 5 stores byte quotas with absolute or unlimited expiry, tracks
/// explicit used bytes, and removes the old queued/clock-start fields.
/// Older snapshots are converted by the store.
pub const SNAPSHOT_VERSION: u16 = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionSnapshot {
    pub version: u16,
    pub id: u64,
    pub last_event_at: u64,
    pub next_quota_id: u64,
    pub next_activation_seq: u64,
    pub quotas: Vec<QuotaSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaSnapshot {
    pub id: u64,
    pub terms: Quota,
    pub activation_seq: u64,
    /// Remaining data allowance in bytes; `None` for an unlimited quota.
    pub remaining_bytes: Option<u64>,
    /// Bytes charged to this quota so far.
    pub used_bytes: u64,
    pub burned: bool,
    pub exhausted: bool,
}

#[cfg(test)]
mod tests;
