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
mod tests {
    use super::*;
    use crate::billing::quota::GB;
    use crate::billing::state::Subscription;
    use crate::billing::time::Schedule;

    const T0: u64 = 1_800_000_000;

    fn quota(gb: u32, hours: u16, priority: u8) -> Quota {
        Quota {
            gb,
            schedule: None,
            duration_h: hours,
            device_limit: 0,
            priority,
            burnable: true,
        }
    }

    fn nightly(gb: u32, hours: u16, priority: u8) -> Quota {
        Quota {
            gb,
            schedule: Some(Schedule {
                tz_offset_15m: 14,
                days: 0x7f,
                start_slot: 8,
                end_slot: 28,
            }),
            duration_h: hours,
            device_limit: 2,
            priority,
            burnable: false,
        }
    }

    fn rich_subscription() -> Subscription {
        let mut s = Subscription::new(7);
        s.activate(nightly(20, 720, 2), T0).unwrap();
        let quota_id = s.activate(quota(10, 720, 1), T0).unwrap();
        s.charge(GB);
        s.set_active_devices(2, T0 + 1).unwrap();
        // Forfeit the unused quota.
        s.burn(quota_id, T0 + 2).unwrap();
        s
    }

    #[test]
    fn roundtrip_preserves_exact_state() {
        let original = rich_subscription();
        let snapshot = original.snapshot();
        let restored = Subscription::from_snapshot(snapshot.clone()).unwrap();

        assert_eq!(restored.snapshot(), snapshot);
        assert_eq!(restored.active_devices(), original.active_devices());
        assert_eq!(
            restored.active().map(|quota| quota.id()),
            original.active().map(|quota| quota.id())
        );
        assert_eq!(
            restored.estimated_remaining_bytes(),
            original.estimated_remaining_bytes()
        );
        assert_eq!(restored.next_event(T0 + 2), original.next_event(T0 + 2));
    }

    #[test]
    fn empty_subscription_roundtrips() {
        let original = Subscription::new(3);
        let snapshot = original.snapshot();
        let restored = Subscription::from_snapshot(snapshot.clone()).unwrap();
        assert_eq!(restored.snapshot(), snapshot);
        assert!(restored.active().is_none());
    }

    #[test]
    fn exhausted_quota_is_canonicalized() {
        let mut s = Subscription::new(1);
        s.activate(quota(1, 10, 0), T0).unwrap();
        s.charge(GB);
        let snapshot = s.snapshot();
        let restored = Subscription::from_snapshot(snapshot).unwrap();
        assert!(restored.quotas()[0].exhausted());
        assert_eq!(restored.quotas()[0].remaining_bytes(), 0);
    }

    #[test]
    fn rejects_wrong_schema_version() {
        let mut snapshot = Subscription::new(1).snapshot();
        snapshot.version = SNAPSHOT_VERSION + 1;
        assert!(matches!(
            Subscription::from_snapshot(snapshot),
            Err(crate::billing::BillingError::UnsupportedSnapshotVersion(version))
                if version == SNAPSHOT_VERSION + 1
        ));
    }

    #[test]
    fn rejects_corrupt_quota_state() {
        let base = rich_subscription().snapshot();

        let mut bad_expiry = base.clone();
        bad_expiry.quotas[0].expires_at = 1;
        assert!(Subscription::from_snapshot(bad_expiry).is_err());

        let mut over_quota = base.clone();
        if let Some(quota) = over_quota
            .quotas
            .iter_mut()
            .find(|quota| quota.terms.gb == 10)
        {
            quota.remaining_bytes = 10 * GB + 1;
        }
        assert!(Subscription::from_snapshot(over_quota).is_err());

        let mut duplicate = base.clone();
        duplicate.quotas[1].id = duplicate.quotas[0].id;
        assert!(Subscription::from_snapshot(duplicate).is_err());

        let mut duplicate_seq = base.clone();
        duplicate_seq.quotas[1].activation_seq = duplicate_seq.quotas[0].activation_seq;
        assert!(Subscription::from_snapshot(duplicate_seq).is_err());

        let mut activation_after_event = base.clone();
        activation_after_event.quotas[0].activated_at = activation_after_event.last_event_at + 1;
        assert!(Subscription::from_snapshot(activation_after_event).is_err());

        let mut next_id = base.clone();
        next_id.next_quota_id = next_id.quotas.iter().map(|quota| quota.id).max().unwrap();
        assert!(Subscription::from_snapshot(next_id).is_err());

        let mut next_seq = base;
        next_seq.next_activation_seq = next_seq
            .quotas
            .iter()
            .map(|quota| quota.activation_seq)
            .max()
            .unwrap();
        assert!(Subscription::from_snapshot(next_seq).is_err());
    }
}
