//! Versioned, serializable subscription state.
//!
//! The pure engine keeps everything in memory. The master persists this DTO
//! and reconstructs the exact engine state on startup: package counters,
//! balance, activation sequence, timestamps, burn/exhaust flags.
//!
//! `version` is the **snapshot schema** version, not the master's per-node
//! snapshot version used by the control protocol.

use serde::{Deserialize, Serialize};

use crate::package::Package;

/// Version 2 adds queued packages: `activated_at = 0` and
/// `expires_at = u64::MAX` mean the package has not started yet, so its
/// validity clock begins when it becomes the active package.
pub const SNAPSHOT_VERSION: u16 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionSnapshot {
    pub version: u16,
    pub id: u64,
    pub balance_centi: u64,
    pub last_event_at: u64,
    pub active_devices: u32,
    pub next_package_id: u64,
    pub next_activation_seq: u64,
    pub packages: Vec<PackageSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSnapshot {
    pub id: u64,
    pub terms: Package,
    pub activated_at: u64,
    pub expires_at: u64,
    pub activation_seq: u64,
    pub remaining_bytes: u64,
    pub roam_remainder_num: u64,
    pub burned: bool,
    pub exhausted: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::{Amount, GB};
    use crate::state::Subscription;
    use crate::time::Schedule;

    const T0: u64 = 1_800_000_000;

    fn quota(gb: u32, hours: u16, priority: u8) -> Package {
        Package {
            amount: Amount::Quota { gb },
            schedule: None,
            duration_h: hours,
            device_limit: 0,
            priority,
            burnable: true,
        }
    }

    fn roaming(rate: u32, hours: u16, priority: u8) -> Package {
        Package {
            amount: Amount::Roaming { centi_per_gb: rate },
            schedule: None,
            duration_h: hours,
            device_limit: 0,
            priority,
            burnable: false,
        }
    }

    fn nightly(gb: u32, hours: u16, priority: u8) -> Package {
        Package {
            amount: Amount::Quota { gb },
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
        let mut s = Subscription::with_balance(7, 1_000);
        let nightly_id = s.activate(nightly(20, 720, 2), T0).unwrap();
        let quota_id = s.activate(quota(10, 720, 1), T0).unwrap();
        let roaming_id = s.activate(roaming(500, 10, 0), T0).unwrap();
        // Drain 500 centi on the roaming pass.
        s.charge(GB);
        s.set_active_devices(2, T0 + 1).unwrap();
        // Forfeit the unused quota package.
        s.burn(quota_id, T0 + 2).unwrap();
        let _ = (nightly_id, roaming_id);
        s
    }

    #[test]
    fn roundtrip_preserves_exact_state() {
        let original = rich_subscription();
        let snapshot = original.snapshot();
        let restored = Subscription::from_snapshot(snapshot.clone()).unwrap();

        assert_eq!(restored.snapshot(), snapshot);
        assert_eq!(restored.balance_centi(), original.balance_centi());
        assert_eq!(restored.active_devices(), original.active_devices());
        assert_eq!(
            restored.active().map(|package| package.id()),
            original.active().map(|package| package.id())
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
    fn v1_snapshot_keeps_the_oldest_package_active_and_queues_the_rest() {
        let mut s = Subscription::new(1);
        let old = s.activate(quota(10, 720, 0), T0).unwrap();
        let new = s.activate(quota(5, 168, 0), T0 + 1).unwrap();
        let mut snapshot = s.snapshot();
        snapshot.version = 1;
        snapshot.last_event_at = T0 + 1;
        for package in &mut snapshot.packages {
            if package.id == old {
                package.activated_at = T0;
                package.expires_at = T0 + 720 * 3600;
            }
            if package.id == new {
                package.activated_at = T0 + 1;
                package.expires_at = T0 + 1 + 168 * 3600;
            }
        }

        let restored = Subscription::from_snapshot(snapshot).unwrap();
        assert_eq!(restored.active().unwrap().id(), old);
        assert!(restored.package(old).unwrap().started());
        assert!(restored.package(new).unwrap().queued());
    }

    #[test]
    fn exhausted_quota_is_canonicalized() {
        let mut s = Subscription::new(1);
        s.activate(quota(1, 10, 0), T0).unwrap();
        s.charge(GB);
        let snapshot = s.snapshot();
        let restored = Subscription::from_snapshot(snapshot).unwrap();
        assert!(restored.packages()[0].exhausted());
        assert_eq!(restored.packages()[0].remaining_bytes(), 0);
    }

    #[test]
    fn rejects_wrong_schema_version() {
        let mut snapshot = Subscription::new(1).snapshot();
        snapshot.version = SNAPSHOT_VERSION + 1;
        assert!(matches!(
            Subscription::from_snapshot(snapshot),
            Err(crate::BillingError::UnsupportedSnapshotVersion(version))
                if version == SNAPSHOT_VERSION + 1
        ));
    }

    #[test]
    fn rejects_corrupt_package_state() {
        let base = rich_subscription().snapshot();

        let mut bad_expiry = base.clone();
        bad_expiry.packages[0].expires_at = 1;
        assert!(Subscription::from_snapshot(bad_expiry).is_err());

        let mut over_quota = base.clone();
        if let Some(package) = over_quota
            .packages
            .iter_mut()
            .find(|package| matches!(package.terms.amount, Amount::Quota { gb } if gb == 10))
        {
            package.remaining_bytes = 10 * GB + 1;
        }
        assert!(Subscription::from_snapshot(over_quota).is_err());

        let mut duplicate = base.clone();
        duplicate.packages[1].id = duplicate.packages[0].id;
        assert!(Subscription::from_snapshot(duplicate).is_err());

        let mut duplicate_seq = base.clone();
        duplicate_seq.packages[1].activation_seq = duplicate_seq.packages[0].activation_seq;
        assert!(Subscription::from_snapshot(duplicate_seq).is_err());

        let mut roaming_exhausted = base.clone();
        if let Some(package) = roaming_exhausted
            .packages
            .iter_mut()
            .find(|package| matches!(package.terms.amount, Amount::Roaming { .. }))
        {
            package.exhausted = true;
        }
        assert!(Subscription::from_snapshot(roaming_exhausted).is_err());

        let mut roaming_quota = base.clone();
        if let Some(package) = roaming_quota
            .packages
            .iter_mut()
            .find(|package| matches!(package.terms.amount, Amount::Roaming { .. }))
        {
            package.remaining_bytes = 1;
        }
        assert!(Subscription::from_snapshot(roaming_quota).is_err());

        let mut activation_after_event = base.clone();
        activation_after_event.packages[0].activated_at = activation_after_event.last_event_at + 1;
        assert!(Subscription::from_snapshot(activation_after_event).is_err());

        let mut next_id = base.clone();
        next_id.next_package_id = next_id
            .packages
            .iter()
            .map(|package| package.id)
            .max()
            .unwrap();
        assert!(Subscription::from_snapshot(next_id).is_err());

        let mut next_seq = base;
        next_seq.next_activation_seq = next_seq
            .packages
            .iter()
            .map(|package| package.activation_seq)
            .max()
            .unwrap();
        assert!(Subscription::from_snapshot(next_seq).is_err());
    }
}
