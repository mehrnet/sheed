use super::*;
use crate::billing::quota::GB;
use crate::billing::state::Subscription;
use crate::billing::time::Schedule;

const T0: u64 = 1_800_000_000;

fn quota(gb: u32, hours: u16, priority: u8) -> Quota {
    Quota {
        bytes: Some(u64::from(gb) * GB),
        expires_at: Some(T0 + u64::from(hours) * 3600),
        schedule: None,
        priority,
        burnable: true,
    }
}

fn nightly(gb: u32, hours: u16, priority: u8) -> Quota {
    Quota {
        bytes: Some(u64::from(gb) * GB),
        expires_at: Some(T0 + u64::from(hours) * 3600),
        schedule: Some(Schedule {
            tz_offset_15m: 14,
            days: 0x7f,
            start_slot: 8,
            end_slot: 28,
        }),
        priority,
        burnable: false,
    }
}

fn rich_subscription() -> Subscription {
    let mut s = Subscription::new(7);
    s.activate(nightly(20, 720, 2), T0).unwrap();
    let quota_id = s.activate(quota(10, 720, 1), T0).unwrap();
    s.charge(GB);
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
    assert_eq!(restored.quotas()[0].remaining_bytes(), Some(0));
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
    bad_expiry.quotas[0].terms.expires_at = Some(0);
    assert!(Subscription::from_snapshot(bad_expiry).is_err());

    let mut over_quota = base.clone();
    if let Some(quota) = over_quota
        .quotas
        .iter_mut()
        .find(|quota| quota.terms.bytes == Some(10 * GB))
    {
        quota.remaining_bytes = Some(10 * GB + 1);
    }
    assert!(Subscription::from_snapshot(over_quota).is_err());

    let mut mismatched = base.clone();
    if let Some(quota) = mismatched
        .quotas
        .iter_mut()
        .find(|quota| quota.terms.bytes == Some(10 * GB))
    {
        quota.remaining_bytes = Some(5 * GB);
    }
    assert!(Subscription::from_snapshot(mismatched).is_err());

    let mut duplicate = base.clone();
    duplicate.quotas[1].id = duplicate.quotas[0].id;
    assert!(Subscription::from_snapshot(duplicate).is_err());

    let mut duplicate_seq = base.clone();
    duplicate_seq.quotas[1].activation_seq = duplicate_seq.quotas[0].activation_seq;
    assert!(Subscription::from_snapshot(duplicate_seq).is_err());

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
