use super::*;
use crate::billing::quota::GB;
use crate::billing::time::Schedule;

const H: u64 = 3600;
const T0: u64 = 1_800_000_000;

fn quota(gb: u32, hours: u16, priority: u8) -> Quota {
    Quota {
        bytes: Some(u64::from(gb) * GB),
        expires_at: Some(T0 + u64::from(hours) * H),
        schedule: None,
        priority,
        burnable: true,
    }
}

#[test]
fn selection_priority_then_earliest_expiry_then_sequence() {
    let mut s = Subscription::new(1);
    let later = s.activate(quota(10, 30, 5), T0).unwrap();
    let earlier = s.activate(quota(10, 10, 5), T0).unwrap();
    let urgent = s.activate(quota(10, 20, 0), T0).unwrap();
    assert_eq!(s.active().unwrap().id(), urgent);
    s.burn(urgent, T0).unwrap();
    // Same priority: the quota with the earlier absolute expiry is consumed first.
    assert_eq!(s.active().unwrap().id(), earlier);
    s.burn(earlier, T0).unwrap();
    assert_eq!(s.active().unwrap().id(), later);
}

#[test]
fn same_expiry_falls_back_to_activation_sequence() {
    let mut s = Subscription::new(1);
    let a = s.activate(quota(10, 10, 5), T0).unwrap();
    let b = s.activate(quota(10, 10, 5), T0).unwrap();
    assert_eq!(s.active().unwrap().id(), a);
    s.burn(a, T0).unwrap();
    assert_eq!(s.active().unwrap().id(), b);
}

#[test]
fn quota_spills_to_next_quota() {
    let mut s = Subscription::new(1);
    let a = s.activate(quota(1, 10, 0), T0).unwrap();
    let b = s.activate(quota(1, 20, 1), T0).unwrap();
    let r = s.charge(GB + 10);
    assert_eq!(r.unconsumed, 0);
    assert_eq!(r.total_bytes(), GB + 10);
    assert_eq!(s.quota(a).unwrap().remaining_bytes(), Some(0));
    assert_eq!(s.quota(a).unwrap().used_bytes(), GB);
    assert_eq!(s.quota(b).unwrap().remaining_bytes(), Some(GB - 10));
    assert_eq!(s.active().unwrap().id(), b);
}

#[test]
fn unlimited_data_never_exhausts_and_tracks_usage() {
    let mut s = Subscription::new(1);
    let quota = Quota {
        bytes: None,
        expires_at: None,
        schedule: None,
        priority: 0,
        burnable: false,
    };
    let id = s.activate(quota, T0).unwrap();
    let report = s.charge(GB * 100 + 77);
    assert_eq!(report.unconsumed, 0);
    assert_eq!(report.total_bytes(), GB * 100 + 77);
    let state = s.quota(id).unwrap();
    assert_eq!(state.remaining_bytes(), None);
    assert_eq!(state.used_bytes(), GB * 100 + 77);
    assert!(!state.exhausted());
    assert_eq!(s.estimated_remaining_bytes(), None);
    assert_eq!(s.control_remaining_bytes(), u64::MAX);

    let restored = Subscription::from_snapshot(s.snapshot()).unwrap();
    assert_eq!(restored.quota(id).unwrap().remaining_bytes(), None);
    assert_eq!(restored.quota(id).unwrap().used_bytes(), GB * 100 + 77);
    assert_eq!(restored.estimated_remaining_bytes(), None);
}

#[test]
fn windows_pause_and_resume() {
    // 02:00-07:00 local (+03:30) every day.
    let sched = Schedule {
        tz_offset_15m: 14,
        days: 0x7f,
        start_slot: 8,
        end_slot: 28,
    };
    let mut s = Subscription::new(1);
    let p = Quota {
        bytes: Some(10 * GB),
        expires_at: Some(T0 + 720 * H),
        schedule: Some(sched),
        priority: 0,
        burnable: false,
    };
    s.activate(p, T0).unwrap();
    // T0 is 2027-01-15 08:00 UTC = 11:30 local; closed.
    assert!(s.active().is_none());
    let open = T0 + 15 * H; // 23:00 UTC -> 02:30 next local day
    s.on_event(open).unwrap();
    assert!(s.active().is_some());
    let boundary = open + 4 * H + 1800; // 03:30 UTC -> 07:00 local
    assert_eq!(s.next_event(open), Some(boundary));
    s.on_event(boundary).unwrap();
    assert!(s.active().is_none());
}

#[test]
fn clock_must_move_forward() {
    let mut s = Subscription::new(1);
    s.activate(quota(1, 1, 0), T0).unwrap();
    assert_eq!(s.advance(T0 - 1, 0), Err(BillingError::ClockWentBackwards));
}

#[test]
fn validity_is_calendar_and_ends_mid_window() {
    let sched = Schedule {
        tz_offset_15m: 14,
        days: 0x7f,
        start_slot: 8,
        end_slot: 28,
    };
    let start = T0 + 15 * H; // inside the window
    let p = Quota {
        bytes: Some(10 * GB),
        expires_at: Some(start + H),
        schedule: Some(sched),
        priority: 0,
        burnable: false,
    };
    let mut s = Subscription::new(1);
    s.activate(p, start).unwrap();
    assert!(s.active().is_some());
    let report = s.advance(start + H, 10).unwrap();
    assert_eq!(report.total_bytes(), 10);
    assert!(s.active().is_none());
}

#[test]
fn non_burnable_quota_cannot_be_burned() {
    let mut s = Subscription::new(1);
    let mut p = quota(10, 10, 0);
    p.burnable = false;
    let id = s.activate(p, T0).unwrap();
    assert_eq!(s.burn(id, T0), Err(BillingError::NotBurnable));
    assert!(s.active().is_some());
    assert!(!s.quota(id).unwrap().burned());
}

#[test]
fn operator_can_void_a_non_burnable_quota() {
    let mut s = Subscription::new(1);
    let mut p = quota(10, 10, 0);
    p.burnable = false;
    let id = s.activate(p, T0).unwrap();
    assert_eq!(s.void_quota(id, T0), Ok(true));
    assert!(s.quota(id).unwrap().burned());
    assert!(s.active().is_none());
    assert_eq!(s.void_quota(id, T0), Ok(false));
}

#[test]
fn burning_an_unknown_quota_is_a_no_op() {
    let mut s = Subscription::new(1);
    s.activate(quota(10, 10, 0), T0).unwrap();
    assert_eq!(s.burn(999, T0), Ok(false));
}

#[test]
fn a_rejected_activation_does_not_consume_ids_or_sequence() {
    let mut s = Subscription::new(1);
    let mut bad = quota(10, 10, 0);
    bad.bytes = Some(0);
    assert!(s.activate(bad, T0).is_err());
    assert_eq!(s.quotas().len(), 0);

    let id = s.activate(quota(10, 10, 0), T0).unwrap();
    assert_eq!(id, 0);
    assert_eq!(s.quota(id).unwrap().activation_seq(), 0);
}

#[test]
fn spills_across_more_than_sixty_four_quotas() {
    let mut s = Subscription::new(1);
    for priority in 0..100u8 {
        s.activate(quota(1, 720, priority), T0).unwrap();
    }
    let report = s.charge(100 * GB);
    assert_eq!(report.unconsumed, 0);
    assert_eq!(report.total_bytes(), 100 * GB);
    assert_eq!(report.entries.len(), 100);
    assert!(
        s.quotas()
            .iter()
            .all(|p| p.remaining_bytes() == Some(0) && p.used_bytes() == GB)
    );
    assert!(s.active().is_none());
}

#[test]
fn zero_byte_advance_re_selects_at_the_boundary() {
    let mut s = Subscription::new(1);
    let short = s.activate(quota(10, 1, 0), T0).unwrap();
    let long = s.activate(quota(10, 10, 1), T0).unwrap();
    assert_eq!(s.active().unwrap().id(), short);
    let report = s.advance(T0 + H, 0).unwrap();
    assert_eq!(report.total_bytes(), 0);
    assert_eq!(s.active().unwrap().id(), long);
}

#[test]
fn clock_errors_do_not_mutate_state() {
    let mut s = Subscription::new(1);
    let id = s.activate(quota(10, 10, 0), T0).unwrap();
    let before = s.quota(id).unwrap().remaining_bytes();

    assert_eq!(s.advance(T0 - 1, GB), Err(BillingError::ClockWentBackwards));
    assert_eq!(s.quota(id).unwrap().remaining_bytes(), before);

    assert_eq!(
        s.activate(quota(10, 10, 1), T0 - 1),
        Err(BillingError::ClockWentBackwards)
    );
    assert_eq!(s.quotas().len(), 1);

    assert_eq!(s.burn(id, T0 - 1), Err(BillingError::ClockWentBackwards));
    assert!(!s.quota(id).unwrap().burned());
}

#[test]
fn no_expiry_quota_stays_eligible() {
    let mut s = Subscription::new(1);
    let p = Quota {
        bytes: Some(GB),
        expires_at: None,
        schedule: None,
        priority: 0,
        burnable: false,
    };
    let id = s.activate(p, T0).unwrap();
    s.advance(T0 + 10 * 365 * 24 * H, 10).unwrap();
    assert_eq!(s.active().unwrap().id(), id);
    assert_eq!(s.quota(id).unwrap().remaining_bytes(), Some(GB - 10));
}

#[test]
fn fixed_quota_updates_preserve_used_bytes_and_mutate_terms_in_place() {
    let mut s = Subscription::new(1);
    let first = s
        .set_fixed_quota(Some(Some(1000)), Some(Some(T0 + 100)), T0)
        .unwrap();
    assert_eq!(first, 0);
    s.charge(400);
    assert_eq!(s.quota(0).unwrap().used_bytes(), 400);
    assert_eq!(s.quota(0).unwrap().remaining_bytes(), Some(600));

    s.set_fixed_quota(Some(Some(800)), None, T0 + 1).unwrap();
    let q = s.quota(0).unwrap();
    assert_eq!(q.terms().bytes, Some(800));
    assert_eq!(q.terms().expires_at, Some(T0 + 100));
    assert_eq!(q.used_bytes(), 400);
    assert_eq!(q.remaining_bytes(), Some(400));
    assert!(!q.exhausted());

    s.set_fixed_quota(Some(Some(300)), None, T0 + 2).unwrap();
    let q = s.quota(0).unwrap();
    assert_eq!(q.terms().bytes, Some(300));
    assert_eq!(q.used_bytes(), 400);
    assert_eq!(q.remaining_bytes(), Some(0));
    assert!(q.exhausted());
    assert!(s.active().is_none());

    s.set_fixed_quota(Some(Some(1000)), Some(None), T0 + 3)
        .unwrap();
    let q = s.quota(0).unwrap();
    assert_eq!(q.terms().bytes, Some(1000));
    assert_eq!(q.terms().expires_at, None);
    assert_eq!(q.remaining_bytes(), Some(600));
    assert!(!q.exhausted());
    assert_eq!(s.active().unwrap().id(), 0);

    s.set_fixed_quota(Some(None), None, T0 + 4).unwrap();
    let q = s.quota(0).unwrap();
    assert_eq!(q.terms().bytes, None);
    assert_eq!(q.remaining_bytes(), None);
    assert_eq!(q.used_bytes(), 400);
    assert!(!q.exhausted());
    assert_eq!(s.quotas().len(), 1);
}

#[test]
fn fixed_quota_creation_burn_and_invariant_checks() {
    let mut empty = Subscription::new(1);
    let id = empty.set_fixed_quota(None, None, T0).unwrap();
    assert_eq!(id, 0);
    assert_eq!(empty.quotas().len(), 1);
    assert_eq!(empty.quota(0).unwrap().terms().bytes, None);
    assert_eq!(empty.quota(0).unwrap().terms().expires_at, None);

    empty
        .set_fixed_quota(Some(Some(500)), None, T0 + 1)
        .unwrap();
    assert_eq!(empty.quotas().len(), 1);
    assert_eq!(empty.quota(0).unwrap().terms().bytes, Some(500));

    empty.void_quota(0, T0 + 2).unwrap();
    assert_eq!(
        empty.set_fixed_quota(Some(Some(100)), None, T0 + 3),
        Err(BillingError::FixedQuotaBurned)
    );

    let mut stacked = Subscription::new(2);
    stacked.activate(quota(1, 10, 0), T0).unwrap();
    stacked.activate(quota(1, 10, 1), T0).unwrap();
    assert_eq!(
        stacked.set_fixed_quota(Some(Some(100)), None, T0),
        Err(BillingError::FixedQuotaInvariant)
    );
}
