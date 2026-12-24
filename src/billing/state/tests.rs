use super::*;
use crate::billing::quota::GB;
use crate::billing::time::Schedule;

const H: u64 = 3600;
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

#[test]
fn selection_priority_then_activation_order() {
    let mut s = Subscription::new(1);
    let a = s.activate(quota(10, 30, 5), T0).unwrap();
    let b = s.activate(quota(10, 10, 5), T0).unwrap();
    let c = s.activate(quota(10, 20, 0), T0).unwrap();
    assert_eq!(s.active().unwrap().id(), c);
    s.burn(c, T0).unwrap();
    // a was already started, b is still queued with no expiry.
    assert_eq!(s.active().unwrap().id(), a);
    s.burn(a, T0).unwrap();
    assert_eq!(s.active().unwrap().id(), b);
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
    assert_eq!(s.quota(a).unwrap().remaining_bytes(), 0);
    assert_eq!(s.quota(b).unwrap().remaining_bytes(), GB - 10);
    assert_eq!(s.active().unwrap().id(), b);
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
        gb: 10,
        schedule: Some(sched),
        duration_h: 720,
        device_limit: 0,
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
fn device_limit_excludes_quota() {
    let mut s = Subscription::new(1);
    let p = Quota {
        gb: 10,
        schedule: None,
        duration_h: 10,
        device_limit: 1,
        priority: 0,
        burnable: false,
    };
    s.activate(p, T0).unwrap();
    assert!(s.active().is_some());
    s.set_active_devices(2, T0).unwrap();
    assert!(s.active().is_none());
    s.set_active_devices(1, T0).unwrap();
    assert!(s.active().is_some());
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
    let mut s = Subscription::new(1);
    let p = Quota {
        gb: 10,
        schedule: Some(sched),
        duration_h: 1,
        device_limit: 0,
        priority: 0,
        burnable: false,
    };
    let start = T0 + 15 * H; // inside the window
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
    bad.duration_h = 0;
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
    assert!(s.quotas().iter().all(|p| p.remaining_bytes() == 0));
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

    assert_eq!(
        s.set_active_devices(5, T0 - 1),
        Err(BillingError::ClockWentBackwards)
    );
    assert_eq!(s.active_devices(), 0);
}
