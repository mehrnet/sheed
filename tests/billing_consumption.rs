//! End-to-end accounting: nightly lifecycle, spill, preemption, burn and
//! conservation.

use chrono::{TimeZone, Utc};
use sheed::billing::{GB, Quota, Schedule, Subscription};

fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, sec: u32) -> u64 {
    Utc.with_ymd_and_hms(y, m, d, h, min, sec)
        .single()
        .unwrap()
        .timestamp() as u64
}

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

fn nightly(priority: u8) -> Quota {
    Quota {
        gb: 100,
        schedule: Some(Schedule {
            tz_offset_15m: 14,
            days: 0x7f,
            start_slot: 8,
            end_slot: 28,
        }),
        duration_h: 720,
        device_limit: 0,
        priority,
        burnable: true,
    }
}

#[test]
fn nightly_lifecycle_first_and_last_partial_windows() {
    let mut s = Subscription::new(1);
    // 2026-11-05 03:00 Iran = 2026-11-04 23:30 UTC.
    let activation = utc(2026, 11, 4, 23, 30, 0);
    let id = s.activate(nightly(0), activation).unwrap();
    assert_eq!(s.active().unwrap().id(), id);

    // 06:00 Iran, still inside.
    let r = s.advance(utc(2026, 11, 5, 2, 30, 0), GB).unwrap();
    assert_eq!(r.total_bytes(), GB);

    // 07:00 Iran: charge the delta up to the boundary, then close.
    let r = s.advance(utc(2026, 11, 5, 3, 30, 0), 10 * GB).unwrap();
    assert_eq!(r.total_bytes(), 10 * GB);
    assert!(s.active().is_none());

    // Daytime bytes must not be charged.
    let r = s.advance(utc(2026, 11, 5, 12, 0, 0), 5 * GB).unwrap();
    assert_eq!(r.unconsumed, 5 * GB);
    assert_eq!(r.total_bytes(), 0);

    // Next night resumes. The engine attributes bytes to the selection at the
    // start of the interval, so settle time at the window boundary first.
    let next_open = utc(2026, 11, 5, 22, 30, 0); // 2026-11-06 02:00 Iran
    s.advance(next_open, 0).unwrap();
    assert!(s.active().is_some());
    let r = s.advance(next_open + 60, 2 * GB).unwrap();
    assert_eq!(r.total_bytes(), 2 * GB);
    assert_eq!(s.quota(id).unwrap().remaining_bytes(), 87 * GB);

    // Final window on 2026-12-04: 02:00-03:00 Iran is the remainder before
    // validity ends at 03:00 on 2026-12-05.
    let final_start = utc(2026, 12, 4, 22, 30, 0); // 2026-12-05 02:00 Iran
    let validity_end = utc(2026, 12, 4, 23, 30, 0); // 2026-12-05 03:00 Iran
    s.on_event(final_start).unwrap();
    assert!(s.active().is_some());
    let r = s.advance(final_start, GB).unwrap();
    assert_eq!(r.total_bytes(), GB);
    let r = s.advance(validity_end, GB).unwrap();
    assert_eq!(r.total_bytes(), GB);
    assert!(s.active().is_none());
}

#[test]
fn quota_spills_to_the_next_lowest_priority_quota() {
    let mut s = Subscription::new(1);
    let first = s.activate(quota(1, 10, 0), 1_800_000_000).unwrap();
    let second = s.activate(quota(1, 20, 1), 1_800_000_000).unwrap();
    let r = s.charge(GB + 10);
    assert_eq!(r.unconsumed, 0);
    assert_eq!(r.total_bytes(), GB + 10);
    assert_eq!(r.entries.len(), 2);
    assert_eq!(s.quota(first).unwrap().remaining_bytes(), 0);
    assert_eq!(s.quota(second).unwrap().remaining_bytes(), GB - 10);
    assert_eq!(s.active().unwrap().id(), second);
}

#[test]
fn priority_preemption_mid_consumption_settles_the_old_quota() {
    let mut s = Subscription::new(1);
    let slow = s.activate(quota(10, 720, 10), 1_800_000_000).unwrap();
    let first = s.advance(1_800_000_000 + 60, GB).unwrap();
    assert_eq!(first.entries[0].quota_id, slow);
    assert_eq!(s.quota(slow).unwrap().remaining_bytes(), 9 * GB);

    let flash = s.activate(quota(10, 10, 0), 1_800_000_000 + 61).unwrap();
    let second = s.advance(1_800_000_000 + 121, GB).unwrap();
    assert_eq!(second.entries[0].quota_id, flash);
    assert_eq!(s.quota(flash).unwrap().remaining_bytes(), 9 * GB);
    assert_eq!(s.quota(slow).unwrap().remaining_bytes(), 9 * GB);

    // Flash expires; the untouched slow quota resumes.
    s.advance(1_800_000_000 + 61 + 10 * 3600, 0).unwrap();
    assert_eq!(s.active().unwrap().id(), slow);
}

#[test]
fn burn_mid_session_switches_immediately() {
    let mut s = Subscription::new(1);
    let a = s.activate(quota(10, 720, 0), 1_800_000_000).unwrap();
    let b = s.activate(quota(10, 720, 1), 1_800_000_000).unwrap();
    let r = s.advance(1_800_000_000 + 10, GB).unwrap();
    assert_eq!(r.entries[0].quota_id, a);
    s.burn(a, 1_800_000_000 + 10).unwrap();
    assert_eq!(s.active().unwrap().id(), b);
    let r = s.advance(1_800_000_000 + 20, GB).unwrap();
    assert_eq!(r.entries[0].quota_id, b);
}

#[test]
fn validity_end_settles_then_stops() {
    let mut s = Subscription::new(1);
    let id = s.activate(quota(10, 1, 0), 1_800_000_000).unwrap();
    let r = s.advance(1_800_000_000 + 3599, GB).unwrap();
    assert_eq!(r.total_bytes(), GB);
    let r = s.advance(1_800_000_000 + 3600, GB).unwrap();
    assert_eq!(r.total_bytes(), GB);
    assert!(s.active().is_none());
    assert_eq!(s.quota(id).unwrap().remaining_bytes(), 8 * GB);
}

#[test]
fn conservation_of_bytes() {
    let mut s = Subscription::new(1);
    s.activate(quota(5, 720, 10), 1_800_000_000).unwrap();
    s.activate(quota(7, 720, 20), 1_800_000_000).unwrap();

    let mut charged_bytes = 0u64;
    let mut unconsumed = 0u64;
    let mut now = 1_800_000_000u64;
    for step in 0..50u64 {
        now += 60 + step;
        let want = (step + 1) * 23 * 1024 * 1024;
        let r = s.advance(now, want).unwrap();
        assert_eq!(r.total_bytes() + r.unconsumed, want);
        charged_bytes += r.total_bytes();
        unconsumed += r.unconsumed;
    }

    let remaining: u64 = s.quotas().iter().map(|q| q.remaining_bytes()).sum();
    assert_eq!(remaining + charged_bytes, 12 * GB);
    assert_eq!(
        charged_bytes + unconsumed,
        (1..=50).map(|step| step * 23 * 1024 * 1024).sum::<u64>()
    );
    assert!(charged_bytes > 0);
}
