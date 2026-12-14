//! Calendar/window tests against real UTC dates.

use chrono::{TimeZone, Utc};
use sheed::billing::Schedule;

fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, sec: u32) -> u64 {
    Utc.with_ymd_and_hms(y, m, d, h, min, sec)
        .single()
        .unwrap()
        .timestamp() as u64
}

fn night() -> Schedule {
    // 02:00-07:00 every day, Iran +03:30.
    Schedule {
        tz_offset_15m: 14,
        days: 0x7f,
        start_slot: 8,
        end_slot: 28,
    }
}

#[test]
fn night_window_boundaries() {
    let s = night();
    // 2026-11-05 02:00 Iran = 2026-11-04 22:30 UTC.
    assert!(!s.is_open(utc(2026, 11, 4, 22, 29, 59)));
    assert!(s.is_open(utc(2026, 11, 4, 22, 30, 0)));
    assert!(s.is_open(utc(2026, 11, 5, 3, 29, 59))); // 06:59:59 Iran
    assert!(!s.is_open(utc(2026, 11, 5, 3, 30, 0))); // 07:00 Iran
    assert!(!s.is_open(utc(2026, 11, 5, 12, 0, 0)));
}

#[test]
fn next_transition_is_the_window_end() {
    let s = night();
    let t = utc(2026, 11, 4, 23, 0, 0); // 02:30 Iran
    let end = utc(2026, 11, 5, 3, 30, 0); // 07:00 Iran
    assert_eq!(s.next_transition(t), Some(end));
    assert!(s.is_open(t));
    assert!(!s.is_open(end));
    assert_eq!(s.next_transition(end), Some(utc(2026, 11, 5, 22, 30, 0)));
}

#[test]
fn weekend_is_thursday_and_friday() {
    // 2026-11-05 is Thursday.
    let s = Schedule {
        tz_offset_15m: 0,
        days: 0x18, // Thursday (bit 3), Friday (bit 4)
        start_slot: 0,
        end_slot: 96,
    };
    assert!(s.is_open(utc(2026, 11, 5, 0, 0, 0)));
    assert!(s.is_open(utc(2026, 11, 5, 23, 59, 59)));
    assert!(s.is_open(utc(2026, 11, 6, 12, 0, 0)));
    assert!(!s.is_open(utc(2026, 11, 7, 0, 0, 0))); // Saturday
    // The Thursday window rolls into Friday and ends at Saturday 00:00.
    assert_eq!(
        s.next_transition(utc(2026, 11, 5, 12, 0, 0)),
        Some(utc(2026, 11, 7, 0, 0, 0))
    );
}

#[test]
fn weekmiddle_tuesday() {
    // 2026-11-03 is Tuesday.
    let s = Schedule {
        tz_offset_15m: 0,
        days: 0x02,
        start_slot: 0,
        end_slot: 96,
    };
    assert!(!s.is_open(utc(2026, 11, 2, 12, 0, 0))); // Monday
    assert!(s.is_open(utc(2026, 11, 3, 12, 0, 0)));
    assert_eq!(
        s.next_transition(utc(2026, 11, 2, 12, 0, 0)),
        Some(utc(2026, 11, 3, 0, 0, 0))
    );
}

#[test]
fn overnight_window_uses_the_start_day_bit() {
    // Monday 22:00 -> Tuesday 02:00.
    let s = Schedule {
        tz_offset_15m: 0,
        days: 0x01,     // Monday
        start_slot: 88, // 22:00
        end_slot: 8,    // 02:00
    };
    assert!(!s.is_open(utc(2026, 11, 2, 21, 59, 59)));
    assert!(s.is_open(utc(2026, 11, 2, 22, 0, 0)));
    assert!(s.is_open(utc(2026, 11, 3, 1, 59, 59)));
    assert!(!s.is_open(utc(2026, 11, 3, 2, 0, 0)));
    // Tuesday 01:00 is still Monday's window; Tuesday itself is not selected.
    assert!(!s.is_open(utc(2026, 11, 3, 22, 0, 0)));
    assert_eq!(
        s.next_transition(utc(2026, 11, 2, 23, 0, 0)),
        Some(utc(2026, 11, 3, 2, 0, 0))
    );
}

#[test]
fn negative_and_quarter_offsets() {
    // -05:00, 02:00-07:00 local => 07:00-12:00 UTC.
    let s = Schedule {
        tz_offset_15m: -20,
        days: 0x7f,
        start_slot: 8,
        end_slot: 28,
    };
    assert!(s.is_open(utc(2026, 11, 5, 7, 0, 0)));
    assert!(s.is_open(utc(2026, 11, 5, 11, 59, 59)));
    assert!(!s.is_open(utc(2026, 11, 5, 12, 0, 0)));

    // +05:45 (Nepal) 02:00 local = 20:15 UTC previous day.
    let s = Schedule {
        tz_offset_15m: 23,
        days: 0x7f,
        start_slot: 8,
        end_slot: 28,
    };
    assert!(s.is_open(utc(2026, 11, 4, 20, 15, 0)));
    assert!(!s.is_open(utc(2026, 11, 4, 20, 14, 59)));
}

#[test]
fn quarter_hour_slots() {
    // 02:15-06:45.
    let s = Schedule {
        tz_offset_15m: 0,
        days: 0x7f,
        start_slot: 9,
        end_slot: 27,
    };
    assert!(!s.is_open(utc(2026, 11, 5, 2, 14, 59)));
    assert!(s.is_open(utc(2026, 11, 5, 2, 15, 0)));
    assert!(s.is_open(utc(2026, 11, 5, 6, 44, 59)));
    assert!(!s.is_open(utc(2026, 11, 5, 6, 45, 0)));
}

#[test]
fn permanent_all_day_has_no_transition() {
    let s = Schedule {
        tz_offset_15m: 14,
        days: 0x7f,
        start_slot: 0,
        end_slot: 96,
    };
    assert!(s.is_open(utc(2020, 1, 1, 0, 0, 0)));
    assert!(s.is_open(utc(2030, 1, 1, 0, 0, 0)));
    assert_eq!(s.next_transition(utc(2026, 11, 5, 0, 0, 0)), None);
}

#[test]
fn validity_end_clamping_helper() {
    let s = night();
    let now = utc(2026, 11, 4, 23, 0, 0); // inside
    let validity_end = utc(2026, 11, 5, 0, 0, 0); // before the window end
    assert_eq!(
        s.next_transition_within(now, validity_end),
        Some(validity_end)
    );
    assert_eq!(s.next_transition_within(validity_end, validity_end), None);
}
