//! Selection order: explicit priority, earliest expiry, windows, validity,
//! burn, device limits and roaming eligibility.

use sheed_billing::{Amount, Package, Schedule, Subscription};

const H: u64 = 3600;
const T0: u64 = 1_800_000_000; // 2027-01-15 08:00 UTC, 11:30 Iran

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
        burnable: true,
    }
}

fn nightly(priority: u8) -> Package {
    Package {
        amount: Amount::Quota { gb: 100 },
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
fn priority_zero_preempts_and_restores() {
    let mut s = Subscription::new(1);
    let slow = s.activate(quota(100, 720, 10), T0).unwrap();
    let flash = s.activate(quota(10, 10, 0), T0 + 1).unwrap();
    assert_eq!(s.active().unwrap().id(), flash);
    s.advance(T0 + 1 + 10 * H, 0).unwrap();
    assert_eq!(s.active().unwrap().id(), slow);
}

#[test]
fn same_priority_queues_until_active_ends() {
    let mut s = Subscription::new(1);
    let long = s.activate(quota(100, 30 * 24, 5), T0).unwrap();
    let short = s.activate(quota(100, 10 * 24, 5), T0).unwrap();
    assert_eq!(s.active().unwrap().id(), long);
    assert!(s.package(short).unwrap().queued());
    s.burn(long, T0).unwrap();
    assert_eq!(s.active().unwrap().id(), short);
    assert!(s.package(short).unwrap().started());
}

#[test]
fn later_package_queues_until_active_ends() {
    let mut s = Subscription::new(1);
    let long = s.activate(quota(100, 30 * 24, 5), T0).unwrap();
    let short = s.activate(quota(100, 10, 5), T0 + H).unwrap();
    assert_eq!(s.active().unwrap().id(), long);
    assert!(s.package(short).unwrap().queued());
    s.burn(long, T0 + H).unwrap();
    assert_eq!(s.active().unwrap().id(), short);
}

#[test]
fn equal_expiry_uses_activation_sequence() {
    let mut s = Subscription::new(1);
    let first = s.activate(quota(10, 10, 5), T0).unwrap();
    let second = s.activate(quota(10, 10, 5), T0).unwrap();
    assert_eq!(s.active().unwrap().id(), first);
    s.burn(first, T0).unwrap();
    assert_eq!(s.active().unwrap().id(), second);
}

#[test]
fn windowed_package_pauses_and_preempts_an_all_day_package() {
    let mut s = Subscription::new(1);
    let windowed = s.activate(nightly(0), T0).unwrap(); // closed at 11:30 Iran
    let all_day = s.activate(quota(100, 720, 1), T0).unwrap();
    assert_eq!(s.active().unwrap().id(), all_day);

    // 22:30 UTC = 02:00 Iran the next day; the nightly window opens.
    let open = 1_800_000_000 + 14 * H + 1800; // 2027-01-15 22:30 UTC
    s.on_event(open).unwrap();
    assert_eq!(s.active().unwrap().id(), windowed);

    // 03:30 UTC = 07:00 Iran; the nightly window closes (five hours later).
    let close = open + 5 * H;
    s.on_event(close).unwrap();
    assert_eq!(s.active().unwrap().id(), all_day);
}

#[test]
fn validity_end_switches_to_next_package() {
    let mut s = Subscription::new(1);
    let short = s.activate(quota(10, 1, 0), T0).unwrap();
    let long = s.activate(quota(10, 10, 1), T0).unwrap();
    assert_eq!(s.active().unwrap().id(), short);
    let report = s.advance(T0 + H, 10).unwrap();
    assert_eq!(report.total_bytes(), 10);
    assert_eq!(s.active().unwrap().id(), long);
}

#[test]
fn device_limit_excludes_packages() {
    let mut s = Subscription::new(1);
    let mut p = quota(10, 10, 0);
    p.device_limit = 1;
    s.activate(p, T0).unwrap();
    assert!(s.active().is_some());
    s.set_active_devices(2, T0).unwrap();
    assert!(s.active().is_none());
    s.set_active_devices(1, T0).unwrap();
    assert!(s.active().is_some());
}

#[test]
fn device_limit_falls_back_and_restores() {
    let mut s = Subscription::new(1);
    let mut limited = quota(10, 10, 0);
    limited.device_limit = 1;
    let limited_id = s.activate(limited, T0).unwrap();
    let unlimited_id = s.activate(quota(10, 10, 1), T0).unwrap();
    assert_eq!(s.active().unwrap().id(), limited_id);

    s.set_active_devices(2, T0).unwrap();
    assert_eq!(s.active().unwrap().id(), unlimited_id);

    s.set_active_devices(1, T0).unwrap();
    assert_eq!(s.active().unwrap().id(), limited_id);
}

#[test]
fn roaming_pass_competes_by_priority() {
    // Prepaid first by explicit minter priority.
    let mut s = Subscription::with_balance(1, 10_000);
    s.activate(roaming(500, 720, 20), T0).unwrap();
    let prepaid = s.activate(quota(10, 720, 10), T0).unwrap();
    assert_eq!(s.active().unwrap().id(), prepaid);

    // A discounted roaming pass can be deliberately higher priority.
    let mut s = Subscription::with_balance(2, 10_000);
    let pass = s.activate(roaming(500, 720, 0), T0).unwrap();
    s.activate(quota(10, 720, 10), T0).unwrap();
    assert_eq!(s.active().unwrap().id(), pass);
}

#[test]
fn no_package_after_expiry() {
    let mut s = Subscription::new(1);
    s.activate(quota(10, 1, 0), T0).unwrap();
    s.advance(T0 + H, 0).unwrap();
    assert!(s.active().is_none());
    assert_eq!(s.estimated_remaining_bytes(), 0);
}

#[test]
fn activation_is_immediate() {
    let mut s = Subscription::new(1);
    s.activate(quota(10, 10, 10), T0).unwrap();
    let p = s.activate(quota(10, 10, 0), T0 + 1).unwrap();
    assert_eq!(s.active().unwrap().id(), p);
}
