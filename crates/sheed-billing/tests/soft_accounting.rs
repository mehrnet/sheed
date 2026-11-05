//! Soft multi-node accounting against a real `Subscription` ledger.
//!
//! The master owns the authoritative ledger. Each node holds a snapshot and
//! subtracts its own in-flight usage. We test convergence, overdraw bounding,
//! stale snapshots, and the throttle tiers.

use sheed_billing::{
    Amount, GB, NodeEstimate, Package, SoftSnapshot, Subscription, ThrottlePolicy, ThrottleTier,
};

const MIB: u64 = 1024 * 1024;
const T0: u64 = 1_800_000_000;

fn snapshot(remaining_bytes: u64, version: u64, acked_report_seq: u64) -> SoftSnapshot {
    SoftSnapshot {
        remaining_bytes,
        version,
        acked_report_seq,
    }
}

fn quota(gb: u32, hours: u16, priority: u8) -> Package {
    Package {
        amount: Amount::Quota { gb },
        schedule: None,
        duration_h: hours,
        device_limit: 0,
        priority,
        burnable: false,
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

fn policy() -> ThrottlePolicy {
    ThrottlePolicy::new(
        1_000_000_000,
        vec![
            ThrottleTier {
                remaining_at_most_bytes: 64 * MIB,
                rate_bps: 1_000_000,
            },
            ThrottleTier {
                remaining_at_most_bytes: 256 * MIB,
                rate_bps: 10_000_000,
            },
            ThrottleTier {
                remaining_at_most_bytes: GB,
                rate_bps: 100_000_000,
            },
        ],
    )
    .unwrap()
}

#[test]
fn two_nodes_report_and_converge() {
    let mut sub = Subscription::new(1);
    let id = sub.activate(quota(1, 720, 0), T0).unwrap();

    let mut a = NodeEstimate::new(snapshot(GB, 1, 0));
    let mut b = NodeEstimate::new(snapshot(GB, 1, 0));

    a.record_usage(300 * MIB);
    b.record_usage(300 * MIB);
    assert_eq!(a.estimated_remaining(), 724 * MIB);
    assert_eq!(b.estimated_remaining(), 724 * MIB);

    // Node A reports first. The master applies its bytes and sends a snapshot
    // that acknowledges report 1.
    let report_a = a.take_report();
    let charged_a = sub.advance(T0 + 10, report_a.bytes).unwrap();
    assert_eq!(charged_a.total_bytes(), 300 * MIB);
    let remaining = sub.package(id).unwrap().remaining_bytes();
    assert_eq!(remaining, 724 * MIB);
    assert!(a.observe(snapshot(remaining, 2, report_a.seq)));
    assert_eq!(a.estimated_remaining(), 724 * MIB);

    // Node B reports. Its snapshot is corrected to the true remaining.
    let report_b = b.take_report();
    let charged_b = sub.advance(T0 + 20, report_b.bytes).unwrap();
    assert_eq!(charged_b.total_bytes(), 300 * MIB);
    let remaining = sub.package(id).unwrap().remaining_bytes();
    assert_eq!(remaining, 424 * MIB);
    assert!(b.observe(snapshot(remaining, 2, report_b.seq)));
    assert_eq!(b.estimated_remaining(), 424 * MIB);

    // A's snapshot did not include B's report, so it is stale but still safe
    // (it overestimates by exactly the bytes B consumed). The next broadcast
    // converges it.
    assert_eq!(a.estimated_remaining(), 724 * MIB);
    assert!(a.observe(snapshot(remaining, 3, report_a.seq)));
    assert_eq!(a.estimated_remaining(), 424 * MIB);
    assert_eq!(a.estimated_remaining(), b.estimated_remaining());
}

#[test]
fn overdraw_is_bounded_and_the_master_never_overcharges() {
    let mut sub = Subscription::new(2);
    let id = sub.activate(quota(1, 720, 0), T0).unwrap();

    let mut a = NodeEstimate::new(snapshot(GB, 1, 0));
    let mut b = NodeEstimate::new(snapshot(GB, 1, 0));

    // Both nodes independently spend 800 MiB from the same 1 GiB snapshot.
    a.record_usage(800 * MIB);
    b.record_usage(800 * MIB);
    let report_a = a.take_report();
    let report_b = b.take_report();

    let charged_a = sub.advance(T0 + 10, report_a.bytes).unwrap();
    assert_eq!(charged_a.total_bytes(), 800 * MIB);
    assert_eq!(sub.package(id).unwrap().remaining_bytes(), 224 * MIB);

    // B's report arrives second. The ledger accepts only the 224 MiB that is
    // actually left and reports the rest as unconsumed.
    let charged_b = sub.advance(T0 + 20, report_b.bytes).unwrap();
    assert_eq!(charged_b.total_bytes(), 224 * MIB);
    assert_eq!(charged_b.unconsumed, 576 * MIB);
    assert_eq!(sub.package(id).unwrap().remaining_bytes(), 0);

    // Both nodes are corrected to zero on their next snapshot.
    assert!(b.observe(snapshot(0, 2, report_b.seq)));
    assert!(a.observe(snapshot(0, 3, report_a.seq)));
    assert_eq!(a.rate_bps(&policy()), 0);
    assert_eq!(b.rate_bps(&policy()), 0);
}

#[test]
fn in_flight_reports_lower_the_estimate_until_acknowledged() {
    let mut sub = Subscription::new(3);
    let id = sub.activate(quota(1, 720, 0), T0).unwrap();
    let mut node = NodeEstimate::new(snapshot(GB, 1, 0));

    node.record_usage(400 * MIB);
    assert_eq!(node.estimated_remaining(), 624 * MIB);
    let report = node.take_report();
    // Taking the report does not make the bytes disappear locally.
    assert_eq!(node.estimated_remaining(), 624 * MIB);
    assert_eq!(node.in_flight_bytes(), 400 * MIB);

    let charged = sub.advance(T0 + 10, report.bytes).unwrap();
    assert_eq!(charged.total_bytes(), 400 * MIB);
    let remaining = sub.package(id).unwrap().remaining_bytes();
    assert_eq!(remaining, 624 * MIB);

    // Before the ack, the node faithfully subtracts its in-flight usage from
    // the old snapshot and lands on the same number the master will send.
    node.record_usage(24 * MIB);
    assert_eq!(node.estimated_remaining(), 600 * MIB);

    assert!(node.observe(snapshot(remaining, 2, report.seq)));
    assert_eq!(node.in_flight_len(), 0);
    // The 24 MiB recorded after the report is still unreported.
    assert_eq!(node.unreported_bytes(), 24 * MIB);
    assert_eq!(node.estimated_remaining(), 600 * MIB);
}

#[test]
fn stale_and_out_of_order_snapshots_never_raise_the_estimate() {
    let mut node = NodeEstimate::new(snapshot(4 * GB, 5, 3));
    node.record_usage(GB);
    assert_eq!(node.estimated_remaining(), 3 * GB);

    assert!(!node.observe(snapshot(2 * GB, 4, 3))); // older version
    assert!(!node.observe(snapshot(2 * GB, 5, 3))); // equal version
    assert!(!node.observe(snapshot(2 * GB, 6, 2))); // ack regression
    assert_eq!(node.estimated_remaining(), 3 * GB);

    assert!(node.observe(snapshot(2 * GB, 6, 3)));
    assert_eq!(node.estimated_remaining(), GB);
}

#[test]
fn throttling_tiers_follow_the_local_estimate() {
    let policy = policy();
    let mut node = NodeEstimate::new(snapshot(4 * GB, 1, 0));
    assert_eq!(node.rate_bps(&policy), 1_000_000_000);

    node.record_usage(4 * GB - 200 * MIB);
    assert_eq!(node.estimated_remaining(), 200 * MIB);
    assert_eq!(node.rate_bps(&policy), 10_000_000);

    node.record_usage(150 * MIB);
    assert_eq!(node.estimated_remaining(), 50 * MIB);
    assert_eq!(node.rate_bps(&policy), 1_000_000);

    node.record_usage(50 * MIB);
    assert_eq!(node.estimated_remaining(), 0);
    assert_eq!(node.rate_bps(&policy), 0);
}

#[test]
fn roaming_snapshots_are_the_masters_byte_estimate() {
    let mut sub = Subscription::with_balance(4, 1000); // 1000 centi
    let id = sub.activate(roaming(500, 720, 0), T0).unwrap();
    let initial = sub.estimated_remaining_bytes();
    assert!(initial > 2 * GB);

    let mut node = NodeEstimate::new(snapshot(initial, 1, 0));
    node.record_usage(GB);
    let report = node.take_report();

    let charged = sub.advance(T0 + 10, GB).unwrap();
    assert_eq!(charged.total_bytes(), GB);
    assert_eq!(charged.total_centi(), 500);
    assert_eq!(sub.balance_centi(), 500);

    let remaining = sub.estimated_remaining_bytes();
    assert!(remaining < initial);
    assert_eq!(sub.package(id).unwrap().remaining_bytes(), 0);

    // The master converts the remaining balance to bytes at the pass rate.
    node.observe(snapshot(remaining, 2, report.seq));
    assert_eq!(node.estimated_remaining(), remaining);
    assert_eq!(node.unreported_bytes(), 0);
}
