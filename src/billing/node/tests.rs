use super::*;
use crate::billing::throttle::ThrottleTier;

fn snapshot(remaining_bytes: u64, version: u64, acked_report_seq: u64) -> SoftSnapshot {
    SoftSnapshot {
        remaining_bytes,
        version,
        acked_report_seq,
    }
}

fn policy() -> ThrottlePolicy {
    ThrottlePolicy::new(
        1_000,
        vec![
            ThrottleTier {
                remaining_at_most_bytes: 10,
                rate_bps: 10,
            },
            ThrottleTier {
                remaining_at_most_bytes: 100,
                rate_bps: 100,
            },
        ],
    )
    .unwrap()
}

#[test]
fn estimate_subtracts_unreported_usage() {
    let mut n = NodeEstimate::new(snapshot(1000, 1, 0));
    assert_eq!(n.estimated_remaining(), 1000);
    n.record_usage(200);
    assert_eq!(n.estimated_remaining(), 800);
    n.record_usage(900);
    assert_eq!(n.estimated_remaining(), 0);
    assert_eq!(n.rate_bps(&policy()), 0);
}

#[test]
fn report_stays_pending_until_acknowledged() {
    let mut n = NodeEstimate::new(snapshot(1000, 1, 0));
    n.record_usage(300);
    let report = n.take_report();
    assert_eq!(report, NodeReport { seq: 1, bytes: 300 });
    assert_eq!(n.unreported_bytes(), 0);
    assert_eq!(n.in_flight_bytes(), 300);
    assert_eq!(n.estimated_remaining(), 700);

    // Usage recorded after the report is still subtracted.
    n.record_usage(50);
    assert_eq!(n.estimated_remaining(), 650);

    // The master applied report 1 and reduced the remaining bytes.
    assert!(n.observe(snapshot(700, 2, 1)));
    assert_eq!(n.in_flight_len(), 0);
    assert_eq!(n.unreported_bytes(), 50);
    assert_eq!(n.estimated_remaining(), 650);
}

#[test]
fn partial_ack_keeps_later_reports_pending() {
    let mut n = NodeEstimate::new(snapshot(1000, 1, 0));
    n.record_usage(100);
    let r1 = n.take_report();
    n.record_usage(200);
    let r2 = n.take_report();
    assert_eq!((r1.seq, r1.bytes), (1, 100));
    assert_eq!((r2.seq, r2.bytes), (2, 200));
    assert_eq!(n.estimated_remaining(), 700);

    // Master applied only report 1: remaining 900, report 2 still pending.
    assert!(n.observe(snapshot(900, 2, 1)));
    assert_eq!(n.in_flight_len(), 1);
    assert_eq!(n.in_flight_bytes(), 200);
    assert_eq!(n.estimated_remaining(), 700);

    // Report 2 applied: remaining 700.
    assert!(n.observe(snapshot(700, 3, 2)));
    assert_eq!(n.in_flight_len(), 0);
    assert_eq!(n.estimated_remaining(), 700);
}

#[test]
fn ack_beyond_in_flight_is_harmless() {
    let mut n = NodeEstimate::new(snapshot(1000, 1, 0));
    n.record_usage(100);
    n.take_report();
    // Master claims to have applied a report we never sent (e.g. after a
    // node restart). We drop what we have and trust the authoritative
    // remaining value.
    assert!(n.observe(snapshot(900, 2, 9)));
    assert_eq!(n.in_flight_len(), 0);
    assert_eq!(n.estimated_remaining(), 900);
}

#[test]
fn new_estimate_resumes_after_node_restart() {
    // The node restarted: it only has the latest snapshot and starts its
    // own report sequence at the acked one + 1.
    let mut n = NodeEstimate::new(snapshot(900, 7, 5));
    assert_eq!(n.take_report().seq, 6);
    assert_eq!(n.estimated_remaining(), 900);
}

#[test]
fn stale_or_equal_snapshots_are_ignored() {
    let mut n = NodeEstimate::new(snapshot(1000, 2, 0));
    n.record_usage(100);
    assert!(!n.observe(snapshot(900, 1, 0)));
    assert!(!n.observe(snapshot(900, 2, 0)));
    assert_eq!(n.snapshot_version(), 2);
    assert_eq!(n.unreported_bytes(), 100);
    assert_eq!(n.estimated_remaining(), 900);
}

#[test]
fn ack_regression_is_ignored() {
    let mut n = NodeEstimate::new(snapshot(1000, 2, 3));
    assert!(!n.observe(snapshot(900, 3, 2)));
    assert_eq!(n.snapshot_version(), 2);
    assert_eq!(n.estimated_remaining(), 1000);
}

#[test]
fn equal_version_with_a_higher_ack_clears_in_flight() {
    // The ledger version is already current (e.g. the remaining is zero
    // because another node overdrew it), but this node's report is only
    // now acknowledged.
    let mut n = NodeEstimate::new(snapshot(0, 3, 0));
    n.record_usage(100);
    let report = n.take_report();
    assert_eq!(report.seq, 1);
    assert_eq!(n.estimated_remaining(), 0);
    assert_eq!(n.in_flight_len(), 1);

    assert!(n.observe(snapshot(0, 3, 1)));
    assert_eq!(n.in_flight_len(), 0);
    assert_eq!(n.estimated_remaining(), 0);
    assert!(!n.observe(snapshot(0, 3, 1))); // same ack: no-op
}

#[test]
fn two_nodes_can_overdraw_but_throttle_bounds_the_damage() {
    // Both nodes start from the same snapshot; each spends most of it.
    let start = snapshot(1_000, 1, 0);
    let mut a = NodeEstimate::new(start);
    let mut b = NodeEstimate::new(start);
    a.record_usage(800);
    b.record_usage(800);
    assert_eq!(a.estimated_remaining(), 200);
    assert_eq!(b.estimated_remaining(), 200);
    a.record_usage(200);
    b.record_usage(200);
    assert_eq!(a.estimated_remaining(), 0);
    assert_eq!(b.estimated_remaining(), 0);
    assert_eq!(a.rate_bps(&policy()), 0);
    assert_eq!(b.rate_bps(&policy()), 0);

    // The master's next snapshots converge both nodes to the true value,
    // even though the aggregate is wiped out.
    assert!(a.observe(snapshot(0, 2, 1)));
    assert!(b.observe(snapshot(0, 2, 1)));
    assert_eq!(a.estimated_remaining(), 0);
    assert_eq!(b.estimated_remaining(), 0);
}

#[test]
fn ack_ahead_advances_the_local_report_sequence() {
    let mut n = NodeEstimate::new(snapshot(1000, 1, 0));
    // The master is already at report 7 for this node (e.g. the node
    // restarted and reused an old snapshot).
    assert!(n.observe(snapshot(900, 2, 7)));
    n.record_usage(100);
    let report = n.take_report();
    assert_eq!(report.seq, 8);
    assert_eq!(n.in_flight_len(), 1);
    // A later ack of 7 must not drop report 8.
    assert!(n.observe(snapshot(800, 3, 7)));
    assert_eq!(n.in_flight_len(), 1);
    assert_eq!(n.estimated_remaining(), 700);
    // Only an ack of 8 settles it.
    assert!(n.observe(snapshot(700, 4, 8)));
    assert_eq!(n.in_flight_len(), 0);
    assert_eq!(n.estimated_remaining(), 700);
}

#[test]
fn begin_session_reserves_in_flight_until_a_snapshot() {
    let mut n = NodeEstimate::new(snapshot(1000, 1, 0));
    n.record_usage(300);
    let first = n.take_report();
    assert_eq!(first.seq, 1);
    n.record_usage(50);
    assert_eq!(n.estimated_remaining(), 650);

    n.begin_session();
    assert_eq!(n.in_flight_len(), 0);
    assert_eq!(n.unreported_bytes(), 50);
    assert_eq!(n.reserved_bytes(), 300);
    assert_eq!(n.estimated_remaining(), 650);
    n.record_usage(10);
    let next = n.take_report();
    assert_eq!(next.seq, 1);
    assert_eq!(next.bytes, 60);
    assert_eq!(n.estimated_remaining(), 640);

    // The reconnect snapshot is authoritative and clears the reservation.
    assert!(n.observe(snapshot(700, 2, 0)));
    assert_eq!(n.reserved_bytes(), 0);
    assert_eq!(n.estimated_remaining(), 640);
}

#[test]
fn resync_retransmits_unacknowledged_reports_in_order() {
    let mut n = NodeEstimate::new(snapshot(1000, 1, 0));
    n.record_usage(100);
    let r1 = n.take_report();
    n.record_usage(200);
    let r2 = n.take_report();
    n.record_usage(300);
    let r3 = n.take_report();
    assert_eq!((r1.seq, r2.seq, r3.seq), (1, 2, 3));

    let pending = n.resync(1);
    assert_eq!(pending, vec![r2, r3]);
    assert_eq!(n.in_flight_len(), 2);
    // The old snapshot still counts r1 as unacknowledged until the next
    // authoritative snapshot arrives, so the estimate is conservative.
    assert_eq!(n.estimated_remaining(), 500);
}

#[test]
fn resync_ahead_drops_everything_and_advances_the_sequence() {
    let mut n = NodeEstimate::new(snapshot(1000, 1, 0));
    n.record_usage(100);
    let _r1 = n.take_report();
    n.record_usage(100);
    let _r2 = n.take_report();

    assert!(n.resync(2).is_empty());
    assert_eq!(n.in_flight_len(), 0);
    assert_eq!(n.estimated_remaining(), 1000);
    n.record_usage(10);
    assert_eq!(n.take_report().seq, 3);
}

#[test]
fn resync_with_a_lost_report_never_charges_out_of_order() {
    let mut n = NodeEstimate::new(snapshot(1000, 1, 0));
    // A hole at sequence 1: only report 2 survived. The node must drop it
    // rather than let the master charge it out of order.
    n.in_flight.push_back(NodeReport { seq: 2, bytes: 100 });
    assert!(n.resync(0).is_empty());
    assert_eq!(n.in_flight_len(), 0);
    assert_eq!(n.estimated_remaining(), 1000);
    // The next report starts at the expected sequence.
    n.record_usage(10);
    assert_eq!(n.take_report().seq, 1);
}

#[test]
fn restored_in_flight_bytes_are_reserved_until_a_snapshot() {
    let mut n = NodeEstimate::restore(snapshot(1_000, 7, 3), 100, 200);
    assert_eq!(n.estimated_remaining(), 700);
    assert_eq!(n.reserved_bytes(), 200);
    n.begin_session();
    assert_eq!(n.take_report().seq, 1);
    assert_eq!(n.estimated_remaining(), 700);
    // A fresh authoritative snapshot clears the restart reservation. The
    // report taken above is still in flight, so it remains subtracted.
    assert!(n.observe(snapshot(1_000, 7, 0)));
    assert_eq!(n.reserved_bytes(), 0);
    assert_eq!(n.estimated_remaining(), 900);
    assert!(n.observe(snapshot(700, 8, 1)));
    assert_eq!(n.estimated_remaining(), 700);
}

#[test]
fn throttling_uses_the_local_estimate() {
    let mut n = NodeEstimate::new(snapshot(1_000, 1, 0));
    assert_eq!(n.rate_bps(&policy()), 1_000);
    n.record_usage(950);
    assert_eq!(n.estimated_remaining(), 50);
    assert_eq!(n.rate_bps(&policy()), 100);
    n.record_usage(40);
    assert_eq!(n.estimated_remaining(), 10);
    assert_eq!(n.rate_bps(&policy()), 10);
    n.record_usage(10);
    assert_eq!(n.rate_bps(&policy()), 0);
}
