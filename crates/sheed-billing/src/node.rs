//! Soft multi-node accounting.
//!
//! We deliberately do not hand a subscription's balance to a single node:
//! WireGuard on one node and OpenVPN on another must both work. Instead each
//! node keeps the master's latest remaining snapshot, subtracts every byte it
//! has consumed that the master has not acknowledged yet, and throttles the
//! subscription as that estimate falls.
//!
//! Reports are sequenced. A snapshot echoes the highest report sequence whose
//! bytes are already included in `remaining_bytes`; the node drops exactly
//! those reports and keeps subtracting the rest. This makes the estimate
//! correct across lost, delayed and reordered snapshot deliveries. The worst
//! case is a bounded underestimate while a report is in flight, never an
//! overestimate that would let a node overspend.
//!
//! A partition still permits bounded overdraw: two nodes can spend from the
//! same snapshot. Throttling near exhaustion bounds the damage to roughly the
//! throttle rate times the reporting interval.

use std::collections::VecDeque;

use crate::throttle::ThrottlePolicy;

/// The master's authoritative view of what is left for a subscription.
///
/// A snapshot is delivered **per node**: `remaining_bytes` and `version` are
/// properties of the subscription, but `acked_report_seq` acknowledges that
/// node's own report stream. Two nodes working on the same subscription each
/// receive their own snapshot with the same remaining/version and their own
/// ack sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftSnapshot {
    /// Bytes the master believes are still purchasable by the subscription's
    /// currently selected quota. For a roaming pass the master converts the
    /// remaining balance to bytes at the pass rate.
    pub remaining_bytes: u64,
    /// Monotonically increasing master snapshot version.
    pub version: u64,
    /// Highest report sequence from **this node** already included in
    /// `remaining_bytes`. `0` means no node report has been applied yet.
    pub acked_report_seq: u64,
}

/// A usage report produced by [`NodeEstimate::take_report`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeReport {
    /// Node-local, monotonically increasing report sequence.
    pub seq: u64,
    pub bytes: u64,
}

/// A node's local estimate for one subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEstimate {
    snapshot: SoftSnapshot,
    /// Usage recorded since the last [`NodeEstimate::take_report`].
    unreported_bytes: u64,
    next_report_seq: u64,
    /// Reports sent to the master but not yet acknowledged by a snapshot.
    in_flight: VecDeque<NodeReport>,
    /// Bytes that were in flight before a restart. They are subtracted until
    /// the next authoritative snapshot arrives, but never reported again: the
    /// master may already have charged them.
    reserved_bytes: u64,
}

impl NodeEstimate {
    pub fn new(snapshot: SoftSnapshot) -> Self {
        Self {
            next_report_seq: snapshot.acked_report_seq.saturating_add(1),
            snapshot,
            unreported_bytes: 0,
            in_flight: VecDeque::new(),
            reserved_bytes: 0,
        }
    }

    /// Rebuild an estimate from a persisted node snapshot.
    ///
    /// `reserved_bytes` are reports that were in flight when the node
    /// restarted. They stay reserved locally until the master's next snapshot
    /// proves what it has already charged, so a restart cannot overestimate the
    /// remaining balance.
    pub fn restore(snapshot: SoftSnapshot, unreported_bytes: u64, reserved_bytes: u64) -> Self {
        Self {
            next_report_seq: snapshot.acked_report_seq.saturating_add(1),
            snapshot,
            unreported_bytes,
            in_flight: VecDeque::new(),
            reserved_bytes,
        }
    }

    /// Apply a master snapshot.
    ///
    /// An older version, or one whose ack sequence regresses, is ignored. An
    /// equal version is ignored unless it advances `acked_report_seq`: that is
    /// an ack-only update (the ledger value at this version is unchanged), and
    /// applying it clears acknowledged in-flight reports without moving the
    /// remaining estimate. Returns whether anything was applied.
    pub fn observe(&mut self, snapshot: SoftSnapshot) -> bool {
        if snapshot.version < self.snapshot.version
            || snapshot.acked_report_seq < self.snapshot.acked_report_seq
        {
            return false;
        }
        // Any non-stale snapshot is authoritative for bytes that were in
        // flight across a restart. Clear the reservation even when the
        // version/ack is unchanged, because this is a fresh session.
        let cleared_reservation = self.reserved_bytes > 0;
        self.reserved_bytes = 0;
        let same_version = snapshot.version == self.snapshot.version;
        if same_version && snapshot.acked_report_seq == self.snapshot.acked_report_seq {
            return cleared_reservation;
        }
        if same_version {
            // Keep the existing remaining bytes: at an equal version they are
            // authoritative and must not be replaced by an ack-only update.
            self.snapshot.acked_report_seq = snapshot.acked_report_seq;
        } else {
            self.snapshot = snapshot;
        }
        // A snapshot may acknowledge reports beyond anything we still have
        // (e.g. after a restart). Never let the next report reuse an already
        // acknowledged sequence, or the master would treat it as a duplicate.
        self.next_report_seq = self
            .next_report_seq
            .max(snapshot.acked_report_seq.saturating_add(1));
        while self
            .in_flight
            .front()
            .is_some_and(|r| r.seq <= snapshot.acked_report_seq)
        {
            self.in_flight.pop_front();
        }
        true
    }

    /// Record usage that has not yet been sent to the master.
    pub fn record_usage(&mut self, bytes: u64) {
        self.unreported_bytes = self.unreported_bytes.saturating_add(bytes);
    }

    /// Produce the next usage report. The bytes stay in the local estimate
    /// until a snapshot acknowledges this report sequence.
    ///
    /// The caller must send `seq` to the master and the master must echo it in
    /// `SoftSnapshot::acked_report_seq`.
    pub fn take_report(&mut self) -> NodeReport {
        let seq = self.next_report_seq;
        self.next_report_seq = self.next_report_seq.saturating_add(1);
        let bytes = core::mem::take(&mut self.unreported_bytes);
        if bytes > 0 {
            self.in_flight.push_back(NodeReport { seq, bytes });
        }
        NodeReport { seq, bytes }
    }

    /// Start a new control session (a new epoch).
    ///
    /// In-flight reports are dropped: the master may already have applied
    /// them, and the fresh snapshot is authoritative. Unreported usage and the
    /// last remaining estimate are kept, so a brief control-plane disconnect
    /// does not lose usage or reset throttling.
    pub fn begin_session(&mut self) {
        self.in_flight.clear();
        self.next_report_seq = 1;
        self.snapshot.acked_report_seq = 0;
    }

    /// Reconcile with a control-protocol resync directive.
    ///
    /// Drops acknowledged reports, keeps later reports for retransmission, and
    /// returns the reports that should be resent in order. If the in-flight
    /// queue has a hole (a report was lost before it was sent), the later
    /// reports are dropped rather than charged out of order; this is a bounded
    /// undercharge, never an overcharge.
    pub fn resync(&mut self, acked_report_seq: u64) -> Vec<NodeReport> {
        self.snapshot.acked_report_seq = self.snapshot.acked_report_seq.max(acked_report_seq);
        while self
            .in_flight
            .front()
            .is_some_and(|r| r.seq <= acked_report_seq)
        {
            self.in_flight.pop_front();
        }
        let expected = acked_report_seq.saturating_add(1);
        if self.in_flight.front().is_some_and(|r| r.seq > expected) {
            self.in_flight.clear();
        }
        self.next_report_seq = self.next_report_seq.max(expected);
        self.in_flight.iter().copied().collect()
    }

    /// Best local estimate of what is left for this subscription.
    pub fn estimated_remaining(&self) -> u64 {
        let pending = self
            .in_flight
            .iter()
            .fold(self.unreported_bytes, |acc, r| acc.saturating_add(r.bytes))
            .saturating_add(self.reserved_bytes);
        self.snapshot.remaining_bytes.saturating_sub(pending)
    }

    /// Target rate for the node's kernel meter.
    pub fn rate_bps(&self, policy: &ThrottlePolicy) -> u64 {
        policy.rate_for(self.estimated_remaining())
    }

    pub fn snapshot(&self) -> SoftSnapshot {
        self.snapshot
    }

    pub fn snapshot_version(&self) -> u64 {
        self.snapshot.version
    }

    pub fn unreported_bytes(&self) -> u64 {
        self.unreported_bytes
    }

    /// Bytes sent in reports that the master has not acknowledged yet.
    pub fn in_flight_bytes(&self) -> u64 {
        self.in_flight
            .iter()
            .fold(0, |acc, r| acc.saturating_add(r.bytes))
    }

    pub fn in_flight_len(&self) -> usize {
        self.in_flight.len()
    }

    /// Bytes reserved from a previous process that have not yet been resolved
    /// by an authoritative snapshot.
    pub fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::throttle::ThrottleTier;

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
    fn begin_session_drops_in_flight_but_keeps_unreported_usage() {
        let mut n = NodeEstimate::new(snapshot(1000, 1, 0));
        n.record_usage(300);
        let first = n.take_report();
        assert_eq!(first.seq, 1);
        n.record_usage(50);
        assert_eq!(n.estimated_remaining(), 650);

        n.begin_session();
        assert_eq!(n.in_flight_len(), 0);
        assert_eq!(n.unreported_bytes(), 50);
        assert_eq!(n.estimated_remaining(), 950);
        n.record_usage(10);
        let next = n.take_report();
        assert_eq!(next.seq, 1);
        assert_eq!(next.bytes, 60);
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
}
