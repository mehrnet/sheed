//! Soft multi-node accounting.
//!
//! We deliberately do not hand a subscription's quota to a single node:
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

use crate::billing::throttle::ThrottlePolicy;

/// The master's authoritative view of what is left for a subscription.
///
/// A snapshot is delivered **per node**: `remaining_bytes` and `version` are
/// properties of the subscription, but `acked_report_seq` acknowledges that
/// node's own report stream. Two nodes working on the same subscription each
/// receive their own snapshot with the same remaining/version and their own
/// ack sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftSnapshot {
    /// Bytes the master believes are still chargeable by the subscription's
    /// currently selected quota.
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
    /// remaining quota.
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
        // Reports that were in flight when the connection dropped stay
        // reserved until the first authoritative snapshot of the new session
        // (or process restart) resolves them. This prevents an immediate
        // optimistic reclaim of bytes the master may have charged.
        let in_flight = self.in_flight_bytes();
        self.reserved_bytes = self.reserved_bytes.saturating_add(in_flight);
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
mod tests;
