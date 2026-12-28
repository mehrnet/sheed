//! Subscription state: quota selection, consumption and validity accounting.
//!
//! The engine is deliberately event-driven. Bytes are charged to the quota
//! that was active at the previous event; the caller then calls
//! [`Subscription::advance`] at a window/validity/priority/report boundary to
//! settle the delta and re-select. There is no per-packet state and no
//! per-second pricing.

use std::collections::BTreeSet;

use crate::billing::error::BillingError;
use crate::billing::quota::Quota;
use crate::billing::snapshot::{QuotaSnapshot, SNAPSHOT_VERSION, SubscriptionSnapshot};

/// One activated quota.
#[derive(Debug, Clone)]
pub struct QuotaState {
    id: u64,
    terms: Quota,
    activation_seq: u64,
    remaining_bytes: Option<u64>,
    used_bytes: u64,
    burned: bool,
    exhausted: bool,
}

impl QuotaState {
    fn new(id: u64, terms: Quota, seq: u64) -> Result<Self, BillingError> {
        terms.validate()?;
        Ok(QuotaState {
            id,
            terms,
            activation_seq: seq,
            remaining_bytes: terms.bytes,
            used_bytes: 0,
            burned: false,
            exhausted: false,
        })
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn terms(&self) -> &Quota {
        &self.terms
    }

    pub fn expires_at(&self) -> Option<u64> {
        self.terms.expires_at
    }

    pub fn activation_seq(&self) -> u64 {
        self.activation_seq
    }

    pub fn remaining_bytes(&self) -> Option<u64> {
        self.remaining_bytes
    }

    pub fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    pub fn burned(&self) -> bool {
        self.burned
    }

    pub fn exhausted(&self) -> bool {
        self.exhausted
    }

    fn mark_burned(&mut self) {
        self.burned = true;
    }

    fn snapshot(&self) -> QuotaSnapshot {
        QuotaSnapshot {
            id: self.id,
            terms: self.terms,
            activation_seq: self.activation_seq,
            remaining_bytes: self.remaining_bytes,
            used_bytes: self.used_bytes,
            burned: self.burned,
            exhausted: self.exhausted,
        }
    }

    /// Whether this quota can be the selected charge at `now`.
    pub fn is_eligible(&self, now: u64) -> bool {
        if self.burned || self.exhausted {
            return false;
        }
        if self
            .terms
            .expires_at
            .is_some_and(|expires_at| now >= expires_at)
        {
            return false;
        }
        if let Some(s) = &self.terms.schedule
            && !s.is_open(now)
        {
            return false;
        }
        self.remaining_bytes.is_none_or(|remaining| remaining > 0)
    }

    /// Next time the selection *could* change because of this quota.
    pub fn next_event(&self, now: u64) -> Option<u64> {
        if self.burned || self.exhausted {
            return None;
        }
        if self
            .terms
            .expires_at
            .is_some_and(|expires_at| now >= expires_at)
        {
            return None;
        }
        let mut next = self.terms.expires_at.filter(|expires_at| *expires_at > now);
        if let Some(schedule) = &self.terms.schedule {
            let transition = match self.terms.expires_at {
                Some(expires_at) => schedule.next_transition_within(now, expires_at),
                None => schedule.next_transition(now),
            };
            if let Some(transition) = transition
                && transition > now
            {
                next = Some(next.map_or(transition, |current| current.min(transition)));
            }
        }
        next
    }
}

/// A quota charge, aggregated per quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChargeEntry {
    pub quota_id: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChargeReport {
    pub entries: Vec<ChargeEntry>,
    /// Bytes that could not be charged because no quota was eligible.
    pub unconsumed: u64,
}

impl ChargeReport {
    fn add(&mut self, quota_id: u64, bytes: u64) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.quota_id == quota_id) {
            e.bytes += bytes;
        } else {
            self.entries.push(ChargeEntry { quota_id, bytes });
        }
    }

    pub fn total_bytes(&self) -> u64 {
        self.entries
            .iter()
            .fold(0, |acc, e| acc.saturating_add(e.bytes))
    }
}

/// One subscription: its quotas and the selected quota. The subscription ID
/// is assigned by the master.
#[derive(Debug, Clone)]
pub struct Subscription {
    id: u64,
    quotas: Vec<QuotaState>,
    active: Option<usize>,
    last_event_at: u64,
    next_quota_id: u64,
    next_activation_seq: u64,
}

impl Subscription {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            quotas: Vec::new(),
            active: None,
            last_event_at: 0,
            next_quota_id: 0,
            next_activation_seq: 0,
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn quotas(&self) -> &[QuotaState] {
        &self.quotas
    }

    pub fn quota(&self, id: u64) -> Option<&QuotaState> {
        self.quotas.iter().find(|p| p.id == id)
    }

    pub fn active(&self) -> Option<&QuotaState> {
        self.active.and_then(|i| self.quotas.get(i))
    }

    /// Add an already-paid quota at `now`. Its absolute expiry is part of the
    /// quota terms; `None` means it never expires.
    ///
    /// Ordering contract: settle any bytes up to `now` *before* calling this
    /// (see [`Subscription::advance`]); activation must not retroactively
    /// charge bytes to the new quota.
    pub fn activate(&mut self, terms: Quota, now: u64) -> Result<u64, BillingError> {
        if now < self.last_event_at {
            return Err(BillingError::ClockWentBackwards);
        }
        // Validate before touching counters or the quota list: a rejected
        // quota must not consume an id/activation sequence.
        terms.validate()?;
        let id = self.next_quota_id;
        self.next_quota_id = self
            .next_quota_id
            .checked_add(1)
            .ok_or(BillingError::Overflow)?;
        let seq = self.next_activation_seq;
        self.next_activation_seq = self
            .next_activation_seq
            .checked_add(1)
            .ok_or(BillingError::Overflow)?;
        let state = QuotaState::new(id, terms, seq)?;
        self.quotas.push(state);
        self.on_event(now)?;
        Ok(id)
    }

    /// Update the single fixed-billing quota (#0), or create quota #0 when
    /// none exists yet. Passing `None` for a field leaves it unchanged.
    ///
    /// Data capacity changes preserve `used_bytes`; expiry changes are
    /// absolute. A fixed quota that has been burned cannot be edited.
    pub fn set_fixed_quota(
        &mut self,
        bytes: Option<Option<u64>>,
        expires_at: Option<Option<u64>>,
        now: u64,
    ) -> Result<u64, BillingError> {
        if now < self.last_event_at {
            return Err(BillingError::ClockWentBackwards);
        }
        if self.quotas.is_empty() {
            if self.next_quota_id != 0 {
                return Err(BillingError::FixedQuotaInvariant);
            }
            let terms = Quota {
                bytes: bytes.unwrap_or(None),
                expires_at: expires_at.unwrap_or(None),
                schedule: None,
                priority: 0,
                burnable: false,
            };
            return self.activate(terms, now);
        }
        if self.quotas.len() != 1 || self.quotas[0].id != 0 {
            return Err(BillingError::FixedQuotaInvariant);
        }
        let quota = &mut self.quotas[0];
        if quota.burned {
            return Err(BillingError::FixedQuotaBurned);
        }
        let new_terms = Quota {
            bytes: bytes.unwrap_or(quota.terms.bytes),
            expires_at: expires_at.unwrap_or(quota.terms.expires_at),
            ..quota.terms
        };
        new_terms.validate()?;
        let remaining_bytes = new_terms
            .bytes
            .map(|limit| limit.saturating_sub(quota.used_bytes));
        let exhausted = matches!((new_terms.bytes, remaining_bytes), (Some(_), Some(0)));
        quota.terms = new_terms;
        quota.remaining_bytes = remaining_bytes;
        quota.exhausted = exhausted;
        self.on_event(now)?;
        Ok(0)
    }

    /// Reset a quota's usage counter and restore its full remaining allowance.
    ///
    /// Returns the number of used bytes cleared. The quota terms are unchanged;
    /// a burned flag is preserved (burning is an audit event, not usage).
    pub fn reset_quota_usage(&mut self, id: u64, now: u64) -> Result<u64, BillingError> {
        if now < self.last_event_at {
            return Err(BillingError::ClockWentBackwards);
        }
        let Some(quota) = self.quotas.iter_mut().find(|quota| quota.id == id) else {
            return Ok(0);
        };
        let used = quota.used_bytes;
        quota.used_bytes = 0;
        quota.remaining_bytes = quota.terms.bytes;
        quota.exhausted = false;
        self.on_event(now)?;
        Ok(used)
    }

    /// Burn a quota. Remaining quota is forfeited.
    ///
    /// A quota whose minter did not set the `burnable` flag cannot be
    /// burned. Settle bytes up to `now` before calling this.
    pub fn burn(&mut self, id: u64, now: u64) -> Result<bool, BillingError> {
        if now < self.last_event_at {
            return Err(BillingError::ClockWentBackwards);
        }
        let Some(p) = self.quotas.iter_mut().find(|p| p.id == id) else {
            return Ok(false);
        };
        if p.burned || p.exhausted {
            return Ok(false);
        }
        if !p.terms.burnable {
            return Err(BillingError::NotBurnable);
        }
        p.mark_burned();
        self.on_event(now)?;
        Ok(true)
    }

    /// Void a quota as an operator compensation.
    ///
    /// Unlike [`burn`], this bypasses the `burnable` flag: an operator may
    /// revoke a quota that was activated by mistake. The quota is marked
    /// burned so it stops being eligible and the removal stays auditable.
    pub fn void_quota(&mut self, id: u64, now: u64) -> Result<bool, BillingError> {
        if now < self.last_event_at {
            return Err(BillingError::ClockWentBackwards);
        }
        let Some(p) = self.quotas.iter_mut().find(|p| p.id == id) else {
            return Ok(false);
        };
        if p.burned || p.exhausted {
            return Ok(false);
        }
        p.mark_burned();
        self.on_event(now)?;
        Ok(true)
    }

    /// Charge `bytes` to the currently selected quota. This does **not**
    /// advance time; call [`Subscription::advance`] at boundaries.
    pub fn charge(&mut self, mut bytes: u64) -> ChargeReport {
        let mut report = ChargeReport::default();
        while bytes > 0 {
            let Some(index) = self.active else { break };
            let Some(p) = self.quotas.get_mut(index) else {
                break;
            };
            let take = match p.remaining_bytes {
                Some(remaining) => bytes.min(remaining),
                None => bytes,
            };
            if take > 0 {
                if let Some(remaining) = p.remaining_bytes.as_mut() {
                    *remaining -= take;
                    if *remaining == 0 {
                        p.exhausted = true;
                    }
                }
                p.used_bytes = p.used_bytes.saturating_add(take);
                bytes -= take;
                report.add(p.id, take);
            } else {
                p.exhausted = true;
            }
            if bytes == 0 {
                break;
            }
            let old = self.active;
            // Re-select at the interval start. If the selection does not
            // change, no further quota can make progress.
            self.active = self.select(self.last_event_at);
            if self.active == old {
                break;
            }
        }
        report.unconsumed = bytes;
        // The loop exits on `bytes == 0` before re-selecting, which would
        // leave `active` pointing at a quota that was just exhausted.
        // Canonicalize the selection so `active()` is always either an
        // eligible quota or `None`.
        self.active = self.select(self.last_event_at);
        report
    }

    /// Settle bytes that occurred since the previous event, then move time to
    /// `now` and re-select. This is the API the node calls at every event.
    pub fn advance(&mut self, now: u64, bytes: u64) -> Result<ChargeReport, BillingError> {
        if now < self.last_event_at {
            return Err(BillingError::ClockWentBackwards);
        }
        let report = self.charge(bytes);
        self.on_event(now)?;
        Ok(report)
    }

    /// Recompute the active quota. Does not charge anything.
    pub fn on_event(&mut self, now: u64) -> Result<(), BillingError> {
        if now < self.last_event_at {
            return Err(BillingError::ClockWentBackwards);
        }
        self.last_event_at = now;
        self.active = self.select(now);
        Ok(())
    }

    /// Highest-priority eligible quota: `(priority, expires_at, activation_seq)`.
    /// Unlimited expiry sorts after any finite expiry at the same priority.
    pub fn select(&self, now: u64) -> Option<usize> {
        self.quotas
            .iter()
            .enumerate()
            .filter(|(_, p)| p.is_eligible(now))
            .min_by_key(|(_, p)| {
                (
                    p.terms.priority,
                    p.terms.expires_at.unwrap_or(u64::MAX),
                    p.activation_seq,
                )
            })
            .map(|(i, _)| i)
    }

    /// Remaining bytes of the active quota; `None` means unlimited data for
    /// an active quota, `Some(0)` means no active quota.
    pub fn estimated_remaining_bytes(&self) -> Option<u64> {
        match self.active() {
            Some(quota) => quota.remaining_bytes,
            None => Some(0),
        }
    }

    /// Remaining bytes encoded for the node control snapshot. Unlimited data
    /// is represented by `u64::MAX`, which throttling treats as full rate.
    pub fn control_remaining_bytes(&self) -> u64 {
        self.estimated_remaining_bytes().unwrap_or(u64::MAX)
    }

    /// Earliest time the selection could change due to time (window/validity).
    pub fn next_event(&self, now: u64) -> Option<u64> {
        self.quotas.iter().filter_map(|p| p.next_event(now)).min()
    }

    pub fn last_event_at(&self) -> u64 {
        self.last_event_at
    }

    /// Serialize the exact engine state for persistence.
    pub fn snapshot(&self) -> SubscriptionSnapshot {
        SubscriptionSnapshot {
            version: SNAPSHOT_VERSION,
            id: self.id,
            last_event_at: self.last_event_at,
            next_quota_id: self.next_quota_id,
            next_activation_seq: self.next_activation_seq,
            quotas: self.quotas.iter().map(QuotaState::snapshot).collect(),
        }
    }

    /// Rebuild the exact engine state from a persisted snapshot.
    ///
    /// Every invariant the engine relies on is checked here. Corrupt or
    /// tampered state is rejected rather than silently normalized.
    pub fn from_snapshot(snapshot: SubscriptionSnapshot) -> Result<Self, BillingError> {
        if snapshot.version != SNAPSHOT_VERSION {
            return Err(BillingError::UnsupportedSnapshotVersion(snapshot.version));
        }
        let mut quotas = Vec::with_capacity(snapshot.quotas.len());
        let mut ids = BTreeSet::new();
        let mut sequences = BTreeSet::new();

        for quota in snapshot.quotas {
            quota.terms.validate()?;
            if !ids.insert(quota.id) {
                return Err(BillingError::InvalidSnapshot("duplicate quota id"));
            }
            if !sequences.insert(quota.activation_seq) {
                return Err(BillingError::InvalidSnapshot(
                    "duplicate activation sequence",
                ));
            }
            if quota.burned && quota.exhausted {
                return Err(BillingError::InvalidSnapshot(
                    "quota is both burned and exhausted",
                ));
            }
            let exhausted = match (quota.terms.bytes, quota.remaining_bytes) {
                (Some(limit), Some(remaining)) => {
                    if remaining > limit {
                        return Err(BillingError::InvalidSnapshot(
                            "remaining bytes exceed the quota",
                        ));
                    }
                    if remaining != limit.saturating_sub(quota.used_bytes) {
                        return Err(BillingError::InvalidSnapshot(
                            "remaining and used bytes do not match the quota",
                        ));
                    }
                    if quota.exhausted && remaining > 0 {
                        return Err(BillingError::InvalidSnapshot(
                            "exhausted quota still has quota",
                        ));
                    }
                    quota.exhausted || remaining == 0
                }
                (None, None) => {
                    if quota.exhausted {
                        return Err(BillingError::InvalidSnapshot(
                            "unlimited quota cannot be exhausted",
                        ));
                    }
                    false
                }
                _ => {
                    return Err(BillingError::InvalidSnapshot(
                        "quota limit and remaining bytes disagree",
                    ));
                }
            };

            quotas.push(QuotaState {
                id: quota.id,
                terms: quota.terms,
                activation_seq: quota.activation_seq,
                remaining_bytes: quota.remaining_bytes,
                used_bytes: quota.used_bytes,
                burned: quota.burned,
                exhausted,
            });
        }

        if let Some(max_id) = quotas.iter().map(|quota| quota.id).max()
            && snapshot.next_quota_id <= max_id
        {
            return Err(BillingError::InvalidSnapshot(
                "next_quota_id is not ahead of existing quotas",
            ));
        }
        if let Some(max_seq) = quotas.iter().map(|quota| quota.activation_seq).max()
            && snapshot.next_activation_seq <= max_seq
        {
            return Err(BillingError::InvalidSnapshot(
                "next_activation_seq is not ahead of existing quotas",
            ));
        }

        let mut subscription = Subscription {
            id: snapshot.id,
            quotas,
            active: None,
            last_event_at: snapshot.last_event_at,
            next_quota_id: snapshot.next_quota_id,
            next_activation_seq: snapshot.next_activation_seq,
        };
        subscription.active = subscription.select(subscription.last_event_at);
        Ok(subscription)
    }
}

#[cfg(test)]
mod tests;
