//! Subscription state: package selection, consumption and balance accounting.
//!
//! The engine is deliberately event-driven. Bytes are charged to the package
//! that was active at the previous event; the caller then calls
//! [`Subscription::advance`] at a window/validity/priority/report boundary to
//! settle the delta and re-select. There is no per-packet state and no
//! per-second pricing.

use std::collections::BTreeSet;

use crate::error::BillingError;
use crate::package::{Amount, GB, Package};
use crate::snapshot::{PackageSnapshot, SNAPSHOT_VERSION, SubscriptionSnapshot};

/// One activated package.
#[derive(Debug, Clone)]
pub struct PackageState {
    id: u64,
    terms: Package,
    activated_at: u64,
    expires_at: u64,
    activation_seq: u64,
    remaining_bytes: u64,
    roam_remainder_num: u64,
    burned: bool,
    exhausted: bool,
}

impl PackageState {
    fn new(id: u64, terms: Package, seq: u64) -> Result<Self, BillingError> {
        terms.validate()?;
        let remaining_bytes = terms.quota_bytes().unwrap_or(0);
        Ok(PackageState {
            id,
            terms,
            // Queued packages have no validity clock until they are selected.
            activated_at: 0,
            expires_at: u64::MAX,
            activation_seq: seq,
            remaining_bytes,
            roam_remainder_num: 0,
            burned: false,
            exhausted: false,
        })
    }

    /// Whether this package is still waiting for its first activation.
    pub fn queued(&self) -> bool {
        self.expires_at == u64::MAX
    }

    pub fn started(&self) -> bool {
        !self.queued()
    }

    /// Start the validity clock. No-op for a package that already started.
    fn start(&mut self, now: u64) {
        if !self.queued() {
            return;
        }
        let seconds = u64::from(self.terms.duration_h) * 3600;
        self.activated_at = now;
        self.expires_at = now.saturating_add(seconds);
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn terms(&self) -> &Package {
        &self.terms
    }

    pub fn activated_at(&self) -> u64 {
        self.activated_at
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn activation_seq(&self) -> u64 {
        self.activation_seq
    }

    pub fn remaining_bytes(&self) -> u64 {
        self.remaining_bytes
    }

    pub fn roam_remainder_num(&self) -> u64 {
        self.roam_remainder_num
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

    fn snapshot(&self) -> PackageSnapshot {
        PackageSnapshot {
            id: self.id,
            terms: self.terms.clone(),
            activated_at: self.activated_at,
            expires_at: self.expires_at,
            activation_seq: self.activation_seq,
            remaining_bytes: self.remaining_bytes,
            roam_remainder_num: self.roam_remainder_num,
            burned: self.burned,
            exhausted: self.exhausted,
        }
    }

    /// Whether this package can be the selected charge at `now`.
    pub fn is_eligible(&self, now: u64, balance_centi: u64, active_devices: u32) -> bool {
        if self.burned || self.exhausted {
            return false;
        }
        if self.started() && (now < self.activated_at || now >= self.expires_at) {
            return false;
        }
        if let Some(s) = &self.terms.schedule
            && !s.is_open(now)
        {
            return false;
        }
        if self.terms.device_limit != 0 && active_devices > u32::from(self.terms.device_limit) {
            return false;
        }
        match self.terms.amount {
            Amount::Quota { .. } => self.remaining_bytes > 0,
            Amount::Roaming { centi_per_gb } => {
                balance_centi > 0
                    && affordable_bytes(balance_centi, centi_per_gb, self.roam_remainder_num) >= 1
            }
        }
    }

    /// Next time the selection *could* change because of this package.
    pub fn next_event(&self, now: u64) -> Option<u64> {
        if self.burned || self.exhausted {
            return None;
        }
        if self.queued() {
            // No validity clock yet. A schedule can still change whether the
            // package is eligible to start.
            return self
                .terms
                .schedule
                .as_ref()
                .and_then(|schedule| schedule.next_transition(now));
        }
        if now >= self.expires_at {
            return None;
        }
        if now < self.activated_at {
            return Some(self.activated_at);
        }
        let mut next = self.expires_at;
        if let Some(s) = &self.terms.schedule
            && let Some(t) = s.next_transition_within(now, self.expires_at)
        {
            next = next.min(t);
        }
        (next > now).then_some(next)
    }
}

/// A package charge, aggregated per package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChargeEntry {
    pub package_id: u64,
    pub bytes: u64,
    /// Balance units (centi-units) consumed. Zero for quota packages.
    pub centi: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChargeReport {
    pub entries: Vec<ChargeEntry>,
    /// Bytes that could not be charged because no package was eligible.
    pub unconsumed: u64,
}

impl ChargeReport {
    fn add(&mut self, package_id: u64, bytes: u64, centi: u64) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.package_id == package_id) {
            e.bytes += bytes;
            e.centi += centi;
        } else {
            self.entries.push(ChargeEntry {
                package_id,
                bytes,
                centi,
            });
        }
    }

    pub fn total_bytes(&self) -> u64 {
        self.entries
            .iter()
            .fold(0, |acc, e| acc.saturating_add(e.bytes))
    }

    pub fn total_centi(&self) -> u64 {
        self.entries
            .iter()
            .fold(0, |acc, e| acc.saturating_add(e.centi))
    }
}

/// One subscription: packages, the shared roaming balance, and the selected
/// package. The subscription ID is assigned by the master.
#[derive(Debug, Clone)]
pub struct Subscription {
    id: u64,
    packages: Vec<PackageState>,
    balance_centi: u64,
    active: Option<usize>,
    last_event_at: u64,
    active_devices: u32,
    next_package_id: u64,
    next_activation_seq: u64,
}

impl Subscription {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            packages: Vec::new(),
            balance_centi: 0,
            active: None,
            last_event_at: 0,
            active_devices: 0,
            next_package_id: 0,
            next_activation_seq: 0,
        }
    }

    pub fn with_balance(id: u64, balance_centi: u64) -> Self {
        let mut s = Self::new(id);
        s.balance_centi = balance_centi;
        s
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn balance_centi(&self) -> u64 {
        self.balance_centi
    }

    pub fn packages(&self) -> &[PackageState] {
        &self.packages
    }

    pub fn package(&self, id: u64) -> Option<&PackageState> {
        self.packages.iter().find(|p| p.id == id)
    }

    pub fn active(&self) -> Option<&PackageState> {
        self.active.and_then(|i| self.packages.get(i))
    }

    pub fn active_devices(&self) -> u32 {
        self.active_devices
    }

    /// Add an already-paid package at `now`. Validity starts now.
    ///
    /// Ordering contract: settle any bytes up to `now` *before* calling this
    /// (see [`Subscription::advance`]); activation must not retroactively
    /// charge bytes to the new package.
    pub fn activate(&mut self, terms: Package, now: u64) -> Result<u64, BillingError> {
        if now < self.last_event_at {
            return Err(BillingError::ClockWentBackwards);
        }
        // Validate before touching counters or the package list: a rejected
        // package must not consume an id/activation sequence.
        terms.validate()?;
        let id = self.next_package_id;
        self.next_package_id = self
            .next_package_id
            .checked_add(1)
            .ok_or(BillingError::Overflow)?;
        let seq = self.next_activation_seq;
        self.next_activation_seq = self
            .next_activation_seq
            .checked_add(1)
            .ok_or(BillingError::Overflow)?;
        let state = PackageState::new(id, terms, seq)?;
        self.packages.push(state);
        self.on_event(now)?;
        Ok(id)
    }

    /// Burn a package. Remaining quota/budget is forfeited.
    ///
    /// A package whose minter did not set the `burnable` flag cannot be
    /// burned. Settle bytes up to `now` before calling this.
    pub fn burn(&mut self, id: u64, now: u64) -> Result<bool, BillingError> {
        if now < self.last_event_at {
            return Err(BillingError::ClockWentBackwards);
        }
        let Some(p) = self.packages.iter_mut().find(|p| p.id == id) else {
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

    /// Void a package as an operator compensation.
    ///
    /// Unlike [`burn`], this bypasses the `burnable` flag: an operator may
    /// revoke a package that was activated by mistake. The package is marked
    /// burned so it stops being eligible and the removal stays auditable.
    pub fn void_package(&mut self, id: u64, now: u64) -> Result<bool, BillingError> {
        if now < self.last_event_at {
            return Err(BillingError::ClockWentBackwards);
        }
        let Some(p) = self.packages.iter_mut().find(|p| p.id == id) else {
            return Ok(false);
        };
        if p.burned || p.exhausted {
            return Ok(false);
        }
        p.mark_burned();
        self.on_event(now)?;
        Ok(true)
    }

    /// Credit the subscription balance (external/admin adjustment).
    ///
    /// Settle bytes up to `now` before calling this.
    pub fn credit(&mut self, centi: u64, now: u64) -> Result<(), BillingError> {
        if now < self.last_event_at {
            return Err(BillingError::ClockWentBackwards);
        }
        self.balance_centi = self
            .balance_centi
            .checked_add(centi)
            .ok_or(BillingError::Overflow)?;
        self.on_event(now)
    }

    /// Debit the subscription balance (external/admin adjustment).
    ///
    /// The balance may not go below zero; the whole operation is rejected.
    /// Settle bytes up to `now` before calling this.
    pub fn debit(&mut self, centi: u64, now: u64) -> Result<(), BillingError> {
        if now < self.last_event_at {
            return Err(BillingError::ClockWentBackwards);
        }
        self.balance_centi = self
            .balance_centi
            .checked_sub(centi)
            .ok_or(BillingError::InsufficientBalance)?;
        self.on_event(now)
    }

    /// Update the concurrent device count and re-evaluate package eligibility.
    pub fn set_active_devices(&mut self, devices: u32, now: u64) -> Result<(), BillingError> {
        if now < self.last_event_at {
            return Err(BillingError::ClockWentBackwards);
        }
        self.active_devices = devices;
        self.on_event(now)
    }

    /// Charge `bytes` to the currently selected package. This does **not**
    /// advance time; call [`Subscription::advance`] at boundaries.
    pub fn charge(&mut self, mut bytes: u64) -> ChargeReport {
        let mut report = ChargeReport::default();
        while bytes > 0 {
            let Some(index) = self.active else { break };
            let Some(p) = self.packages.get_mut(index) else {
                break;
            };
            match p.terms.amount {
                Amount::Quota { .. } => {
                    let take = bytes.min(p.remaining_bytes);
                    if take > 0 {
                        p.remaining_bytes -= take;
                        bytes -= take;
                        report.add(p.id, take, 0);
                        if p.remaining_bytes == 0 {
                            p.exhausted = true;
                        }
                    } else {
                        p.exhausted = true;
                    }
                }
                Amount::Roaming { centi_per_gb } => {
                    let affordable =
                        affordable_bytes(self.balance_centi, centi_per_gb, p.roam_remainder_num);
                    let take = bytes.min(affordable);
                    if take > 0 {
                        let (cost, new_remainder) =
                            roaming_cost(centi_per_gb, p.roam_remainder_num, take);
                        debug_assert!(cost <= self.balance_centi);
                        p.roam_remainder_num = new_remainder;
                        self.balance_centi = self.balance_centi.saturating_sub(cost);
                        bytes -= take;
                        report.add(p.id, take, cost);
                    }
                }
            }
            if bytes == 0 {
                break;
            }
            let old = self.active;
            // Re-select at the interval start. If the selection does not
            // change, no further package can make progress.
            self.active = self.select_and_start(self.last_event_at);
            if self.active == old {
                break;
            }
        }
        report.unconsumed = bytes;
        // The loop exits on `bytes == 0` before re-selecting, which would
        // leave `active` pointing at a package that was just exhausted.
        // Canonicalize the selection so `active()` is always either an
        // eligible package or `None`.
        self.active = self.select_and_start(self.last_event_at);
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

    /// Recompute the active package. Does not charge anything.
    pub fn on_event(&mut self, now: u64) -> Result<(), BillingError> {
        if now < self.last_event_at {
            return Err(BillingError::ClockWentBackwards);
        }
        self.last_event_at = now;
        self.active = self.select_and_start(now);
        Ok(())
    }

    /// Select the next package and start its validity clock if it was queued.
    fn select_and_start(&mut self, now: u64) -> Option<usize> {
        let index = self.select(now)?;
        if self.packages[index].queued() {
            self.packages[index].start(now);
        }
        Some(index)
    }

    /// Highest-priority eligible package: `(priority, expires_at, activation_seq)`.
    /// Queued packages have `expires_at = u64::MAX`, so a started package is
    /// preferred; when only queued packages remain, the oldest one starts.
    pub fn select(&self, now: u64) -> Option<usize> {
        self.packages
            .iter()
            .enumerate()
            .filter(|(_, p)| p.is_eligible(now, self.balance_centi, self.active_devices))
            .min_by_key(|(_, p)| (p.terms.priority, p.expires_at, p.activation_seq))
            .map(|(i, _)| i)
    }

    /// Oldest eligible package by priority/activation sequence, ignoring
    /// expiry. Used to migrate v1 snapshots to the queued model.
    fn select_oldest(&self, now: u64) -> Option<usize> {
        self.packages
            .iter()
            .enumerate()
            .filter(|(_, p)| p.is_eligible(now, self.balance_centi, self.active_devices))
            .min_by_key(|(_, p)| (p.terms.priority, p.activation_seq))
            .map(|(i, _)| i)
    }

    /// Bytes the active package can still buy (quota, or balance at the
    /// roaming rate). Used by the throttle and by lease planning.
    /// Remaining bytes for one billing package id.
    pub fn package_remaining_bytes(&self, package_id: u64) -> Option<u64> {
        self.packages
            .iter()
            .find(|package| package.id == package_id)
            .map(|package| {
                if package.burned || package.exhausted {
                    0
                } else {
                    package.remaining_bytes
                }
            })
    }

    pub fn estimated_remaining_bytes(&self) -> u64 {
        match self.active() {
            Some(p) => match p.terms.amount {
                Amount::Quota { .. } => p.remaining_bytes,
                Amount::Roaming { centi_per_gb } => {
                    affordable_bytes(self.balance_centi, centi_per_gb, p.roam_remainder_num)
                }
            },
            None => 0,
        }
    }

    /// Earliest time the selection could change due to time (window/validity).
    pub fn next_event(&self, now: u64) -> Option<u64> {
        self.packages.iter().filter_map(|p| p.next_event(now)).min()
    }

    pub fn last_event_at(&self) -> u64 {
        self.last_event_at
    }

    /// Serialize the exact engine state for persistence.
    pub fn snapshot(&self) -> SubscriptionSnapshot {
        SubscriptionSnapshot {
            version: SNAPSHOT_VERSION,
            id: self.id,
            balance_centi: self.balance_centi,
            last_event_at: self.last_event_at,
            active_devices: self.active_devices,
            next_package_id: self.next_package_id,
            next_activation_seq: self.next_activation_seq,
            packages: self.packages.iter().map(PackageState::snapshot).collect(),
        }
    }

    /// Rebuild the exact engine state from a persisted snapshot.
    ///
    /// Every invariant the engine relies on is checked here. Corrupt or
    /// tampered state is rejected rather than silently normalized, except for
    /// the one canonical case of a quota package at zero that was persisted
    /// without the `exhausted` bit.
    pub fn from_snapshot(snapshot: SubscriptionSnapshot) -> Result<Self, BillingError> {
        if snapshot.version != 1 && snapshot.version != SNAPSHOT_VERSION {
            return Err(BillingError::UnsupportedSnapshotVersion(snapshot.version));
        }

        let mut packages = Vec::with_capacity(snapshot.packages.len());
        let mut ids = BTreeSet::new();
        let mut sequences = BTreeSet::new();

        for package in snapshot.packages {
            package.terms.validate()?;
            if !ids.insert(package.id) {
                return Err(BillingError::InvalidSnapshot("duplicate package id"));
            }
            if !sequences.insert(package.activation_seq) {
                return Err(BillingError::InvalidSnapshot(
                    "duplicate activation sequence",
                ));
            }
            let queued = package.activated_at == 0 || package.expires_at == u64::MAX;
            if queued {
                if package.activated_at != 0 || package.expires_at != u64::MAX {
                    return Err(BillingError::InvalidSnapshot(
                        "incomplete queued package state",
                    ));
                }
            } else {
                if package.activated_at > snapshot.last_event_at {
                    return Err(BillingError::InvalidSnapshot(
                        "package activated after the last event",
                    ));
                }
                let seconds = u64::from(package.terms.duration_h) * 3600;
                let expected = package
                    .activated_at
                    .checked_add(seconds)
                    .ok_or(BillingError::Overflow)?;
                if package.expires_at != expected {
                    return Err(BillingError::InvalidSnapshot(
                        "expiry does not match activation plus duration",
                    ));
                }
            }
            if package.burned && package.exhausted {
                return Err(BillingError::InvalidSnapshot(
                    "package is both burned and exhausted",
                ));
            }

            let (remaining_bytes, exhausted) = match package.terms.amount {
                Amount::Quota { .. } => {
                    let quota = package
                        .terms
                        .quota_bytes()
                        .expect("quota amount has a quota");
                    if package.remaining_bytes > quota {
                        return Err(BillingError::InvalidSnapshot(
                            "remaining bytes exceed the quota",
                        ));
                    }
                    if package.roam_remainder_num != 0 {
                        return Err(BillingError::InvalidSnapshot(
                            "quota package has a roaming remainder",
                        ));
                    }
                    if package.exhausted && package.remaining_bytes > 0 {
                        return Err(BillingError::InvalidSnapshot(
                            "exhausted package still has quota",
                        ));
                    }
                    (
                        package.remaining_bytes,
                        package.exhausted || package.remaining_bytes == 0,
                    )
                }
                Amount::Roaming { .. } => {
                    if package.remaining_bytes != 0 {
                        return Err(BillingError::InvalidSnapshot("roaming pass has a quota"));
                    }
                    if package.roam_remainder_num >= GB {
                        return Err(BillingError::InvalidSnapshot(
                            "roaming remainder is out of range",
                        ));
                    }
                    if package.exhausted {
                        return Err(BillingError::InvalidSnapshot(
                            "roaming pass cannot be exhausted",
                        ));
                    }
                    (0, false)
                }
            };

            packages.push(PackageState {
                id: package.id,
                terms: package.terms,
                activated_at: package.activated_at,
                expires_at: package.expires_at,
                activation_seq: package.activation_seq,
                remaining_bytes,
                roam_remainder_num: package.roam_remainder_num,
                burned: package.burned,
                exhausted,
            });
        }

        if let Some(max_id) = packages.iter().map(|package| package.id).max()
            && snapshot.next_package_id <= max_id
        {
            return Err(BillingError::InvalidSnapshot(
                "next_package_id is not ahead of existing packages",
            ));
        }
        if let Some(max_seq) = packages.iter().map(|package| package.activation_seq).max()
            && snapshot.next_activation_seq <= max_seq
        {
            return Err(BillingError::InvalidSnapshot(
                "next_activation_seq is not ahead of existing packages",
            ));
        }

        let mut subscription = Subscription {
            id: snapshot.id,
            packages,
            balance_centi: snapshot.balance_centi,
            active: None,
            last_event_at: snapshot.last_event_at,
            active_devices: snapshot.active_devices,
            next_package_id: snapshot.next_package_id,
            next_activation_seq: snapshot.next_activation_seq,
        };
        if snapshot.version == 1 {
            // v1 started every package's clock at grant time. Keep the oldest
            // eligible package active and queue the rest so their validity
            // starts only when they are actually selected.
            let active = subscription.select_oldest(subscription.last_event_at);
            for (index, package) in subscription.packages.iter_mut().enumerate() {
                if Some(index) != active {
                    package.activated_at = 0;
                    package.expires_at = u64::MAX;
                }
            }
        }
        subscription.active = subscription.select_and_start(subscription.last_event_at);
        Ok(subscription)
    }
}

/// Maximum number of bytes a roaming balance can buy at `rate_centi_per_gb`,
/// carrying `remainder_num` of the previously charged fraction (in units of
/// `rate * bytes` modulo GiB).
///
/// The charge is `floor(rate * bytes / GiB)`, so the affordable count is the
/// largest `take` with `floor((remainder_num + rate * take) / GiB) <= balance`.
pub fn affordable_bytes(balance_centi: u64, rate_centi_per_gb: u32, remainder_num: u64) -> u64 {
    if balance_centi == 0 || rate_centi_per_gb == 0 {
        return 0;
    }
    debug_assert!(remainder_num < GB);
    let gib = u128::from(GB);
    let numerator = (u128::from(balance_centi) + 1) * gib - 1 - u128::from(remainder_num);
    let take = numerator / u128::from(rate_centi_per_gb);
    u64::try_from(take).unwrap_or(u64::MAX)
}

/// Cost in centi-units for `bytes` at a roaming rate, carrying the fractional
/// byte remainder so repeated small charges do not lose or double charge.
pub fn roaming_cost(rate_centi_per_gb: u32, remainder_num: u64, bytes: u64) -> (u64, u64) {
    let numerator = u128::from(remainder_num) + u128::from(rate_centi_per_gb) * u128::from(bytes);
    (
        u64::try_from(numerator / u128::from(GB)).unwrap_or(u64::MAX),
        (numerator % u128::from(GB)) as u64,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::Schedule;

    const H: u64 = 3600;
    const T0: u64 = 1_800_000_000;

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
    fn quota_spills_to_next_package() {
        let mut s = Subscription::new(1);
        let a = s.activate(quota(1, 10, 0), T0).unwrap();
        let b = s.activate(quota(1, 20, 1), T0).unwrap();
        let r = s.charge(GB + 10);
        assert_eq!(r.unconsumed, 0);
        assert_eq!(r.total_bytes(), GB + 10);
        assert_eq!(s.package(a).unwrap().remaining_bytes(), 0);
        assert_eq!(s.package(b).unwrap().remaining_bytes(), GB - 10);
        assert_eq!(s.active().unwrap().id(), b);
    }

    #[test]
    fn roaming_cost_is_exact_and_remaindered() {
        let (c1, r1) = roaming_cost(500, 0, GB / 2);
        assert_eq!(c1, 250);
        assert_eq!(r1, 0);
        let (c2, r2) = roaming_cost(500, r1, 1);
        assert_eq!((c2, r2), (0, 500));
        let (c3, r3) = roaming_cost(500, r2, GB - 1);
        assert_eq!(c3, 500);
        assert_eq!(r3, 0);
    }

    #[test]
    fn roaming_drains_balance_and_then_quota() {
        let mut s = Subscription::with_balance(1, 1000); // enough for 2 GiB at 500/GiB
        let pass = s.activate(roaming(500, 10, 0), T0).unwrap();
        let q = s.activate(quota(10, 10, 1), T0).unwrap();
        let pass_bytes = affordable_bytes(1000, 500, 0);
        let r = s.charge(3 * GB);
        assert_eq!(r.unconsumed, 0);
        assert_eq!(r.total_bytes(), 3 * GB);
        assert_eq!(s.balance_centi(), 0);
        assert_eq!(s.package(pass).unwrap().remaining_bytes(), 0);
        assert_eq!(
            s.package(q).unwrap().remaining_bytes(),
            10 * GB - (3 * GB - pass_bytes)
        );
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
        let p = Package {
            amount: Amount::Quota { gb: 10 },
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
        let _ = p;
    }

    #[test]
    fn device_limit_excludes_package() {
        let mut s = Subscription::new(1);
        let p = Package {
            amount: Amount::Quota { gb: 10 },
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
        let p = Package {
            amount: Amount::Quota { gb: 10 },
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
    fn non_burnable_package_cannot_be_burned() {
        let mut s = Subscription::new(1);
        let mut p = quota(10, 10, 0);
        p.burnable = false;
        let id = s.activate(p, T0).unwrap();
        assert_eq!(s.burn(id, T0), Err(BillingError::NotBurnable));
        assert!(s.active().is_some());
        assert!(!s.package(id).unwrap().burned());
    }

    #[test]
    fn operator_can_void_a_non_burnable_package() {
        let mut s = Subscription::new(1);
        let mut p = quota(10, 10, 0);
        p.burnable = false;
        let id = s.activate(p, T0).unwrap();
        assert_eq!(s.void_package(id, T0), Ok(true));
        assert!(s.package(id).unwrap().burned());
        assert!(s.active().is_none());
        assert_eq!(s.void_package(id, T0), Ok(false));
    }

    #[test]
    fn burning_an_unknown_package_is_a_no_op() {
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
        assert_eq!(s.packages().len(), 0);

        let id = s.activate(quota(10, 10, 0), T0).unwrap();
        assert_eq!(id, 0);
        assert_eq!(s.package(id).unwrap().activation_seq(), 0);
    }

    #[test]
    fn spills_across_more_than_sixty_four_packages() {
        let mut s = Subscription::new(1);
        for priority in 0..100u8 {
            s.activate(quota(1, 720, priority), T0).unwrap();
        }
        let report = s.charge(100 * GB);
        assert_eq!(report.unconsumed, 0);
        assert_eq!(report.total_bytes(), 100 * GB);
        assert_eq!(report.entries.len(), 100);
        assert!(s.packages().iter().all(|p| p.remaining_bytes() == 0));
        assert!(s.active().is_none());
    }

    #[test]
    fn credit_overflow_is_rejected() {
        let mut s = Subscription::with_balance(1, u64::MAX);
        assert_eq!(s.credit(1, T0), Err(BillingError::Overflow));
        assert_eq!(s.balance_centi(), u64::MAX);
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
        let before = s.package(id).unwrap().remaining_bytes();

        assert_eq!(s.advance(T0 - 1, GB), Err(BillingError::ClockWentBackwards));
        assert_eq!(s.package(id).unwrap().remaining_bytes(), before);

        assert_eq!(
            s.activate(quota(10, 10, 1), T0 - 1),
            Err(BillingError::ClockWentBackwards)
        );
        assert_eq!(s.packages().len(), 1);

        assert_eq!(s.credit(100, T0 - 1), Err(BillingError::ClockWentBackwards));
        assert_eq!(s.balance_centi(), 0);

        assert_eq!(s.burn(id, T0 - 1), Err(BillingError::ClockWentBackwards));
        assert!(!s.package(id).unwrap().burned());

        assert_eq!(
            s.set_active_devices(5, T0 - 1),
            Err(BillingError::ClockWentBackwards)
        );
        assert_eq!(s.active_devices(), 0);
    }
}

#[cfg(test)]
mod debit_tests {
    use super::*;

    const T0: u64 = 1_800_000_000;

    #[test]
    fn debit_subtracts_and_rejects_overdraft() {
        let mut subscription = Subscription::with_balance(1, 100);
        subscription.debit(40, T0).unwrap();
        assert_eq!(subscription.balance_centi(), 60);
        assert_eq!(
            subscription.debit(61, T0),
            Err(BillingError::InsufficientBalance)
        );
        assert_eq!(subscription.balance_centi(), 60);
        subscription.debit(60, T0).unwrap();
        assert_eq!(subscription.balance_centi(), 0);
    }
}
