//! Calendar and consumption-window arithmetic.
//!
//! All timestamps are Unix seconds (UTC). A package's schedule is evaluated in
//! its own fixed UTC offset stored in 15-minute units. There is no DST: the
//! minter chooses the offset, and Iran (+03:30) has no DST in any case.

use serde::{Deserialize, Serialize};

/// One 15-minute slot, in seconds.
pub const SLOT_SECONDS: i64 = 900;
pub const DAY_SECONDS: i64 = 86_400;
pub const MIN_TZ_OFFSET_15M: i8 = -48; // -12:00
pub const MAX_TZ_OFFSET_15M: i8 = 56; // +14:00

/// A recurring daily window on a day-of-week bitmask.
///
/// `days`: Monday = bit 0 ... Sunday = bit 6.
/// `start_slot` 0..=95, `end_slot` 1..=96, end-exclusive; `start > end` wraps
/// over midnight and the day bit belongs to the day the window starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    pub tz_offset_15m: i8,
    pub days: u8,
    pub start_slot: u8,
    pub end_slot: u8,
}

impl Schedule {
    pub fn validate(&self) -> bool {
        (MIN_TZ_OFFSET_15M..=MAX_TZ_OFFSET_15M).contains(&self.tz_offset_15m)
            && self.days != 0
            && self.days & 0x80 == 0
            && self.start_slot <= 95
            && (1..=96).contains(&self.end_slot)
            && self.start_slot != self.end_slot
    }

    #[inline]
    pub fn offset_seconds(&self) -> i64 {
        i64::from(self.tz_offset_15m) * SLOT_SECONDS
    }

    /// Whether the window is open at Unix time `now`.
    pub fn is_open(&self, now: u64) -> bool {
        let local = now as i64 + self.offset_seconds();
        let day = local.div_euclid(DAY_SECONDS);
        let sod = local.rem_euclid(DAY_SECONDS);
        let start = i64::from(self.start_slot) * SLOT_SECONDS;
        let end = i64::from(self.end_slot) * SLOT_SECONDS;
        if start < end {
            day_selected(self.days, day) && sod >= start && sod < end
        } else {
            (sod >= start && day_selected(self.days, day))
                || (sod < end && day_selected(self.days, day - 1))
        }
    }

    /// The first instant strictly after `now` at which [`Self::is_open`]
    /// changes. Returns `None` for a window that is open permanently
    /// (all days, 00:00–24:00).
    ///
    /// A boundary between two adjacent open days (e.g. Thursday's 24:00
    /// window ending exactly when Friday's begins) is **not** a transition:
    /// the window remains open continuously. Only instants where openness
    /// actually flips are returned.
    pub fn next_transition(&self, now: u64) -> Option<u64> {
        if self.days == 0x7f && self.start_slot == 0 && self.end_slot == 96 {
            return None;
        }
        let offset = self.offset_seconds();
        let local_now = now as i64 + offset;
        let day = local_now.div_euclid(DAY_SECONDS);
        let mut best: Option<i64> = None;
        // A window can start yesterday and close today, so begin one day back.
        for d in (day - 1)..=(day + 8) {
            if !day_selected(self.days, d) {
                continue;
            }
            let start = d * DAY_SECONDS + i64::from(self.start_slot) * SLOT_SECONDS - offset;
            let mut end = d * DAY_SECONDS + i64::from(self.end_slot) * SLOT_SECONDS - offset;
            if self.start_slot > self.end_slot {
                end += DAY_SECONDS;
            }
            for candidate in [start, end] {
                if candidate <= now as i64 || best.is_some_and(|b| candidate >= b) {
                    continue;
                }
                let at = candidate as u64;
                // Consider only instants where the state actually flips.
                if self.is_open(at) != self.is_open(at.saturating_sub(1)) {
                    best = Some(candidate);
                }
            }
        }
        best.map(|t| t as u64)
    }

    /// Next open/close instant clamped to `[now, valid_until)`.
    ///
    /// Returns `None` when the interval is empty (`valid_until <= now`).
    /// Used by the package state to schedule the next evaluation.
    pub fn next_transition_within(&self, now: u64, valid_until: u64) -> Option<u64> {
        if valid_until <= now {
            return None;
        }
        match self.next_transition(now) {
            Some(t) if t < valid_until => Some(t),
            _ => Some(valid_until),
        }
    }
}

#[inline]
fn day_selected(days: u8, days_since_epoch: i64) -> bool {
    let dow = day_of_week(days_since_epoch);
    days & (1u8 << dow) != 0
}

/// Monday = 0, ..., Sunday = 6. 1970-01-01 was a Thursday.
#[inline]
pub fn day_of_week(days_since_epoch: i64) -> u8 {
    ((days_since_epoch + 3).rem_euclid(7)) as u8
}
