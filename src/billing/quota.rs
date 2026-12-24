//! The self-describing quota carried in a voucher's 16-byte `order_opts`.
//!
//! There is no master-side product catalog: the token *is* the quota. The
//! minter chooses the terms, including priority. The master only validates
//! ranges and enforces them.

use serde::{Deserialize, Serialize};

use crate::billing::error::BillingError;
use crate::billing::time::Schedule;

pub const CONTRACT_ID: u8 = 1;
pub const ORDER_OPTS_LEN: usize = 16;
/// 1 GiB, as used by the quota field.
pub const GB: u64 = 1 << 30;
/// The longest quota validity: one year.
pub const MAX_DURATION_HOURS: u16 = 8760;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quota {
    /// Prepaid data allowance in GiB. At least 1.
    pub gb: u32,
    /// `None` means 24/7; `Some` restricts consumption to the window.
    pub schedule: Option<Schedule>,
    /// Calendar validity in hours, 1..=8760, starting at activation.
    pub duration_h: u16,
    /// Max concurrent devices; 0 = unlimited.
    pub device_limit: u8,
    /// 0 = highest priority. Set by the minter.
    pub priority: u8,
    /// Whether the user may burn the quota before its natural end.
    pub burnable: bool,
}

impl Quota {
    pub fn validate(&self) -> Result<(), BillingError> {
        if self.duration_h == 0 || self.duration_h > MAX_DURATION_HOURS {
            return Err(BillingError::InvalidOrderOpts("duration out of range"));
        }
        if self.gb == 0 {
            return Err(BillingError::InvalidOrderOpts("quota is zero"));
        }
        if let Some(s) = &self.schedule
            && !s.validate()
        {
            return Err(BillingError::InvalidSchedule);
        }
        Ok(())
    }

    pub fn quota_bytes(&self) -> u64 {
        u64::from(self.gb) * GB
    }

    /// Encode the 16-byte `order_opts` v1 layout.
    pub fn encode(&self) -> Result<[u8; ORDER_OPTS_LEN], BillingError> {
        self.validate()?;
        let mut out = [0u8; ORDER_OPTS_LEN];
        out[0] = if self.schedule.is_some() { 1 << 1 } else { 0 }
            | if self.burnable { 1 << 2 } else { 0 };
        if let Some(s) = &self.schedule {
            out[1] = s.tz_offset_15m as u8;
            out[2] = s.days;
            out[3] = s.start_slot;
            out[4] = s.end_slot;
        }
        out[5] = self.device_limit;
        out[6..8].copy_from_slice(&self.duration_h.to_be_bytes());
        out[8..12].copy_from_slice(&self.gb.to_be_bytes());
        out[12] = self.priority;
        Ok(out)
    }

    /// Decode the 16-byte `order_opts` v1 layout.
    ///
    /// Contract v1 reserved kind bit 1 for roaming passes. Roaming was
    /// removed, so those tokens are rejected rather than reinterpreted as
    /// data quotas.
    pub fn decode(contract_id: u8, bytes: &[u8; ORDER_OPTS_LEN]) -> Result<Self, BillingError> {
        if contract_id != CONTRACT_ID {
            return Err(BillingError::UnsupportedContract(contract_id));
        }
        if bytes[13..16] != [0, 0, 0] {
            return Err(BillingError::InvalidOrderOpts(
                "reserved bytes are non-zero",
            ));
        }
        let flags = bytes[0];
        if flags & 0xf8 != 0 {
            return Err(BillingError::InvalidOrderOpts(
                "reserved flags are non-zero",
            ));
        }
        if flags & 1 != 0 {
            return Err(BillingError::InvalidOrderOpts(
                "roaming vouchers are no longer supported",
            ));
        }
        let has_schedule = flags & (1 << 1) != 0;
        let burnable = flags & (1 << 2) != 0;
        let schedule = if has_schedule {
            Some(Schedule {
                tz_offset_15m: bytes[1] as i8,
                days: bytes[2],
                start_slot: bytes[3],
                end_slot: bytes[4],
            })
        } else {
            if bytes[1..5] != [0, 0, 0, 0] {
                return Err(BillingError::InvalidOrderOpts(
                    "schedule disabled but schedule bytes are non-zero",
                ));
            }
            None
        };
        let duration_h = u16::from_be_bytes([bytes[6], bytes[7]]);
        let gb = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let quota = Quota {
            gb,
            schedule,
            duration_h,
            device_limit: bytes[5],
            priority: bytes[12],
            burnable,
        };
        quota.validate()?;
        Ok(quota)
    }
}

#[cfg(test)]
mod tests;
