//! The self-describing package carried in a voucher's 16-byte `order_opts`.
//!
//! There is no master-side product catalog: the token *is* the package. The
//! minter chooses the terms, including priority. The master only validates
//! ranges and enforces them.

use serde::{Deserialize, Serialize};

use crate::error::BillingError;
use crate::time::Schedule;

pub const CONTRACT_ID: u8 = 1;
pub const ORDER_OPTS_LEN: usize = 16;
/// 1 GiB, as used by the quota field.
pub const GB: u64 = 1 << 30;
/// The longest package validity: one year.
pub const MAX_DURATION_HOURS: u16 = 8760;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Amount {
    /// Prepaid data allowance. `gb` is at least 1.
    Quota { gb: u32 },
    /// Roaming tariff: centi-units of balance per GiB. At least 1.
    Roaming { centi_per_gb: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    pub amount: Amount,
    /// `None` means 24/7; `Some` restricts consumption to the window.
    pub schedule: Option<Schedule>,
    /// Calendar validity in hours, 1..=8760, starting at activation.
    pub duration_h: u16,
    /// Max concurrent devices; 0 = unlimited.
    pub device_limit: u8,
    /// 0 = highest priority. Set by the minter.
    pub priority: u8,
    /// Whether the user may burn the package before its natural end.
    pub burnable: bool,
}

impl Package {
    pub fn validate(&self) -> Result<(), BillingError> {
        if self.duration_h == 0 || self.duration_h > MAX_DURATION_HOURS {
            return Err(BillingError::InvalidOrderOpts("duration out of range"));
        }
        match self.amount {
            Amount::Quota { gb: 0 } => {
                return Err(BillingError::InvalidOrderOpts("quota is zero"));
            }
            Amount::Roaming { centi_per_gb: 0 } => {
                return Err(BillingError::InvalidOrderOpts("roaming rate is zero"));
            }
            _ => {}
        }
        if let Some(s) = &self.schedule
            && !s.validate()
        {
            return Err(BillingError::InvalidSchedule);
        }
        Ok(())
    }

    pub fn quota_bytes(&self) -> Option<u64> {
        match self.amount {
            Amount::Quota { gb } => Some(u64::from(gb) * GB),
            Amount::Roaming { .. } => None,
        }
    }

    pub fn rate_centi_per_gb(&self) -> Option<u32> {
        match self.amount {
            Amount::Quota { .. } => None,
            Amount::Roaming { centi_per_gb } => Some(centi_per_gb),
        }
    }

    /// Encode the 16-byte `order_opts` v1 layout.
    pub fn encode(&self) -> Result<[u8; ORDER_OPTS_LEN], BillingError> {
        self.validate()?;
        let mut out = [0u8; ORDER_OPTS_LEN];
        let kind = match self.amount {
            Amount::Quota { .. } => 0u8,
            Amount::Roaming { .. } => 1u8,
        };
        out[0] = kind
            | if self.schedule.is_some() { 1 << 1 } else { 0 }
            | if self.burnable { 1 << 2 } else { 0 };
        if let Some(s) = &self.schedule {
            out[1] = s.tz_offset_15m as u8;
            out[2] = s.days;
            out[3] = s.start_slot;
            out[4] = s.end_slot;
        }
        out[5] = self.device_limit;
        out[6..8].copy_from_slice(&self.duration_h.to_be_bytes());
        let amount = match self.amount {
            Amount::Quota { gb } => gb,
            Amount::Roaming { centi_per_gb } => centi_per_gb,
        };
        out[8..12].copy_from_slice(&amount.to_be_bytes());
        out[12] = self.priority;
        Ok(out)
    }

    /// Decode the 16-byte `order_opts` v1 layout.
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
        let kind = flags & 1;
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
        let amount = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let package = Package {
            amount: match kind {
                0 => Amount::Quota { gb: amount },
                1 => Amount::Roaming {
                    centi_per_gb: amount,
                },
                _ => unreachable!(),
            },
            schedule,
            duration_h,
            device_limit: bytes[5],
            priority: bytes[12],
            burnable,
        };
        package.validate()?;
        Ok(package)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nightly() -> Package {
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
            priority: 1,
            burnable: false,
        }
    }

    #[test]
    fn nightly_golden_encoding() {
        let enc = nightly().encode().unwrap();
        assert_eq!(
            enc,
            [
                0x02, 0x0e, 0x7f, 0x08, 0x1c, 0x00, 0x02, 0xd0, 0x00, 0x00, 0x00, 0x64, 0x01, 0x00,
                0x00, 0x00
            ]
        );
        assert_eq!(Package::decode(1, &enc).unwrap(), nightly());
    }

    #[test]
    fn all_day_golden_encoding() {
        let p = Package {
            amount: Amount::Quota { gb: 100 },
            schedule: None,
            duration_h: 720,
            device_limit: 0,
            priority: 2,
            burnable: false,
        };
        let enc = p.encode().unwrap();
        assert_eq!(
            enc,
            [
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xd0, 0x00, 0x00, 0x00, 0x64, 0x02, 0x00,
                0x00, 0x00
            ]
        );
        assert_eq!(Package::decode(1, &enc).unwrap(), p);
    }

    #[test]
    fn roaming_golden_encoding() {
        let p = Package {
            amount: Amount::Roaming { centi_per_gb: 500 },
            schedule: Some(Schedule {
                tz_offset_15m: 14,
                days: 0x18, // Thursday, Friday
                start_slot: 0,
                end_slot: 96,
            }),
            duration_h: 720,
            device_limit: 2,
            priority: 200,
            burnable: true,
        };
        let enc = p.encode().unwrap();
        assert_eq!(
            enc,
            [
                0x07, 0x0e, 0x18, 0x00, 0x60, 0x02, 0x02, 0xd0, 0x00, 0x00, 0x01, 0xf4, 0xc8, 0x00,
                0x00, 0x00
            ]
        );
        assert_eq!(Package::decode(1, &enc).unwrap(), p);
    }

    #[test]
    fn rejects_reserved_bits_and_bytes() {
        let mut enc = nightly().encode().unwrap();
        enc[0] |= 0x08;
        assert!(Package::decode(1, &enc).is_err());
        let mut enc = nightly().encode().unwrap();
        enc[15] = 1;
        assert!(Package::decode(1, &enc).is_err());
    }

    #[test]
    fn rejects_non_canonical_schedule_bytes() {
        let mut enc = Package {
            amount: Amount::Quota { gb: 1 },
            schedule: None,
            duration_h: 1,
            device_limit: 0,
            priority: 0,
            burnable: false,
        }
        .encode()
        .unwrap();
        enc[2] = 1;
        assert!(Package::decode(1, &enc).is_err());
    }

    #[test]
    fn rejects_invalid_ranges() {
        let mut p = nightly();
        p.duration_h = 0;
        assert!(p.validate().is_err());
        p.duration_h = 8761;
        assert!(p.validate().is_err());
        p.duration_h = 720;
        p.amount = Amount::Quota { gb: 0 };
        assert!(p.validate().is_err());
        p.amount = Amount::Roaming { centi_per_gb: 0 };
        assert!(p.validate().is_err());
        p.amount = Amount::Quota { gb: 1 };
        p.schedule.as_mut().unwrap().start_slot = 96;
        assert!(p.validate().is_err());
        p.schedule.as_mut().unwrap().start_slot = 5;
        p.schedule.as_mut().unwrap().end_slot = 5;
        assert!(p.validate().is_err());
    }

    #[test]
    fn rejects_other_contract_versions() {
        let enc = nightly().encode().unwrap();
        assert_eq!(
            Package::decode(2, &enc),
            Err(BillingError::UnsupportedContract(2))
        );
    }

    #[test]
    fn rejects_out_of_range_days_and_offsets() {
        let mut p = nightly();
        p.schedule.as_mut().unwrap().days = 0x80;
        assert!(p.validate().is_err());
        p.schedule.as_mut().unwrap().days = 0;
        assert!(p.validate().is_err());

        let mut p = nightly();
        p.schedule.as_mut().unwrap().tz_offset_15m = 57;
        assert!(p.validate().is_err());
        p.schedule.as_mut().unwrap().tz_offset_15m = -49;
        assert!(p.validate().is_err());
        p.schedule.as_mut().unwrap().tz_offset_15m = 56;
        assert!(p.validate().is_ok());
        p.schedule.as_mut().unwrap().tz_offset_15m = -48;
        assert!(p.validate().is_ok());
    }
}
