#![allow(dead_code)]

//! Shared billing test fixtures.

use sheed::billing::{Quota, Schedule};
use sheed::muv::MasterKey;

/// An all-day quota with the common test defaults.
pub fn quota(gb: u32, hours: u16, priority: u8) -> Quota {
    Quota {
        gb,
        schedule: None,
        duration_h: hours,
        device_limit: 0,
        priority,
        burnable: true,
    }
}

/// A nightly-window quota with the common test schedule.
pub fn nightly(gb: u32, hours: u16) -> Quota {
    Quota {
        gb,
        schedule: Some(Schedule {
            tz_offset_15m: 14,
            days: 0x7f,
            start_slot: 8,
            end_slot: 28,
        }),
        duration_h: hours,
        device_limit: 0,
        priority: 0,
        burnable: true,
    }
}

/// Issue a signed voucher token carrying one quota.
pub fn voucher_token(
    key: &MasterKey,
    created_at: u64,
    provider_id: u16,
    order_id: u32,
    quota: &Quota,
    expiry_hr: u16,
) -> String {
    let payload = sheed::muv::VoucherPayload {
        contract_id: sheed::billing::CONTRACT_ID,
        created_ts: sheed::muv::created_ts_at(created_at).unwrap(),
        expiry_hr,
        provider_id,
        product_id: 1,
        order_id,
        order_opts: quota.encode().unwrap(),
    };
    sheed::muv::issue(key, &payload).unwrap()
}
