#![allow(dead_code)]

//! Shared billing test fixtures.

use sheed::billing::{GB, LegacyQuotaV1, Quota, Schedule};
use sheed::muv::MasterKey;

/// Baseline timestamp used by the test quota helpers.
pub const BASE_T0: u64 = 1_800_000_000;

/// An all-day quota with the common test defaults, expiring `hours` after
/// [`BASE_T0`].
pub fn quota(gb: u32, hours: u16, priority: u8) -> Quota {
    Quota {
        bytes: Some(u64::from(gb) * GB),
        expires_at: Some(BASE_T0 + u64::from(hours) * 3600),
        schedule: None,
        priority,
        burnable: true,
    }
}

/// A nightly-window quota with the common test schedule.
pub fn nightly(gb: u32, hours: u16) -> Quota {
    Quota {
        bytes: Some(u64::from(gb) * GB),
        expires_at: Some(BASE_T0 + u64::from(hours) * 3600),
        schedule: Some(Schedule {
            tz_offset_15m: 14,
            days: 0x7f,
            start_slot: 8,
            end_slot: 28,
        }),
        priority: 0,
        burnable: true,
    }
}

/// Issue a signed legacy v1 voucher token carrying one quota. Legacy tokens
/// encode GiB and hours; the redemption tests use the helper quota's duration.
pub fn voucher_token(
    key: &MasterKey,
    created_at: u64,
    provider_id: u16,
    order_id: u32,
    quota: &Quota,
    expiry_hr: u16,
) -> String {
    let bytes = quota.bytes.expect("test voucher quota has finite bytes");
    let gb = u32::try_from(bytes / GB).expect("test voucher quota is whole GiB");
    let expires_at = quota.expires_at.expect("test voucher quota has expiry");
    let duration_h = u16::try_from((expires_at - BASE_T0) / 3600)
        .expect("test voucher duration fits legacy encoding");
    let legacy = LegacyQuotaV1 {
        gb,
        schedule: quota.schedule,
        duration_h,
        priority: quota.priority,
        burnable: quota.burnable,
    };
    let payload = sheed::muv::VoucherPayload {
        contract_id: sheed::billing::CONTRACT_ID,
        created_ts: sheed::muv::created_ts_at(created_at).unwrap(),
        expiry_hr,
        provider_id,
        product_id: 1,
        order_id,
        order_opts: legacy.encode().unwrap(),
    };
    sheed::muv::issue(key, &payload).unwrap()
}
