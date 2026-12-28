//! Read-only conversion of older subscription snapshots.
//!
//! Versions 2 and 3 kept legacy roaming/concurrency fields. Version 4 stored
//! GiB quotas and relative validity. All are converted to snapshot version 5
//! (bytes, absolute expiry, explicit used bytes) on read; malformed legacy
//! values fail explicitly rather than being silently reinterpreted.

use crate::billing::quota::GB;
use crate::billing::{Quota, QuotaSnapshot, SNAPSHOT_VERSION, Schedule, SubscriptionSnapshot};

use crate::store::StoreError;

pub(crate) fn decode(state: &[u8]) -> Result<SubscriptionSnapshot, StoreError> {
    match state.first().copied() {
        Some(2) => {
            let legacy: LegacyV2SubscriptionSnapshot = postcard::from_bytes(state)?;
            legacy.try_into()
        }
        Some(3) => {
            let legacy: LegacyV3SubscriptionSnapshot = postcard::from_bytes(state)?;
            legacy.try_into()
        }
        Some(4) => {
            let legacy: LegacyV4SubscriptionSnapshot = postcard::from_bytes(state)?;
            legacy.try_into()
        }
        _ => Err(StoreError::Corrupt(
            "unsupported legacy subscription snapshot version",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn convert_quota(
    id: u64,
    gb: u32,
    schedule: Option<Schedule>,
    duration_h: u16,
    priority: u8,
    burnable: bool,
    activated_at: u64,
    expires_at: u64,
    activation_seq: u64,
    remaining_bytes: u64,
    burned: bool,
    exhausted: bool,
    last_event_at: u64,
) -> Result<QuotaSnapshot, StoreError> {
    let total = u64::from(gb)
        .checked_mul(GB)
        .ok_or(StoreError::Corrupt("legacy quota is too large"))?;
    if remaining_bytes > total {
        return Err(StoreError::Corrupt(
            "legacy remaining bytes exceed the quota",
        ));
    }
    let expires_at = if activated_at == 0 || expires_at == u64::MAX {
        // Legacy queued quotas had no validity clock yet. Migrate them to an
        // absolute expiry measured from the last settled event so they keep a
        // bounded lifetime under the new model.
        last_event_at.saturating_add(u64::from(duration_h) * 3600)
    } else {
        expires_at
    };
    Ok(QuotaSnapshot {
        id,
        terms: Quota {
            bytes: Some(total),
            expires_at: Some(expires_at),
            schedule,
            priority,
            burnable,
        },
        activation_seq,
        remaining_bytes: Some(remaining_bytes),
        used_bytes: total.saturating_sub(remaining_bytes),
        burned,
        exhausted,
    })
}

#[derive(Debug, serde::Deserialize)]
struct LegacyV2SubscriptionSnapshot {
    version: u16,
    id: u64,
    balance_centi: u64,
    last_event_at: u64,
    _legacy_concurrency: u32,
    next_quota_id: u64,
    next_activation_seq: u64,
    quotas: Vec<LegacyV2QuotaSnapshot>,
}

#[derive(Debug, serde::Deserialize)]
struct LegacyV2QuotaSnapshot {
    id: u64,
    terms: LegacyV2Quota,
    activated_at: u64,
    expires_at: u64,
    activation_seq: u64,
    remaining_bytes: u64,
    roam_remainder_num: u64,
    burned: bool,
    exhausted: bool,
}

#[derive(Debug, serde::Deserialize)]
struct LegacyV2Quota {
    amount: LegacyAmount,
    schedule: Option<Schedule>,
    duration_h: u16,
    _legacy_byte: u8,
    priority: u8,
    burnable: bool,
}

#[derive(Debug, serde::Deserialize)]
enum LegacyAmount {
    Quota {
        gb: u32,
    },
    #[allow(dead_code)]
    Roaming {
        centi_per_gb: u32,
    },
}

impl TryFrom<LegacyV2SubscriptionSnapshot> for SubscriptionSnapshot {
    type Error = StoreError;

    fn try_from(value: LegacyV2SubscriptionSnapshot) -> Result<Self, Self::Error> {
        if value.version != 2 {
            return Err(StoreError::Corrupt(
                "unsupported legacy subscription snapshot version",
            ));
        }
        if value.balance_centi != 0 {
            return Err(StoreError::Corrupt(
                "cannot convert a subscription with a roaming balance",
            ));
        }
        let mut quotas = Vec::with_capacity(value.quotas.len());
        for quota in value.quotas {
            if quota.roam_remainder_num != 0 {
                return Err(StoreError::Corrupt(
                    "cannot convert a quota with a roaming remainder",
                ));
            }
            let gb = match quota.terms.amount {
                LegacyAmount::Quota { gb } => gb,
                LegacyAmount::Roaming { .. } => {
                    return Err(StoreError::Corrupt(
                        "cannot convert a subscription with a roaming quota",
                    ));
                }
            };
            quotas.push(convert_quota(
                quota.id,
                gb,
                quota.terms.schedule,
                quota.terms.duration_h,
                quota.terms.priority,
                quota.terms.burnable,
                quota.activated_at,
                quota.expires_at,
                quota.activation_seq,
                quota.remaining_bytes,
                quota.burned,
                quota.exhausted,
                value.last_event_at,
            )?);
        }
        Ok(SubscriptionSnapshot {
            version: SNAPSHOT_VERSION,
            id: value.id,
            last_event_at: value.last_event_at,
            next_quota_id: value.next_quota_id,
            next_activation_seq: value.next_activation_seq,
            quotas,
        })
    }
}

#[derive(Debug, serde::Deserialize)]
struct LegacyV3SubscriptionSnapshot {
    version: u16,
    id: u64,
    last_event_at: u64,
    _legacy_concurrency: u32,
    next_quota_id: u64,
    next_activation_seq: u64,
    quotas: Vec<LegacyV3QuotaSnapshot>,
}

#[derive(Debug, serde::Deserialize)]
struct LegacyV3QuotaSnapshot {
    id: u64,
    terms: LegacyV3Quota,
    activated_at: u64,
    expires_at: u64,
    activation_seq: u64,
    remaining_bytes: u64,
    burned: bool,
    exhausted: bool,
}

#[derive(Debug, serde::Deserialize)]
struct LegacyV3Quota {
    gb: u32,
    schedule: Option<Schedule>,
    duration_h: u16,
    _legacy_byte: u8,
    priority: u8,
    burnable: bool,
}

impl TryFrom<LegacyV3SubscriptionSnapshot> for SubscriptionSnapshot {
    type Error = StoreError;

    fn try_from(value: LegacyV3SubscriptionSnapshot) -> Result<Self, Self::Error> {
        if value.version != 3 {
            return Err(StoreError::Corrupt(
                "unsupported legacy subscription snapshot version",
            ));
        }
        let mut quotas = Vec::with_capacity(value.quotas.len());
        for quota in value.quotas {
            quotas.push(convert_quota(
                quota.id,
                quota.terms.gb,
                quota.terms.schedule,
                quota.terms.duration_h,
                quota.terms.priority,
                quota.terms.burnable,
                quota.activated_at,
                quota.expires_at,
                quota.activation_seq,
                quota.remaining_bytes,
                quota.burned,
                quota.exhausted,
                value.last_event_at,
            )?);
        }
        Ok(SubscriptionSnapshot {
            version: SNAPSHOT_VERSION,
            id: value.id,
            last_event_at: value.last_event_at,
            next_quota_id: value.next_quota_id,
            next_activation_seq: value.next_activation_seq,
            quotas,
        })
    }
}

#[derive(Debug, serde::Deserialize)]
struct LegacyV4SubscriptionSnapshot {
    version: u16,
    id: u64,
    last_event_at: u64,
    next_quota_id: u64,
    next_activation_seq: u64,
    quotas: Vec<LegacyV4QuotaSnapshot>,
}

#[derive(Debug, serde::Deserialize)]
struct LegacyV4QuotaSnapshot {
    id: u64,
    terms: LegacyV4Quota,
    activated_at: u64,
    expires_at: u64,
    activation_seq: u64,
    remaining_bytes: u64,
    burned: bool,
    exhausted: bool,
}

#[derive(Debug, serde::Deserialize)]
struct LegacyV4Quota {
    gb: u32,
    schedule: Option<Schedule>,
    duration_h: u16,
    priority: u8,
    burnable: bool,
}

impl TryFrom<LegacyV4SubscriptionSnapshot> for SubscriptionSnapshot {
    type Error = StoreError;

    fn try_from(value: LegacyV4SubscriptionSnapshot) -> Result<Self, Self::Error> {
        if value.version != 4 {
            return Err(StoreError::Corrupt(
                "unsupported legacy subscription snapshot version",
            ));
        }
        let mut quotas = Vec::with_capacity(value.quotas.len());
        for quota in value.quotas {
            quotas.push(convert_quota(
                quota.id,
                quota.terms.gb,
                quota.terms.schedule,
                quota.terms.duration_h,
                quota.terms.priority,
                quota.terms.burnable,
                quota.activated_at,
                quota.expires_at,
                quota.activation_seq,
                quota.remaining_bytes,
                quota.burned,
                quota.exhausted,
                value.last_event_at,
            )?);
        }
        Ok(SubscriptionSnapshot {
            version: SNAPSHOT_VERSION,
            id: value.id,
            last_event_at: value.last_event_at,
            next_quota_id: value.next_quota_id,
            next_activation_seq: value.next_activation_seq,
            quotas,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::billing::Subscription;

    fn legacy_v2(
        amount: LegacyAmount,
        balance: u64,
        remainder: u64,
    ) -> LegacyV2SubscriptionSnapshot {
        LegacyV2SubscriptionSnapshot {
            version: 2,
            id: 7,
            balance_centi: balance,
            last_event_at: 100,
            _legacy_concurrency: 0,
            next_quota_id: 1,
            next_activation_seq: 1,
            quotas: vec![LegacyV2QuotaSnapshot {
                id: 0,
                terms: LegacyV2Quota {
                    amount,
                    schedule: None,
                    duration_h: 24,
                    _legacy_byte: 0,
                    priority: 0,
                    burnable: false,
                },
                activated_at: 50,
                expires_at: 50 + 24 * 3600,
                activation_seq: 0,
                remaining_bytes: GB,
                roam_remainder_num: remainder,
                burned: false,
                exhausted: false,
            }],
        }
    }

    fn legacy_v3() -> LegacyV3SubscriptionSnapshot {
        LegacyV3SubscriptionSnapshot {
            version: 3,
            id: 7,
            last_event_at: 100,
            _legacy_concurrency: 3,
            next_quota_id: 1,
            next_activation_seq: 1,
            quotas: vec![LegacyV3QuotaSnapshot {
                id: 0,
                terms: LegacyV3Quota {
                    gb: 2,
                    schedule: None,
                    duration_h: 24,
                    _legacy_byte: 4,
                    priority: 1,
                    burnable: true,
                },
                activated_at: 50,
                expires_at: 50 + 24 * 3600,
                activation_seq: 0,
                remaining_bytes: 2 * GB,
                burned: false,
                exhausted: false,
            }],
        }
    }

    fn legacy_v4(activated_at: u64, expires_at: u64) -> LegacyV4SubscriptionSnapshot {
        LegacyV4SubscriptionSnapshot {
            version: 4,
            id: 7,
            last_event_at: 100,
            next_quota_id: 1,
            next_activation_seq: 1,
            quotas: vec![LegacyV4QuotaSnapshot {
                id: 0,
                terms: LegacyV4Quota {
                    gb: 2,
                    schedule: None,
                    duration_h: 24,
                    priority: 1,
                    burnable: true,
                },
                activated_at,
                expires_at,
                activation_seq: 0,
                remaining_bytes: GB,
                burned: false,
                exhausted: false,
            }],
        }
    }

    #[test]
    fn converts_a_v2_data_snapshot() {
        let snapshot: SubscriptionSnapshot = legacy_v2(LegacyAmount::Quota { gb: 1 }, 0, 0)
            .try_into()
            .unwrap();
        assert_eq!(snapshot.version, SNAPSHOT_VERSION);
        assert_eq!(snapshot.quotas[0].terms.bytes, Some(GB));
        assert_eq!(snapshot.quotas[0].terms.expires_at, Some(50 + 24 * 3600));
        assert_eq!(snapshot.quotas[0].used_bytes, 0);
        let subscription = Subscription::from_snapshot(snapshot).unwrap();
        assert_eq!(subscription.id(), 7);
        assert_eq!(subscription.quota(0).unwrap().remaining_bytes(), Some(GB));
    }

    #[test]
    fn converts_a_v3_snapshot() {
        let snapshot: SubscriptionSnapshot = legacy_v3().try_into().unwrap();
        assert_eq!(snapshot.version, SNAPSHOT_VERSION);
        assert_eq!(snapshot.quotas[0].terms.bytes, Some(2 * GB));
        assert_eq!(snapshot.quotas[0].terms.priority, 1);
        assert!(snapshot.quotas[0].terms.burnable);
        let subscription = Subscription::from_snapshot(snapshot).unwrap();
        assert_eq!(subscription.id(), 7);
        assert_eq!(subscription.quota(0).unwrap().remaining_bytes(), Some(2 * GB));
    }

    #[test]
    fn converts_a_v4_started_snapshot() {
        let snapshot: SubscriptionSnapshot =
            legacy_v4(50, 50 + 24 * 3600).try_into().unwrap();
        assert_eq!(snapshot.version, SNAPSHOT_VERSION);
        assert_eq!(snapshot.quotas[0].terms.bytes, Some(2 * GB));
        assert_eq!(
            snapshot.quotas[0].terms.expires_at,
            Some(50 + 24 * 3600)
        );
        assert_eq!(snapshot.quotas[0].remaining_bytes, Some(GB));
        assert_eq!(snapshot.quotas[0].used_bytes, GB);
        let subscription = Subscription::from_snapshot(snapshot).unwrap();
        assert_eq!(subscription.quota(0).unwrap().remaining_bytes(), Some(GB));
    }

    #[test]
    fn converts_a_v4_queued_snapshot_from_last_event() {
        let snapshot: SubscriptionSnapshot = legacy_v4(0, u64::MAX).try_into().unwrap();
        assert_eq!(
            snapshot.quotas[0].terms.expires_at,
            Some(100 + 24 * 3600)
        );
    }

    #[test]
    fn refuses_to_discard_a_legacy_balance() {
        assert!(
            SubscriptionSnapshot::try_from(legacy_v2(LegacyAmount::Quota { gb: 1 }, 1, 0)).is_err()
        );
    }

    #[test]
    fn refuses_a_legacy_roaming_quota() {
        assert!(
            SubscriptionSnapshot::try_from(legacy_v2(
                LegacyAmount::Roaming { centi_per_gb: 500 },
                0,
                0,
            ))
            .is_err()
        );
    }

    #[test]
    fn refuses_a_legacy_roaming_remainder() {
        assert!(
            SubscriptionSnapshot::try_from(legacy_v2(LegacyAmount::Quota { gb: 1 }, 0, 1)).is_err()
        );
    }
}
