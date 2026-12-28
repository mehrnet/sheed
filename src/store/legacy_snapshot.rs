//! Read-only conversion of older subscription snapshots.
//!
//! Version 2 kept a shared roaming balance and a per-quota fractional
//! remainder. Version 3 kept legacy concurrency fields. Both are dropped when
//! converting to the current snapshot; a non-zero legacy roaming balance or a
//! roaming quota is rejected instead of being silently discarded.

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
        _ => Err(StoreError::Corrupt(
            "unsupported legacy subscription snapshot version",
        )),
    }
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
            quotas.push(QuotaSnapshot {
                id: quota.id,
                terms: Quota {
                    gb,
                    schedule: quota.terms.schedule,
                    duration_h: quota.terms.duration_h,
                    priority: quota.terms.priority,
                    burnable: quota.terms.burnable,
                },
                activated_at: quota.activated_at,
                expires_at: quota.expires_at,
                activation_seq: quota.activation_seq,
                remaining_bytes: quota.remaining_bytes,
                burned: quota.burned,
                exhausted: quota.exhausted,
            });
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
        Ok(SubscriptionSnapshot {
            version: SNAPSHOT_VERSION,
            id: value.id,
            last_event_at: value.last_event_at,
            next_quota_id: value.next_quota_id,
            next_activation_seq: value.next_activation_seq,
            quotas: value
                .quotas
                .into_iter()
                .map(|quota| QuotaSnapshot {
                    id: quota.id,
                    terms: Quota {
                        gb: quota.terms.gb,
                        schedule: quota.terms.schedule,
                        duration_h: quota.terms.duration_h,
                        priority: quota.terms.priority,
                        burnable: quota.terms.burnable,
                    },
                    activated_at: quota.activated_at,
                    expires_at: quota.expires_at,
                    activation_seq: quota.activation_seq,
                    remaining_bytes: quota.remaining_bytes,
                    burned: quota.burned,
                    exhausted: quota.exhausted,
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::billing::{GB, Subscription};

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

    #[test]
    fn converts_a_v2_data_snapshot() {
        let snapshot: SubscriptionSnapshot =
            legacy_v2(LegacyAmount::Quota { gb: 1 }, 0, 0)
                .try_into()
                .unwrap();
        assert_eq!(snapshot.version, SNAPSHOT_VERSION);
        assert_eq!(snapshot.quotas[0].terms.gb, 1);
        let subscription = Subscription::from_snapshot(snapshot).unwrap();
        assert_eq!(subscription.id(), 7);
        assert_eq!(subscription.quota(0).unwrap().remaining_bytes(), GB);
    }

    #[test]
    fn converts_a_v3_snapshot() {
        let snapshot: SubscriptionSnapshot = legacy_v3().try_into().unwrap();
        assert_eq!(snapshot.version, SNAPSHOT_VERSION);
        assert_eq!(snapshot.quotas[0].terms.gb, 2);
        assert_eq!(snapshot.quotas[0].terms.priority, 1);
        assert!(snapshot.quotas[0].terms.burnable);
        let subscription = Subscription::from_snapshot(snapshot).unwrap();
        assert_eq!(subscription.id(), 7);
        assert_eq!(subscription.quota(0).unwrap().remaining_bytes(), 2 * GB);
    }

    #[test]
    fn refuses_to_discard_a_legacy_balance() {
        assert!(
            SubscriptionSnapshot::try_from(legacy_v2(
                LegacyAmount::Quota { gb: 1 },
                1,
                0
            ))
            .is_err()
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
            SubscriptionSnapshot::try_from(legacy_v2(
                LegacyAmount::Quota { gb: 1 },
                0,
                1
            ))
            .is_err()
        );
    }
}
