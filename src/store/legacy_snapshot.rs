//! Read-only conversion of pre-v3 subscription snapshots.
//!
//! Version 2 kept a shared roaming balance and a per-quota fractional
//! remainder. Roaming is gone; conversion drops only fields that are provably
//! zero and refuses to silently discard a non-zero balance or a roaming quota.

use crate::billing::{Quota, QuotaSnapshot, SNAPSHOT_VERSION, Schedule, SubscriptionSnapshot};

use crate::store::StoreError;

pub(crate) fn decode(state: &[u8]) -> Result<SubscriptionSnapshot, StoreError> {
    let legacy: LegacySubscriptionSnapshot = postcard::from_bytes(state)?;
    legacy.try_into()
}

#[derive(Debug, serde::Deserialize)]
struct LegacySubscriptionSnapshot {
    version: u16,
    id: u64,
    balance_centi: u64,
    last_event_at: u64,
    active_devices: u32,
    next_quota_id: u64,
    next_activation_seq: u64,
    quotas: Vec<LegacyQuotaSnapshot>,
}

#[derive(Debug, serde::Deserialize)]
struct LegacyQuotaSnapshot {
    id: u64,
    terms: LegacyQuota,
    activated_at: u64,
    expires_at: u64,
    activation_seq: u64,
    remaining_bytes: u64,
    roam_remainder_num: u64,
    burned: bool,
    exhausted: bool,
}

#[derive(Debug, serde::Deserialize)]
struct LegacyQuota {
    amount: LegacyAmount,
    schedule: Option<Schedule>,
    duration_h: u16,
    device_limit: u8,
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

impl TryFrom<LegacySubscriptionSnapshot> for SubscriptionSnapshot {
    type Error = StoreError;

    fn try_from(value: LegacySubscriptionSnapshot) -> Result<Self, Self::Error> {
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
                    device_limit: quota.terms.device_limit,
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
            active_devices: value.active_devices,
            next_quota_id: value.next_quota_id,
            next_activation_seq: value.next_activation_seq,
            quotas,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::billing::{GB, Subscription};

    fn legacy(amount: LegacyAmount, balance: u64, remainder: u64) -> LegacySubscriptionSnapshot {
        LegacySubscriptionSnapshot {
            version: 2,
            id: 7,
            balance_centi: balance,
            last_event_at: 100,
            active_devices: 0,
            next_quota_id: 1,
            next_activation_seq: 1,
            quotas: vec![LegacyQuotaSnapshot {
                id: 0,
                terms: LegacyQuota {
                    amount,
                    schedule: None,
                    duration_h: 24,
                    device_limit: 0,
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

    #[test]
    fn converts_a_v2_data_snapshot() {
        let snapshot: SubscriptionSnapshot = legacy(LegacyAmount::Quota { gb: 1 }, 0, 0)
            .try_into()
            .unwrap();
        assert_eq!(snapshot.version, SNAPSHOT_VERSION);
        assert_eq!(snapshot.quotas[0].terms.gb, 1);
        let subscription = Subscription::from_snapshot(snapshot).unwrap();
        assert_eq!(subscription.id(), 7);
        assert_eq!(subscription.quota(0).unwrap().remaining_bytes(), GB);
    }

    #[test]
    fn refuses_to_discard_a_legacy_balance() {
        assert!(
            SubscriptionSnapshot::try_from(legacy(LegacyAmount::Quota { gb: 1 }, 1, 0)).is_err()
        );
    }

    #[test]
    fn refuses_a_legacy_roaming_quota() {
        assert!(
            SubscriptionSnapshot::try_from(legacy(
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
            SubscriptionSnapshot::try_from(legacy(LegacyAmount::Quota { gb: 1 }, 0, 1)).is_err()
        );
    }
}
