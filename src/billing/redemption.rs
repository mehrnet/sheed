//! Voucher redemption: verify the muv token, decode the quota, enforce
//! `(provider_id, order_id)` uniqueness, and hand the quota to the caller.
//!
//! The master only learns about a voucher here. Issuance is entirely offline;
//! the shared key is the trust boundary.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::billing::error::BillingError;
use crate::billing::quota::{CONTRACT_ID, ORDER_OPTS_LEN, Quota};
use crate::muv::VoucherPayload;
use crate::sync::lock_or_recover;

/// Billing policy cap on the voucher claim window: one year.
///
/// This is independent of `MAX_DURATION_HOURS` (the quota validity cap),
/// even though both values are currently 8760.
pub const MAX_CLAIM_WINDOW_HOURS: u16 = 8_760;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProviderOrder {
    pub provider_id: u16,
    pub order_id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedemptionRecord {
    pub key: ProviderOrder,
    pub subscription_id: u64,
    /// The exact 64-character token, stored to detect two different tokens
    /// claiming the same provider/order.
    pub token: [u8; crate::muv::TOKEN_LEN],
    pub redeemed_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreResult {
    Inserted,
    Existing(RedemptionRecord),
}

pub trait RedemptionStore: Send + Sync {
    fn insert_if_absent(&self, record: RedemptionRecord) -> StoreResult;

    /// Look up an order without consuming it. Used for the idempotent replay
    /// path.
    fn get(&self, key: &ProviderOrder) -> Option<RedemptionRecord>;
}

#[derive(Debug, Default)]
pub struct InMemoryRedemptionStore {
    inner: Mutex<HashMap<ProviderOrder, RedemptionRecord>>,
}

impl InMemoryRedemptionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &ProviderOrder) -> Option<RedemptionRecord> {
        self.lock().get(key).cloned()
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<ProviderOrder, RedemptionRecord>> {
        lock_or_recover(&self.inner)
    }
}

impl RedemptionStore for InMemoryRedemptionStore {
    fn insert_if_absent(&self, record: RedemptionRecord) -> StoreResult {
        let mut map = self.lock();
        if let Some(existing) = map.get(&record.key) {
            return StoreResult::Existing(existing.clone());
        }
        map.insert(record.key, record);
        StoreResult::Inserted
    }

    fn get(&self, key: &ProviderOrder) -> Option<RedemptionRecord> {
        self.lock().get(key).cloned()
    }
}

/// A cryptographically authenticated voucher with its decoded quota.
///
/// Time is **not** checked here: an already-redeemed voucher must remain
/// idempotent after its claim window. Call [`VerifiedVoucher::verify_time`]
/// before creating a new claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedVoucher {
    pub quota: Quota,
    pub provider_id: u16,
    pub product_id: u16,
    pub order_id: u32,
    pub token: [u8; crate::muv::TOKEN_LEN],
    payload: VoucherPayload,
}

impl VerifiedVoucher {
    pub fn order(&self) -> ProviderOrder {
        ProviderOrder {
            provider_id: self.provider_id,
            order_id: self.order_id,
        }
    }

    pub fn verify_time(&self, now: u64) -> Result<(), BillingError> {
        crate::muv::verify_payload_time(&self.payload, now)?;
        Ok(())
    }
}

/// Authenticate and decode a voucher without enforcing its claim window.
pub fn verify_claim(
    key: &crate::muv::MasterKey,
    token: &str,
) -> Result<VerifiedVoucher, BillingError> {
    let payload: VoucherPayload = crate::muv::verify(key, token)?;
    validate_payload(&payload)?;
    let quota = Quota::decode(payload.contract_id, &payload.order_opts)?;
    let token = token_bytes(token)?;
    Ok(VerifiedVoucher {
        quota,
        provider_id: payload.provider_id,
        product_id: payload.product_id,
        order_id: payload.order_id,
        token,
        payload,
    })
}

/// The quota a valid token provides, plus the redemption result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedQuota {
    pub quota: Quota,
    pub provider_id: u16,
    pub product_id: u16,
    pub order_id: u32,
    /// True if this exact token had already been claimed for this same
    /// subscription (idempotent retry). The caller must not activate it again.
    pub already_redeemed: bool,
}

/// Verify and atomically claim a voucher for `subscription_id`.
///
/// Validation happens before the store insert, so a rejected token never
/// burns a redemption slot.
///
/// A token that was already redeemed is reported as `already_redeemed` even
/// after its claim window has passed: replaying a spent voucher must be
/// idempotent, not destructive. An expired token that was **never** redeemed
/// is still rejected.
pub fn claim<S: RedemptionStore + ?Sized>(
    store: &S,
    key: &crate::muv::MasterKey,
    token: &str,
    now: u64,
    subscription_id: u64,
) -> Result<ClaimedQuota, BillingError> {
    let verified = verify_claim(key, token)?;
    let order = verified.order();

    // Fast idempotent replay path.
    if let Some(existing) = store.get(&order) {
        return reconcile(existing, &verified, subscription_id);
    }

    // A new claim must be inside its claim window and not unreasonably far in
    // the future.
    verified.verify_time(now)?;

    let record = RedemptionRecord {
        key: order,
        subscription_id,
        token: verified.token,
        redeemed_at: now,
    };

    match store.insert_if_absent(record) {
        StoreResult::Inserted => Ok(ClaimedQuota {
            quota: verified.quota,
            provider_id: verified.provider_id,
            product_id: verified.product_id,
            order_id: verified.order_id,
            already_redeemed: false,
        }),
        // Another claim won the race between `get` and `insert`.
        StoreResult::Existing(existing) => reconcile(existing, &verified, subscription_id),
    }
}

fn reconcile(
    existing: RedemptionRecord,
    verified: &VerifiedVoucher,
    subscription_id: u64,
) -> Result<ClaimedQuota, BillingError> {
    if existing.token != verified.token {
        return Err(BillingError::TokenMismatch);
    }
    if existing.subscription_id != subscription_id {
        return Err(BillingError::RedeemedElsewhere);
    }
    Ok(ClaimedQuota {
        quota: verified.quota,
        provider_id: verified.provider_id,
        product_id: verified.product_id,
        order_id: verified.order_id,
        already_redeemed: true,
    })
}

fn validate_payload(payload: &VoucherPayload) -> Result<(), BillingError> {
    if payload.contract_id != CONTRACT_ID {
        return Err(BillingError::UnsupportedContract(payload.contract_id));
    }
    if payload.expiry_hr > MAX_CLAIM_WINDOW_HOURS {
        // The claim window is capped at one year, same bound as quota
        // validity, to keep outstanding voucher liability finite.
        return Err(BillingError::ClaimWindowTooLong);
    }
    if payload.order_opts.len() != ORDER_OPTS_LEN {
        return Err(BillingError::InvalidOrderOpts("wrong order_opts length"));
    }
    Ok(())
}

fn token_bytes(token: &str) -> Result<[u8; crate::muv::TOKEN_LEN], BillingError> {
    let bytes = token.as_bytes();
    if bytes.len() != crate::muv::TOKEN_LEN {
        return Err(BillingError::Token(crate::muv::Error::InvalidLength));
    }
    let mut out = [0u8; crate::muv::TOKEN_LEN];
    out.copy_from_slice(bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn key() -> crate::muv::MasterKey {
        crate::muv::MasterKey::from_bytes(core::array::from_fn(|i| i as u8))
    }

    fn quota() -> Quota {
        Quota {
            gb: 10,
            schedule: None,
            duration_h: 720,
            device_limit: 0,
            priority: 0,
            burnable: false,
        }
    }

    fn token(now: u64, provider: u16, order: u32, pkg: &Quota, expiry_hr: u16) -> String {
        let payload = VoucherPayload {
            contract_id: CONTRACT_ID,
            created_ts: crate::muv::created_ts_at(now).unwrap(),
            expiry_hr,
            provider_id: provider,
            product_id: 42,
            order_id: order,
            order_opts: pkg.encode().unwrap(),
        };
        crate::muv::issue(&key(), &payload).unwrap()
    }

    #[test]
    fn claims_once_and_is_idempotent_for_the_same_subscription() {
        let store = InMemoryRedemptionStore::new();
        let now = crate::muv::FIXED_EPOCH + 1000;
        let t = token(now, 7, 1, &quota(), 24);

        let a = claim(&store, &key(), &t, now, 100).unwrap();
        assert!(!a.already_redeemed);
        assert_eq!(a.quota, quota());
        assert_eq!(a.provider_id, 7);

        let b = claim(&store, &key(), &t, now + 1, 100).unwrap();
        assert!(b.already_redeemed);

        assert_eq!(
            claim(&store, &key(), &t, now + 1, 101),
            Err(BillingError::RedeemedElsewhere)
        );
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn different_token_same_provider_order_is_rejected() {
        let store = InMemoryRedemptionStore::new();
        let now = crate::muv::FIXED_EPOCH + 1000;
        let t1 = token(now, 7, 1, &quota(), 24);
        let mut other = quota();
        other.priority = 9;
        let t2 = token(now, 7, 1, &other, 24);

        claim(&store, &key(), &t1, now, 100).unwrap();
        assert_eq!(
            claim(&store, &key(), &t2, now, 100),
            Err(BillingError::TokenMismatch)
        );
    }

    #[test]
    fn rejects_expired_claim_window_and_too_long_window() {
        let store = InMemoryRedemptionStore::new();
        let now = crate::muv::FIXED_EPOCH + 1000;
        let t = token(now, 1, 1, &quota(), 1);
        assert_eq!(
            claim(&store, &key(), &t, now + 3601, 100),
            Err(BillingError::Token(crate::muv::Error::Expired))
        );

        let t = token(now, 1, 2, &quota(), 8761);
        assert_eq!(
            claim(&store, &key(), &t, now, 100),
            Err(BillingError::ClaimWindowTooLong)
        );
    }

    #[test]
    fn an_already_redeemed_token_stays_idempotent_after_its_claim_window() {
        let store = InMemoryRedemptionStore::new();
        let now = crate::muv::FIXED_EPOCH + 1000;
        let t = token(now, 7, 1, &quota(), 1);

        let first = claim(&store, &key(), &t, now, 100).unwrap();
        assert!(!first.already_redeemed);

        // The claim window is over, but replaying the spent voucher for its
        // owner must not lose the account or activate anything twice.
        let replay = claim(&store, &key(), &t, now + 2 * 3600, 100).unwrap();
        assert!(replay.already_redeemed);
        assert_eq!(replay.quota, first.quota);

        // It is still bound to that one subscription.
        assert_eq!(
            claim(&store, &key(), &t, now + 2 * 3600, 101),
            Err(BillingError::RedeemedElsewhere)
        );
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn a_zero_claim_window_never_expires() {
        let store = InMemoryRedemptionStore::new();
        let now = crate::muv::FIXED_EPOCH + 1000;
        let t = token(now, 1, 1, &quota(), 0);
        let far_future = now + 100 * 365 * 24 * 3600;
        let claimed = claim(&store, &key(), &t, far_future, 100).unwrap();
        assert!(!claimed.already_redeemed);
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn rejects_tampered_token_without_consuming_slot() {
        let store = InMemoryRedemptionStore::new();
        let now = crate::muv::FIXED_EPOCH + 1000;
        let t = token(now, 1, 1, &quota(), 24);
        let mut bytes = t.into_bytes();
        bytes[10] ^= 1;
        let tampered = String::from_utf8(bytes).unwrap();
        assert!(claim(&store, &key(), &tampered, now, 100).is_err());
        assert!(store.is_empty());
    }

    #[test]
    fn concurrent_redemption_has_exactly_one_winner() {
        let store = Arc::new(InMemoryRedemptionStore::new());
        let now = crate::muv::FIXED_EPOCH + 1000;
        let t = token(now, 3, 9, &quota(), 24);
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let mut handles = Vec::new();
        for _ in 0..16 {
            let store = store.clone();
            let barrier = barrier.clone();
            let t = t.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                claim(&*store, &key(), &t, now, 100)
            }));
        }
        let mut inserted = 0;
        let mut idempotent = 0;
        for h in handles {
            let r = h.join().unwrap().unwrap();
            if r.already_redeemed {
                idempotent += 1;
            } else {
                inserted += 1;
            }
        }
        assert_eq!(inserted, 1);
        assert_eq!(idempotent, 15);
        assert_eq!(store.len(), 1);
    }
}
