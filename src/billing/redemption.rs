//! Voucher redemption: verify the muv token, decode the quota, enforce
//! `(provider_id, order_id)` uniqueness, and hand the quota to the caller.
//!
//! The master only learns about a voucher here. Issuance is entirely offline;
//! the shared key is the trust boundary.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::billing::error::BillingError;
use crate::billing::legacy::LegacyQuotaV1;
use crate::billing::quota::{CONTRACT_ID, ORDER_OPTS_LEN, PRODUCT_PLAN_CONTRACT_ID, Quota};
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
    /// SHA-256 digest of the exact 64-character token, stored to detect two
    /// different tokens claiming the same provider/order without retaining the
    /// bearer token itself.
    pub token_hash: [u8; 32],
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
    /// Present for legacy contract-v1 tokens; absent for product-plan tokens.
    pub legacy_quota: Option<LegacyQuotaV1>,
    pub provider_id: u16,
    pub product_id: u16,
    pub order_id: u32,
    pub token_hash: [u8; 32],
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

    pub fn contract_id(&self) -> u8 {
        self.payload.contract_id
    }

    pub fn is_product_plan(&self) -> bool {
        self.legacy_quota.is_none()
    }

    /// Convert a legacy relative-validity token into a current quota whose
    /// expiry starts at `now`. Product-plan tokens must be resolved from the
    /// voucher product catalog instead.
    pub fn quota_at(&self, now: u64) -> Result<Quota, BillingError> {
        let legacy = self
            .legacy_quota
            .as_ref()
            .ok_or(BillingError::ProductPlanRequired)?;
        legacy.to_quota(now)
    }
}

/// Authenticate and decode a voucher without enforcing its claim window.
pub fn verify_claim(
    key: &crate::muv::MasterKey,
    token: &str,
) -> Result<VerifiedVoucher, BillingError> {
    let payload: VoucherPayload = crate::muv::verify(key, token)?;
    validate_payload(&payload)?;
    let legacy_quota = match payload.contract_id {
        CONTRACT_ID => Some(LegacyQuotaV1::decode(
            payload.contract_id,
            &payload.order_opts,
        )?),
        PRODUCT_PLAN_CONTRACT_ID => None,
        other => return Err(BillingError::UnsupportedContract(other)),
    };
    token_bytes(token)?;
    Ok(VerifiedVoucher {
        legacy_quota,
        provider_id: payload.provider_id,
        product_id: payload.product_id,
        order_id: payload.order_id,
        token_hash: voucher_token_hash(token),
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
        return reconcile(existing, &verified, subscription_id, now);
    }

    // A new claim must be inside its claim window and not unreasonably far in
    // the future. Resolve the quota before inserting so an unsupported token
    // never consumes a redemption slot.
    verified.verify_time(now)?;
    let quota = verified.quota_at(now)?;

    let record = RedemptionRecord {
        key: order,
        subscription_id,
        token_hash: verified.token_hash,
        redeemed_at: now,
    };

    match store.insert_if_absent(record) {
        StoreResult::Inserted => Ok(ClaimedQuota {
            quota,
            provider_id: verified.provider_id,
            product_id: verified.product_id,
            order_id: verified.order_id,
            already_redeemed: false,
        }),
        // Another claim won the race between `get` and `insert`.
        StoreResult::Existing(existing) => reconcile(existing, &verified, subscription_id, now),
    }
}

fn reconcile(
    existing: RedemptionRecord,
    verified: &VerifiedVoucher,
    subscription_id: u64,
    now: u64,
) -> Result<ClaimedQuota, BillingError> {
    if existing.token_hash != verified.token_hash {
        return Err(BillingError::TokenMismatch);
    }
    if existing.subscription_id != subscription_id {
        return Err(BillingError::RedeemedElsewhere);
    }
    Ok(ClaimedQuota {
        quota: verified.quota_at(now)?,
        provider_id: verified.provider_id,
        product_id: verified.product_id,
        order_id: verified.order_id,
        already_redeemed: true,
    })
}

fn validate_payload(payload: &VoucherPayload) -> Result<(), BillingError> {
    if !matches!(payload.contract_id, CONTRACT_ID | PRODUCT_PLAN_CONTRACT_ID) {
        return Err(BillingError::UnsupportedContract(payload.contract_id));
    }
    if payload.expiry_hr > MAX_CLAIM_WINDOW_HOURS {
        // The claim window is capped at one year, to keep outstanding voucher
        // liability finite.
        return Err(BillingError::ClaimWindowTooLong);
    }
    if payload.order_opts.len() != ORDER_OPTS_LEN {
        return Err(BillingError::InvalidOrderOpts("wrong order_opts length"));
    }
    if payload.contract_id == PRODUCT_PLAN_CONTRACT_ID && payload.order_opts != [0; ORDER_OPTS_LEN]
    {
        return Err(BillingError::InvalidOrderOpts(
            "product-plan vouchers must use zero order_opts",
        ));
    }
    Ok(())
}

/// SHA-256 digest of a voucher token for at-rest/order comparison.
pub fn voucher_token_hash(token: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(token.as_bytes()).into()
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
mod tests;
