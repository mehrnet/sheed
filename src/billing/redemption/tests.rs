use super::*;
use crate::billing::legacy::LegacyQuotaV1;
use std::sync::Arc;

fn key() -> crate::muv::MasterKey {
    crate::muv::MasterKey::from_bytes(core::array::from_fn(|i| i as u8))
}

fn quota() -> LegacyQuotaV1 {
    LegacyQuotaV1 {
        gb: 10,
        schedule: None,
        duration_h: 720,
        priority: 0,
        burnable: false,
    }
}

fn token(now: u64, provider: u16, order: u32, pkg: &LegacyQuotaV1, expiry_hr: u16) -> String {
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
    assert_eq!(a.quota, quota().to_quota(now).unwrap());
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
    assert_eq!(replay.quota.bytes, first.quota.bytes);
    assert_eq!(replay.quota.priority, first.quota.priority);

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

#[test]
fn verifies_product_plan_tokens_without_legacy_order_opts() {
    let now = crate::muv::FIXED_EPOCH + 1000;
    let payload = VoucherPayload {
        contract_id: crate::billing::PRODUCT_PLAN_CONTRACT_ID,
        created_ts: crate::muv::created_ts_at(now).unwrap(),
        expiry_hr: 24,
        provider_id: 7,
        product_id: 9,
        order_id: 12,
        order_opts: [0u8; 16],
    };
    let token = crate::muv::issue(&key(), &payload).unwrap();
    let verified = verify_claim(&key(), &token).unwrap();
    assert!(verified.is_product_plan());
    assert_eq!(
        verified.contract_id(),
        crate::billing::PRODUCT_PLAN_CONTRACT_ID
    );
    assert_eq!(
        verified.quota_at(now),
        Err(BillingError::ProductPlanRequired)
    );

    let store = InMemoryRedemptionStore::new();
    assert_eq!(
        claim(&store, &key(), &token, now, 1),
        Err(BillingError::ProductPlanRequired)
    );
    assert!(store.is_empty());

    let bad_opts = VoucherPayload {
        order_opts: [1u8; 16],
        ..payload
    };
    let bad_token = crate::muv::issue(&key(), &bad_opts).unwrap();
    assert_eq!(
        verify_claim(&key(), &bad_token),
        Err(BillingError::InvalidOrderOpts(
            "product-plan vouchers must use zero order_opts"
        ))
    );
}
