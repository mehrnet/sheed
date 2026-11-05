//! Persistence and transactional redemption tests.

use std::sync::{Arc, Barrier};

use muv::MasterKey;
use sheed_billing::{Amount, BillingError, GB, Package, Subscription};
use sheed_store::{RedeemOutcome, RedeemTarget, Store, StoreError};

const NOW: u64 = muv::FIXED_EPOCH + 1_000_000;

fn key() -> MasterKey {
    MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(17)))
}

fn quota(gb: u32, hours: u16, priority: u8) -> Package {
    Package {
        amount: Amount::Quota { gb },
        schedule: None,
        duration_h: hours,
        device_limit: 0,
        priority,
        burnable: true,
    }
}

fn token(
    key: &MasterKey,
    created_at: u64,
    provider_id: u16,
    order_id: u32,
    package: &Package,
    expiry_hr: u16,
) -> String {
    let payload = muv::VoucherPayload {
        contract_id: sheed_billing::CONTRACT_ID,
        created_ts: muv::created_ts_at(created_at).unwrap(),
        expiry_hr,
        provider_id,
        product_id: 1,
        order_id,
        order_opts: package.encode().unwrap(),
    };
    muv::issue(key, &payload).unwrap()
}

fn subscription() -> Subscription {
    let mut subscription = Subscription::with_balance(7, 1_234);
    subscription.activate(quota(10, 720, 0), NOW).unwrap();
    subscription.charge(GB);
    subscription
}

#[test]
fn save_and_load_preserves_exact_state() {
    let store = Store::open_in_memory().unwrap();
    let subscription = subscription();
    let snapshot = subscription.snapshot();
    store.save_subscription(&subscription, 9, NOW + 1).unwrap();

    let loaded = store.load().unwrap();
    assert_eq!(loaded.subscriptions.len(), 1);
    let persisted = &loaded.subscriptions[0];
    assert_eq!(persisted.id, 7);
    assert_eq!(persisted.control_version, 9);
    assert_eq!(persisted.subscription.snapshot(), snapshot);
    assert_eq!(persisted.subscription.balance_centi(), 1_234);
    assert!(persisted.subscription.active().is_some());
}

#[test]
fn state_survives_a_file_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("master.db");
    let snapshot = {
        let store = Store::open(&path).unwrap();
        let subscription = subscription();
        store.save_subscription(&subscription, 3, NOW + 1).unwrap();
        subscription.snapshot()
    };

    let store = Store::open(&path).unwrap();
    let loaded = store.load().unwrap();
    assert_eq!(loaded.subscriptions.len(), 1);
    assert_eq!(loaded.subscriptions[0].subscription.snapshot(), snapshot);
    assert_eq!(loaded.subscriptions[0].control_version, 3);
}

#[test]
fn assignments_roundtrip_and_remove() {
    let store = Store::open_in_memory().unwrap();
    store
        .save_subscription(&Subscription::new(1), 1, NOW)
        .unwrap();
    store.save_assignment(5, 1).unwrap();
    store.save_assignment(6, 1).unwrap();
    store.save_assignment(5, 1).unwrap(); // idempotent

    let loaded = store.load().unwrap();
    assert_eq!(loaded.assignments, vec![(5, 1), (6, 1)]);

    store.remove_assignment(5, 1).unwrap();
    let loaded = store.load().unwrap();
    assert_eq!(loaded.assignments, vec![(6, 1)]);
}

#[test]
fn bootstrap_then_top_up() {
    let store = Store::open_in_memory().unwrap();
    let key = key();

    let first = token(&key, NOW, 0, 1, &quota(10, 720, 0), 24);
    let result = store
        .redeem(&key, &first, RedeemTarget::Bootstrap, NOW)
        .unwrap();
    assert_eq!(result.outcome, RedeemOutcome::Bootstrapped);
    assert_eq!(result.subscription_id, 0);
    assert_eq!(result.subscription.packages().len(), 1);
    assert_eq!(result.control_version, 2);
    assert!(store.get_redemption(0, 1).unwrap().is_some());

    let second = token(&key, NOW, 0, 2, &quota(5, 720, 1), 24);
    let result = store
        .redeem(&key, &second, RedeemTarget::TopUp(0), NOW + 1)
        .unwrap();
    assert_eq!(result.outcome, RedeemOutcome::ToppedUp);
    assert_eq!(result.subscription_id, 0);
    assert_eq!(result.subscription.packages().len(), 2);
    assert_eq!(result.control_version, 3);

    let loaded = store.load().unwrap();
    assert_eq!(loaded.subscriptions.len(), 1);
    assert_eq!(loaded.subscriptions[0].id, 0);
    assert_eq!(loaded.subscriptions[0].control_version, 3);
    assert_eq!(loaded.subscriptions[0].subscription.packages().len(), 2);
}

#[test]
fn replay_is_idempotent_and_bound_to_one_account() {
    let store = Store::open_in_memory().unwrap();
    let key = key();
    let first = token(&key, NOW, 0, 1, &quota(10, 720, 0), 24);
    let created = store
        .redeem(&key, &first, RedeemTarget::Bootstrap, NOW)
        .unwrap();

    let replay = store
        .redeem(&key, &first, RedeemTarget::Bootstrap, NOW + 10)
        .unwrap();
    assert_eq!(replay.outcome, RedeemOutcome::AlreadyRedeemed);
    assert_eq!(replay.subscription_id, 0);
    assert_eq!(replay.control_version, created.control_version);
    assert_eq!(replay.subscription.packages().len(), 1);

    let replay = store
        .redeem(&key, &first, RedeemTarget::TopUp(0), NOW + 10)
        .unwrap();
    assert_eq!(replay.outcome, RedeemOutcome::AlreadyRedeemed);

    let second = token(&key, NOW, 0, 2, &quota(1, 720, 0), 24);
    let second = store
        .redeem(&key, &second, RedeemTarget::Bootstrap, NOW + 11)
        .unwrap();
    assert_eq!(second.subscription_id, 1);

    let error = store
        .redeem(&key, &first, RedeemTarget::TopUp(1), NOW + 12)
        .unwrap_err();
    assert!(matches!(
        error,
        StoreError::Billing(BillingError::RedeemedElsewhere)
    ));
    assert_eq!(store.load().unwrap().subscriptions.len(), 2);
}

#[test]
fn a_different_token_cannot_claim_the_same_order() {
    let store = Store::open_in_memory().unwrap();
    let key = key();
    let original = token(&key, NOW, 7, 9, &quota(10, 720, 0), 24);
    let forged = token(&key, NOW, 7, 9, &quota(999, 720, 0), 24);

    store
        .redeem(&key, &original, RedeemTarget::Bootstrap, NOW)
        .unwrap();
    let error = store
        .redeem(&key, &forged, RedeemTarget::Bootstrap, NOW + 1)
        .unwrap_err();
    assert!(matches!(
        error,
        StoreError::Billing(BillingError::TokenMismatch)
    ));

    let loaded = store.load().unwrap();
    assert_eq!(loaded.subscriptions.len(), 1);
    assert_eq!(loaded.subscriptions[0].subscription.packages().len(), 1);
}

#[test]
fn expired_tokens_are_not_stored() {
    let store = Store::open_in_memory().unwrap();
    let key = key();
    let expired = token(&key, NOW, 0, 1, &quota(10, 720, 0), 1);
    let error = store
        .redeem(&key, &expired, RedeemTarget::Bootstrap, NOW + 3_601)
        .unwrap_err();
    assert!(matches!(
        error,
        StoreError::Billing(BillingError::Token(muv::Error::Expired))
    ));
    assert!(store.load().unwrap().subscriptions.is_empty());
    assert!(store.get_redemption(0, 1).unwrap().is_none());
}

#[test]
fn top_up_requires_an_existing_account() {
    let store = Store::open_in_memory().unwrap();
    let key = key();
    let token = token(&key, NOW, 0, 1, &quota(10, 720, 0), 24);
    let error = store
        .redeem(&key, &token, RedeemTarget::TopUp(42), NOW)
        .unwrap_err();
    assert!(matches!(error, StoreError::NoSuchAccount(42)));
    assert!(store.load().unwrap().subscriptions.is_empty());
    assert!(store.get_redemption(0, 1).unwrap().is_none());
}

#[test]
fn next_subscription_id_is_monotonic() {
    let store = Store::open_in_memory().unwrap();
    assert_eq!(store.next_subscription_id().unwrap(), 0);
    assert_eq!(store.next_subscription_id().unwrap(), 1);
}

#[test]
fn concurrent_bootstrap_has_one_winner() {
    let store = Arc::new(Store::open_in_memory().unwrap());
    let key = key();
    let token = token(&key, NOW, 0, 77, &quota(10, 720, 0), 24);
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for _ in 0..8 {
        let store = store.clone();
        let key = key.clone();
        let token = token.clone();
        let barrier = barrier.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            store.redeem(&key, &token, RedeemTarget::Bootstrap, NOW)
        }));
    }

    let mut bootstrapped = 0;
    let mut already = 0;
    for handle in handles {
        let result = handle.join().unwrap().unwrap();
        match result.outcome {
            RedeemOutcome::Bootstrapped => bootstrapped += 1,
            RedeemOutcome::AlreadyRedeemed => already += 1,
            RedeemOutcome::ToppedUp => panic!("unexpected top-up"),
        }
    }
    assert_eq!(bootstrapped, 1);
    assert_eq!(already, 7);
    let loaded = store.load().unwrap();
    assert_eq!(loaded.subscriptions.len(), 1);
    assert_eq!(loaded.subscriptions[0].subscription.packages().len(), 1);
}
