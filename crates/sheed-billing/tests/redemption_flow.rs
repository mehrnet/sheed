//! End-to-end redemption flows.
//!
//! `sheed-billing` deliberately does not own accounts. These tests model the
//! master's thin account layer on top of the atomic `claim` primitive:
//!
//! * a token with no existing `(provider_id, order_id)` record can bootstrap
//!   a new subscription or top up an existing one;
//! * retrying the same token for the same subscription is idempotent;
//! * retrying it for another subscription is rejected;
//! * a failed verification never allocates an account or burns the order.

use std::collections::BTreeMap;
use std::sync::Arc;

use sheed_billing::{
    Amount, BillingError, GB, InMemoryRedemptionStore, Package, ProviderOrder, Subscription, claim,
};

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Bootstrap,
    TopUp(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Bootstrapped(u64),
    ToppedUp(u64),
    AlreadyRedeemed(u64),
}

#[derive(Debug, PartialEq, Eq)]
enum FlowError {
    Billing(BillingError),
    NoSuchAccount(u64),
}

impl From<BillingError> for FlowError {
    fn from(value: BillingError) -> Self {
        FlowError::Billing(value)
    }
}

impl From<muv::Error> for FlowError {
    fn from(value: muv::Error) -> Self {
        FlowError::Billing(BillingError::Token(value))
    }
}

struct Master {
    key: muv::MasterKey,
    store: InMemoryRedemptionStore,
    accounts: BTreeMap<u64, Subscription>,
    next_account_id: u64,
}

impl Master {
    fn new() -> Self {
        Self {
            key: muv::MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(13))),
            store: InMemoryRedemptionStore::new(),
            accounts: BTreeMap::new(),
            next_account_id: 0,
        }
    }

    fn account(&self, id: u64) -> Option<&Subscription> {
        self.accounts.get(&id)
    }

    fn redeem(&mut self, token: &str, target: Target, now: u64) -> Result<Outcome, FlowError> {
        // Authenticate first so a garbage token never allocates an account.
        // Time is deliberately not enforced here: `claim` enforces it for new
        // claims but still allows an already-redeemed voucher to replay.
        let payload = muv::verify(&self.key, token)?;
        let order = ProviderOrder {
            provider_id: payload.provider_id,
            order_id: payload.order_id,
        };

        // A replay must reuse the account that first claimed the order. A
        // top-up aimed at a different account is rejected by `claim`.
        if let Some(existing) = self.store.get(&order) {
            let target_id = match target {
                Target::Bootstrap => existing.subscription_id,
                Target::TopUp(id) => id,
            };
            let claimed = claim(&self.store, &self.key, token, now, target_id)?;
            debug_assert!(claimed.already_redeemed);
            return Ok(Outcome::AlreadyRedeemed(existing.subscription_id));
        }

        let (subscription_id, bootstrap) = match target {
            Target::Bootstrap => {
                let id = self.next_account_id;
                self.next_account_id = self.next_account_id.checked_add(1).unwrap();
                (id, true)
            }
            Target::TopUp(id) => {
                if !self.accounts.contains_key(&id) {
                    return Err(FlowError::NoSuchAccount(id));
                }
                (id, false)
            }
        };

        // The uniqueness insert is the atomic double-spend guard. Only after
        // it succeeds do we mutate the account. A real master must keep these
        // two steps in one database transaction.
        let claimed = claim(&self.store, &self.key, token, now, subscription_id)?;
        let account = self
            .accounts
            .entry(subscription_id)
            .or_insert_with(|| Subscription::new(subscription_id));
        account.advance(now, 0)?;
        account.activate(claimed.package, now)?;
        Ok(if bootstrap {
            Outcome::Bootstrapped(subscription_id)
        } else {
            Outcome::ToppedUp(subscription_id)
        })
    }
}

fn quota(gb: u32, hours: u16, priority: u8) -> Package {
    Package {
        amount: Amount::Quota { gb },
        schedule: None,
        duration_h: hours,
        device_limit: 0,
        priority,
        burnable: false,
    }
}

fn roaming(rate: u32, hours: u16, priority: u8) -> Package {
    Package {
        amount: Amount::Roaming { centi_per_gb: rate },
        schedule: None,
        duration_h: hours,
        device_limit: 0,
        priority,
        burnable: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn issue_token(
    key: &muv::MasterKey,
    created_at: u64,
    expiry_hr: u16,
    provider_id: u16,
    order_id: u32,
    contract_id: u8,
    order_opts: [u8; 16],
) -> String {
    let payload = muv::VoucherPayload {
        contract_id,
        created_ts: muv::created_ts_at(created_at).unwrap(),
        expiry_hr,
        provider_id,
        product_id: 7,
        order_id,
        order_opts,
    };
    muv::issue(key, &payload).unwrap()
}

fn token(key: &muv::MasterKey, now: u64, provider: u16, order: u32, pkg: &Package) -> String {
    issue_token(key, now, 24, provider, order, 1, pkg.encode().unwrap())
}

fn now() -> u64 {
    muv::FIXED_EPOCH + 1_000_000
}

#[test]
fn bootstrap_then_top_up() {
    let t = now();
    let mut master = Master::new();
    let key = master.key.clone();

    let first = token(&key, t, 0, 1, &quota(10, 720, 0));
    assert_eq!(
        master.redeem(&first, Target::Bootstrap, t).unwrap(),
        Outcome::Bootstrapped(0)
    );
    assert_eq!(master.account(0).unwrap().packages().len(), 1);
    assert_eq!(
        master
            .account(0)
            .unwrap()
            .active()
            .unwrap()
            .terms()
            .priority,
        0
    );

    let second = token(&key, t, 0, 2, &quota(5, 720, 1));
    assert_eq!(
        master.redeem(&second, Target::TopUp(0), t).unwrap(),
        Outcome::ToppedUp(0)
    );
    assert_eq!(master.account(0).unwrap().packages().len(), 2);
    // The higher-priority package is consumed first.
    assert_eq!(
        master
            .account(0)
            .unwrap()
            .active()
            .unwrap()
            .terms()
            .priority,
        0
    );

    // Draining the first package exposes the second one.
    let account = master.accounts.get_mut(&0).unwrap();
    let report = account.charge(10 * GB);
    assert_eq!(report.total_bytes(), 10 * GB);
    assert_eq!(account.active().unwrap().terms().priority, 1);
    assert_eq!(account.active().unwrap().remaining_bytes(), 5 * GB);
}

#[test]
fn same_token_is_redeemed_once() {
    let t = now();
    let mut master = Master::new();
    let key = master.key.clone();
    let a = token(&key, t, 0, 10, &quota(10, 720, 0));
    let b = token(&key, t, 0, 11, &quota(10, 720, 0));

    assert_eq!(
        master.redeem(&a, Target::Bootstrap, t).unwrap(),
        Outcome::Bootstrapped(0)
    );
    assert_eq!(
        master.redeem(&b, Target::Bootstrap, t).unwrap(),
        Outcome::Bootstrapped(1)
    );

    // Bootstrap retry: same account, no duplicate package.
    assert_eq!(
        master.redeem(&a, Target::Bootstrap, t).unwrap(),
        Outcome::AlreadyRedeemed(0)
    );
    // Top-up retry on the owning account: still idempotent.
    assert_eq!(
        master.redeem(&a, Target::TopUp(0), t).unwrap(),
        Outcome::AlreadyRedeemed(0)
    );
    assert_eq!(master.account(0).unwrap().packages().len(), 1);

    // Cross-account top-up is a double-spend attempt.
    assert_eq!(
        master.redeem(&a, Target::TopUp(1), t),
        Err(FlowError::Billing(BillingError::RedeemedElsewhere))
    );
    assert_eq!(master.account(1).unwrap().packages().len(), 1);
}

#[test]
fn a_different_token_cannot_claim_the_same_order() {
    let t = now();
    let mut master = Master::new();
    let key = master.key.clone();
    let original = token(&key, t, 7, 9, &quota(10, 720, 0));
    let forged = token(&key, t, 7, 9, &quota(999, 720, 0));

    master.redeem(&original, Target::Bootstrap, t).unwrap();
    assert_eq!(
        master.redeem(&forged, Target::Bootstrap, t),
        Err(FlowError::Billing(BillingError::TokenMismatch))
    );
    assert_eq!(master.accounts.len(), 1);
    assert_eq!(master.account(0).unwrap().packages().len(), 1);
}

#[test]
fn provider_id_is_an_order_namespace() {
    let t = now();
    let mut master = Master::new();
    let key = master.key.clone();

    // Provider 0 is the master/panel channel, but order 5 is still scoped by
    // provider: provider 1 may use the same order id.
    let master_channel = token(&key, t, 0, 5, &quota(10, 720, 0));
    let reseller = token(&key, t, 1, 5, &quota(10, 720, 0));

    assert_eq!(
        master
            .redeem(&master_channel, Target::Bootstrap, t)
            .unwrap(),
        Outcome::Bootstrapped(0)
    );
    assert_eq!(
        master.redeem(&reseller, Target::Bootstrap, t).unwrap(),
        Outcome::Bootstrapped(1)
    );
    assert_eq!(master.accounts.len(), 2);
}

#[test]
fn expired_tampered_and_future_tokens_allocate_nothing() {
    let t = now();
    let mut master = Master::new();
    let key = master.key.clone();

    let expired = issue_token(&key, t, 1, 0, 1, 1, quota(10, 720, 0).encode().unwrap());
    assert_eq!(
        master.redeem(&expired, Target::Bootstrap, t + HOUR + 1),
        Err(FlowError::Billing(BillingError::Token(muv::Error::Expired)))
    );

    let valid = token(&key, t, 0, 2, &quota(10, 720, 0));
    let mut bytes = valid.into_bytes();
    bytes[5] = if bytes[5] == b'a' { b'b' } else { b'a' };
    let tampered = String::from_utf8(bytes).unwrap();
    assert!(matches!(
        master.redeem(&tampered, Target::Bootstrap, t),
        Err(FlowError::Billing(BillingError::Token(
            muv::Error::Authentication
        )))
    ));

    let future = issue_token(
        &key,
        t + 301,
        24,
        0,
        3,
        1,
        quota(10, 720, 0).encode().unwrap(),
    );
    assert_eq!(
        master.redeem(&future, Target::Bootstrap, t),
        Err(FlowError::Billing(BillingError::Token(
            muv::Error::NotYetValid
        )))
    );

    assert_eq!(master.accounts.len(), 0);
    assert!(master.store.is_empty());
}

#[test]
fn unsupported_contract_and_invalid_package_are_rejected() {
    let t = now();
    let mut master = Master::new();
    let key = master.key.clone();

    let unsupported = issue_token(&key, t, 24, 0, 1, 2, quota(10, 720, 0).encode().unwrap());
    assert_eq!(
        master.redeem(&unsupported, Target::Bootstrap, t),
        Err(FlowError::Billing(BillingError::UnsupportedContract(2)))
    );

    // Quota kind, duration 1h, amount 0 -> invalid.
    let mut opts = [0u8; 16];
    opts[6..8].copy_from_slice(&1u16.to_be_bytes());
    let zero_quota = issue_token(&key, t, 24, 0, 2, 1, opts);
    assert!(matches!(
        master.redeem(&zero_quota, Target::Bootstrap, t),
        Err(FlowError::Billing(BillingError::InvalidOrderOpts(_)))
    ));

    // Reserved byte must be zero.
    let mut opts = quota(10, 720, 0).encode().unwrap();
    opts[15] = 1;
    let reserved = issue_token(&key, t, 24, 0, 3, 1, opts);
    assert!(matches!(
        master.redeem(&reserved, Target::Bootstrap, t),
        Err(FlowError::Billing(BillingError::InvalidOrderOpts(_)))
    ));

    assert_eq!(master.accounts.len(), 0);
    assert!(master.store.is_empty());
}

#[test]
fn claim_window_is_capped_at_one_year() {
    let t = now();
    let mut master = Master::new();
    let key = master.key.clone();
    let token = issue_token(&key, t, 8_761, 0, 1, 1, quota(10, 720, 0).encode().unwrap());
    assert_eq!(
        master.redeem(&token, Target::Bootstrap, t),
        Err(FlowError::Billing(BillingError::ClaimWindowTooLong))
    );
    assert_eq!(master.accounts.len(), 0);
    assert!(master.store.is_empty());
}

#[test]
fn top_up_requires_an_existing_account() {
    let t = now();
    let mut master = Master::new();
    let key = master.key.clone();
    let token = token(&key, t, 0, 1, &quota(10, 720, 0));
    assert_eq!(
        master.redeem(&token, Target::TopUp(42), t),
        Err(FlowError::NoSuchAccount(42))
    );
    assert!(master.store.is_empty());
}

#[test]
fn roaming_top_up_drains_the_shared_balance_then_quota() {
    let t = now();
    let mut master = Master::new();
    let key = master.key.clone();

    let pass = token(&key, t, 0, 1, &roaming(500, 720, 0));
    master.redeem(&pass, Target::Bootstrap, t).unwrap();
    master
        .accounts
        .get_mut(&0)
        .unwrap()
        .credit(1000, t)
        .unwrap();
    assert_eq!(
        master
            .account(0)
            .unwrap()
            .active()
            .unwrap()
            .terms()
            .priority,
        0
    );

    let account = master.accounts.get_mut(&0).unwrap();
    let report = account.charge(GB);
    assert_eq!(report.total_bytes(), GB);
    assert_eq!(report.total_centi(), 500);
    assert_eq!(account.balance_centi(), 500);

    // A prepaid quota package tops up the same account and waits behind the
    // roaming pass.
    let quota_token = token(&key, t, 0, 2, &quota(10, 720, 1));
    assert_eq!(
        master.redeem(&quota_token, Target::TopUp(0), t).unwrap(),
        Outcome::ToppedUp(0)
    );
    let account = master.accounts.get_mut(&0).unwrap();
    let report = account.charge(2 * GB);
    assert_eq!(report.total_centi(), 500); // drains the last balance on the pass
    assert_eq!(account.balance_centi(), 0);
    assert_eq!(account.active().unwrap().terms().priority, 1);
}

#[test]
fn concurrent_bootstrap_has_exactly_one_winner() {
    let t = now();
    let master = Master::new();
    let key = master.key.clone();
    let token = token(&key, t, 0, 77, &quota(10, 720, 0));
    let store = Arc::new(InMemoryRedemptionStore::new());
    let barrier = Arc::new(std::sync::Barrier::new(16));

    let mut handles = Vec::new();
    for i in 0..16u64 {
        let store = store.clone();
        let key = key.clone();
        let token = token.clone();
        let barrier = barrier.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            claim(&*store, &key, &token, t, i)
        }));
    }

    let mut winners = 0;
    let mut losers = 0;
    for handle in handles {
        match handle.join().unwrap() {
            Ok(claimed) => {
                assert!(!claimed.already_redeemed);
                winners += 1;
            }
            Err(BillingError::RedeemedElsewhere) => losers += 1,
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
    assert_eq!(winners, 1);
    assert_eq!(losers, 15);
    assert_eq!(store.len(), 1);
}

#[test]
fn a_redeemed_token_replays_after_its_claim_window() {
    let t = now();
    let mut master = Master::new();
    let key = master.key.clone();
    let voucher = token(&key, t, 0, 1, &quota(10, 720, 0));
    let other = token(&key, t, 0, 2, &quota(1, 720, 0));

    master.redeem(&voucher, Target::Bootstrap, t).unwrap();
    master.redeem(&other, Target::Bootstrap, t).unwrap();

    // The claim window (24h) is over, but the owner still gets an idempotent
    // answer and no duplicate package.
    let later = t + 25 * HOUR;
    assert_eq!(
        master.redeem(&voucher, Target::Bootstrap, later).unwrap(),
        Outcome::AlreadyRedeemed(0)
    );
    assert_eq!(master.account(0).unwrap().packages().len(), 1);

    // Another account cannot claim the spent token.
    assert_eq!(
        master.redeem(&voucher, Target::TopUp(1), later),
        Err(FlowError::Billing(BillingError::RedeemedElsewhere))
    );
}

#[test]
fn a_top_up_queues_until_the_active_package_ends() {
    let t = now();
    let mut master = Master::new();
    let key = master.key.clone();
    let base = token(&key, t, 0, 1, &quota(10, 720, 5));
    master.redeem(&base, Target::Bootstrap, t).unwrap();

    // A shorter top-up joins the queue; it does not preempt the active
    // package and its validity clock does not start yet.
    let short = token(&key, t, 0, 2, &quota(1, 1, 5));
    master.redeem(&short, Target::TopUp(0), t + DAY).unwrap();
    let account = master.account(0).unwrap();
    assert_eq!(account.packages().len(), 2);
    assert_eq!(account.active().unwrap().terms().duration_h, 720);
    assert!(
        account
            .packages()
            .iter()
            .any(|package| package.terms().duration_h == 1 && package.queued())
    );

    // Once the base package expires, the queued top-up starts its clock.
    let account = master.accounts.get_mut(&0).unwrap();
    account.advance(t + 720 * HOUR, 0).unwrap();
    assert_eq!(account.active().unwrap().terms().duration_h, 1);
    assert!(account.active().unwrap().started());
}
