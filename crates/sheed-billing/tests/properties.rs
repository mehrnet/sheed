//! Property tests for the billing invariants.
//!
//! The oracle tests intentionally use an independent, slow implementation
//! (scanning every 15-minute slot) so a bug in the fast path is caught rather
//! than mirrored.

use proptest::prelude::*;
use sheed_billing::{
    Amount, GB, InMemoryRedemptionStore, Package, Schedule, Subscription, affordable_bytes, claim,
    roaming_cost,
};

const T0: u64 = 1_800_000_000;
const SLOT: u64 = 900;
const DAY: u64 = 86_400;

// ---------------------------------------------------------------------------
// Strategies
// ---------------------------------------------------------------------------

fn arb_schedule() -> impl Strategy<Value = Schedule> {
    (-48i8..=56, 1u8..=0x7f, 0u8..=95, 1u8..=96)
        .prop_filter("start and end must differ", |(_, _, start, end)| {
            start != end
        })
        .prop_map(|(tz_offset_15m, days, start_slot, end_slot)| Schedule {
            tz_offset_15m,
            days,
            start_slot,
            end_slot,
        })
}

fn arb_amount() -> impl Strategy<Value = Amount> {
    prop_oneof![
        (1u32..=u32::MAX).prop_map(|gb| Amount::Quota { gb }),
        (1u32..=u32::MAX).prop_map(|centi_per_gb| Amount::Roaming { centi_per_gb }),
    ]
}

fn arb_package() -> impl Strategy<Value = Package> {
    (
        arb_amount(),
        prop::option::of(arb_schedule()),
        1u16..=8_760,
        any::<u8>(),
        any::<u8>(),
        any::<bool>(),
    )
        .prop_map(
            |(amount, schedule, duration_h, device_limit, priority, burnable)| Package {
                amount,
                schedule,
                duration_h,
                device_limit,
                priority,
                burnable,
            },
        )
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

fn roaming(rate: u32, hours: u16, priority: u8) -> Package {
    Package {
        amount: Amount::Roaming { centi_per_gb: rate },
        schedule: None,
        duration_h: hours,
        device_limit: 0,
        priority,
        burnable: true,
    }
}

fn test_key() -> muv::MasterKey {
    muv::MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(11)))
}

// ---------------------------------------------------------------------------
// Schedule oracle
// ---------------------------------------------------------------------------

/// Every schedule boundary is aligned to a 15-minute UTC slot, so scanning
/// slots is a complete oracle. Ten days cover any weekly schedule.
fn brute_next_transition(s: &Schedule, now: u64) -> Option<u64> {
    let mut t = (now / SLOT + 1) * SLOT;
    let limit = now.saturating_add(10 * DAY);
    while t <= limit {
        if s.is_open(t) != s.is_open(t - 1) {
            return Some(t);
        }
        t += SLOT;
    }
    None
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn next_transition_matches_the_slot_oracle(
        s in arb_schedule(),
        offset in 0u64..(14 * DAY),
    ) {
        let now = T0 + offset;
        let expected = brute_next_transition(&s, now);
        let actual = s.next_transition(now);
        prop_assert_eq!(actual, expected);

        match actual {
            Some(t) => {
                prop_assert!(t > now);
                // The state is constant on [now, t) and flips at t.
                prop_assert_eq!(s.is_open(now), s.is_open(t - 1));
                prop_assert_ne!(s.is_open(t - 1), s.is_open(t));
            }
            None => prop_assert!(s.is_open(now)),
        }
    }

    #[test]
    fn next_transition_within_is_a_clamped_oracle(
        s in arb_schedule(),
        offset in 0u64..(14 * DAY),
        delta in 1u64..(9 * DAY),
    ) {
        let now = T0 + offset;
        let until = now + delta;
        let expected = match brute_next_transition(&s, now) {
            Some(t) if t < until => Some(t),
            _ => Some(until),
        };
        prop_assert_eq!(s.next_transition_within(now, until), expected);
        prop_assert_eq!(s.next_transition_within(now, now), None);
        prop_assert_eq!(s.next_transition_within(now, now.saturating_sub(1)), None);
    }

    #[test]
    fn a_permanently_open_window_has_no_transition(
        tz in -48i8..=56,
        offset in 0u64..(14 * DAY),
    ) {
        let s = Schedule {
            tz_offset_15m: tz,
            days: 0x7f,
            start_slot: 0,
            end_slot: 96,
        };
        prop_assert!(s.is_open(T0 + offset));
        prop_assert_eq!(s.next_transition(T0 + offset), None);
    }
}

// ---------------------------------------------------------------------------
// Package codec
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn package_codec_roundtrips(p in arb_package()) {
        let encoded = p.encode().unwrap();
        prop_assert_eq!(Package::decode(1, &encoded).unwrap(), p);
    }

    #[test]
    fn decoded_bytes_are_canonical(
        contract in any::<u8>(),
        bytes in prop::collection::vec(any::<u8>(), 16..=16),
    ) {
        let bytes: [u8; 16] = bytes.try_into().unwrap();
        if let Ok(p) = Package::decode(contract, &bytes) {
            prop_assert_eq!(p.encode().unwrap(), bytes);
        }
    }

    #[test]
    fn valid_packages_survive_validation(p in arb_package()) {
        let encoded = p.encode().unwrap();
        let decoded = Package::decode(1, &encoded).unwrap();
        prop_assert!(decoded.validate().is_ok());
        match decoded.amount {
            Amount::Quota { gb } => prop_assert!(gb >= 1),
            Amount::Roaming { centi_per_gb } => prop_assert!(centi_per_gb >= 1),
        }
        prop_assert!((1..=8_760).contains(&decoded.duration_h));
        if let Some(s) = decoded.schedule {
            prop_assert!(s.validate());
        }
    }
}

// ---------------------------------------------------------------------------
// Selection
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn selection_is_the_minimum_eligible_key(
        packages in prop::collection::vec(arb_package(), 1..=8),
        balance in 0u64..=1_000_000,
        offset in 0u64..(30 * DAY),
    ) {
        let mut s = Subscription::with_balance(1, balance);
        for p in packages {
            s.activate(p, T0).unwrap();
        }
        let now = T0 + offset;
        let expected = s
            .packages()
            .iter()
            .filter(|p| p.is_eligible(now, s.balance_centi(), s.active_devices()))
            .min_by_key(|p| (p.terms().priority, p.expires_at(), p.activation_seq()))
            .map(|p| p.id());
        let actual = s.select(now).map(|i| s.packages()[i].id());
        prop_assert_eq!(actual, expected);

        // Crossing a package's expiry can never resurrect it.
        for p in s.packages() {
            if now >= p.expires_at() {
                prop_assert!(!p.is_eligible(now, s.balance_centi(), s.active_devices()));
            }
        }
    }

    #[test]
    fn selection_never_prefers_a_worse_key(
        packages in prop::collection::vec(arb_package(), 1..=8),
        balance in 0u64..=1_000_000,
        offset in 0u64..(30 * DAY),
    ) {
        let mut s = Subscription::with_balance(1, balance);
        for p in packages {
            s.activate(p, T0).unwrap();
        }
        let now = T0 + offset;
        if let Some(index) = s.select(now) {
            let chosen = &s.packages()[index];
            for other in s.packages() {
                if other.is_eligible(now, s.balance_centi(), s.active_devices()) {
                    let chosen_key = (chosen.terms().priority, chosen.expires_at(), chosen.activation_seq());
                    let other_key = (other.terms().priority, other.expires_at(), other.activation_seq());
                    prop_assert!(chosen_key <= other_key);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Consumption and conservation
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn quota_charge_conserves_bytes(
        quotas in prop::collection::vec(1u32..=256, 1..=6),
        charges in prop::collection::vec(0u64..=(4 * GB), 1..=20),
    ) {
        let wanted: u64 = charges.iter().sum();
        let total_quota: u64 = quotas.iter().map(|gb| u64::from(*gb) * GB).sum();
        let mut s = Subscription::new(1);
        let mut ids = Vec::new();
        for (i, gb) in quotas.iter().enumerate() {
            ids.push(s.activate(quota(*gb, 720, i as u8), T0).unwrap());
        }

        let mut charged = 0u64;
        let mut unconsumed = 0u64;
        for want in charges {
            let report = s.charge(want);
            prop_assert_eq!(report.total_bytes() + report.unconsumed, want);
            prop_assert_eq!(report.total_centi(), 0);
            for entry in &report.entries {
                prop_assert!(ids.contains(&entry.package_id));
                prop_assert!(entry.bytes <= want);
            }
            charged += report.total_bytes();
            unconsumed += report.unconsumed;
        }

        let remaining: u64 = s.packages().iter().map(|p| p.remaining_bytes()).sum();
        prop_assert_eq!(remaining + charged, total_quota);
        prop_assert_eq!(charged + unconsumed, wanted);
        for (p, gb) in s.packages().iter().zip(&quotas) {
            prop_assert!(p.remaining_bytes() <= u64::from(*gb) * GB);
        }
    }

    #[test]
    fn roaming_charge_conserves_balance(
        balance in 0u64..=1_000_000,
        rate in 1u32..=100_000,
        charges in prop::collection::vec(0u64..=(8 * GB), 1..=20),
    ) {
        let mut s = Subscription::with_balance(1, balance);
        let id = s.activate(roaming(rate, 720, 0), T0).unwrap();

        let mut charged = 0u64;
        let mut unconsumed = 0u64;
        let mut spent = 0u64;
        let wanted: u64 = charges.iter().sum();
        let mut last_unconsumed = 0u64;

        for want in charges {
            let report = s.charge(want);
            prop_assert_eq!(report.total_bytes() + report.unconsumed, want);
            charged += report.total_bytes();
            unconsumed += report.unconsumed;
            spent += report.total_centi();
            last_unconsumed = report.unconsumed;
            prop_assert!(spent <= balance);
            prop_assert!(spent + s.balance_centi() == balance);
        }

        prop_assert_eq!(charged + unconsumed, wanted);
        prop_assert_eq!(spent + s.balance_centi(), balance);
        // A roaming pass has no quota of its own.
        prop_assert_eq!(s.package(id).unwrap().remaining_bytes(), 0);
        if last_unconsumed > 0 {
            // The request could not be fully paid for: the balance cannot buy
            // even one more byte at the current remainder.
            let p = s.package(id).unwrap();
            prop_assert_eq!(
                affordable_bytes(s.balance_centi(), rate, p.roam_remainder_num()),
                0
            );
        }
    }

    #[test]
    fn roaming_cost_is_exact_floor(
        rate in 1u32..=1_000_000,
        remainder in 0u64..GB,
        bytes in 0u64..=(4 * GB),
    ) {
        let (cost, new_remainder) = roaming_cost(rate, remainder, bytes);
        let numerator = u128::from(remainder) + u128::from(rate) * u128::from(bytes);
        prop_assert_eq!(u128::from(cost), numerator / u128::from(GB));
        prop_assert_eq!(u128::from(new_remainder), numerator % u128::from(GB));
        prop_assert!(new_remainder < GB);
        prop_assert_eq!(roaming_cost(rate, remainder, 0), (0, remainder));
    }

    #[test]
    fn affordable_is_the_largest_purchase(
        balance in 0u64..=1_000_000,
        rate in 1u32..=1_000_000,
        remainder in 0u64..GB,
    ) {
        let affordable = affordable_bytes(balance, rate, remainder);
        let (cost, _) = roaming_cost(rate, remainder, affordable);
        prop_assert!(cost <= balance);
        if affordable < u64::MAX {
            let (next_cost, _) = roaming_cost(rate, remainder, affordable + 1);
            prop_assert!(next_cost > balance);
        }
        if balance == 0 || rate == 0 {
            prop_assert_eq!(affordable, 0);
        }
    }
}

// ---------------------------------------------------------------------------
// Redemption
// ---------------------------------------------------------------------------

fn voucher_token(payload: &muv::VoucherPayload) -> String {
    muv::issue(&test_key(), payload).unwrap()
}

fn package_opts() -> [u8; 16] {
    Package {
        amount: Amount::Quota { gb: 10 },
        schedule: None,
        duration_h: 720,
        device_limit: 0,
        priority: 3,
        burnable: false,
    }
    .encode()
    .unwrap()
}

fn payload_at(now: u64, provider_id: u16, order_id: u32) -> muv::VoucherPayload {
    muv::VoucherPayload {
        contract_id: sheed_billing::CONTRACT_ID,
        created_ts: muv::created_ts_at(now).unwrap(),
        expiry_hr: 24,
        provider_id,
        product_id: 7,
        order_id,
        order_opts: package_opts(),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn claim_is_idempotent_per_subscription_and_rejects_other_targets(
        provider_id in any::<u16>(),
        order_id in any::<u32>(),
        sub_a in any::<u64>(),
        sub_b in any::<u64>(),
    ) {
        let now = muv::FIXED_EPOCH + 1_000_000;
        let payload = payload_at(now, provider_id, order_id);
        let token = voucher_token(&payload);
        let store = InMemoryRedemptionStore::new();

        let first = claim(&store, &test_key(), &token, now, sub_a).unwrap();
        prop_assert!(!first.already_redeemed);
        let second = claim(&store, &test_key(), &token, now, sub_a).unwrap();
        prop_assert!(second.already_redeemed);
        prop_assert_eq!(second.package, first.package);
        prop_assert_eq!(store.len(), 1);

        if sub_a != sub_b {
            prop_assert!(claim(&store, &test_key(), &token, now, sub_b).is_err());
        }
    }

    #[test]
    fn tampered_tokens_never_burn_the_slot(
        index in 0usize..muv::TOKEN_LEN,
        replacement in 0u8..62,
    ) {
        let now = muv::FIXED_EPOCH + 1_000_000;
        let payload = payload_at(now, 7, 9);
        let token = voucher_token(&payload);
        let alphabet = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let mut bytes = token.clone().into_bytes();
        let new = alphabet[replacement as usize];
        prop_assume!(bytes[index] != new);
        bytes[index] = new;
        let tampered = String::from_utf8(bytes).unwrap();

        let store = InMemoryRedemptionStore::new();
        prop_assert!(claim(&store, &test_key(), &tampered, now, 1).is_err());
        prop_assert!(store.is_empty());
        // The authentic token still works afterwards.
        prop_assert!(claim(&store, &test_key(), &token, now, 1).is_ok());
    }

    #[test]
    fn wrong_length_tokens_never_touch_the_store(s in ".{0,100}") {
        let store = InMemoryRedemptionStore::new();
        let now = muv::FIXED_EPOCH + 1_000_000;
        if s.len() != muv::TOKEN_LEN {
            prop_assert!(claim(&store, &test_key(), &s, now, 1).is_err());
            prop_assert!(store.is_empty());
        }
    }
}
