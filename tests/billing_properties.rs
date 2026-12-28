//! Property tests for the billing invariants.
//!
//! The oracle tests intentionally use an independent, slow implementation
//! (scanning every 15-minute slot) so a bug in the fast path is caught rather
//! than mirrored.

use proptest::prelude::*;
use sheed::billing::{
    GB, InMemoryRedemptionStore, LegacyQuotaV1, Quota, Schedule, Subscription, claim,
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

fn arb_quota() -> impl Strategy<Value = Quota> {
    (
        1u64..=256 * GB,
        prop::option::of(0u64..=8_760),
        prop::option::of(arb_schedule()),
        any::<u8>(),
        any::<bool>(),
    )
        .prop_map(|(bytes, duration_h, schedule, priority, burnable)| Quota {
            bytes: Some(bytes),
            expires_at: duration_h.map(|hours| T0 + hours * 3600),
            schedule,
            priority,
            burnable,
        })
}

fn arb_legacy_quota() -> impl Strategy<Value = LegacyQuotaV1> {
    (
        1u32..=u32::MAX,
        prop::option::of(arb_schedule()),
        1u16..=8_760,
        any::<u8>(),
        any::<bool>(),
    )
        .prop_map(
            |(gb, schedule, duration_h, priority, burnable)| LegacyQuotaV1 {
                gb,
                schedule,
                duration_h,
                priority,
                burnable,
            },
        )
}

fn quota(gb: u32, hours: u16, priority: u8) -> Quota {
    Quota {
        bytes: Some(u64::from(gb) * GB),
        expires_at: Some(T0 + u64::from(hours) * 3600),
        schedule: None,
        priority,
        burnable: true,
    }
}

fn test_key() -> sheed::muv::MasterKey {
    sheed::muv::MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(11)))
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
// Legacy quota codec
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn legacy_quota_codec_roundtrips(p in arb_legacy_quota()) {
        let encoded = p.encode().unwrap();
        prop_assert_eq!(LegacyQuotaV1::decode(1, &encoded).unwrap(), p);
    }

    #[test]
    fn decoded_legacy_bytes_are_canonical(
        contract in any::<u8>(),
        bytes in prop::collection::vec(any::<u8>(), 16..=16),
    ) {
        let bytes: [u8; 16] = bytes.try_into().unwrap();
        if let Ok(p) = LegacyQuotaV1::decode(contract, &bytes) {
            let mut canonical = bytes;
            canonical[5] = 0;
            prop_assert_eq!(p.encode().unwrap(), canonical);
        }
    }

    #[test]
    fn legacy_quotas_convert_to_current_bytes_and_expiry(p in arb_legacy_quota(), now in any::<u64>()) {
        let quota = p.to_quota(now).unwrap();
        prop_assert_eq!(quota.bytes, Some(u64::from(p.gb) * GB));
        prop_assert_eq!(quota.expires_at, Some(now.saturating_add(u64::from(p.duration_h) * 3600)));
        prop_assert!(quota.validate().is_ok());
    }
}

// ---------------------------------------------------------------------------
// Selection
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn selection_is_the_minimum_eligible_key(
        quotas in prop::collection::vec(arb_quota(), 1..=8),
        offset in 0u64..(30 * DAY),
    ) {
        let mut s = Subscription::new(1);
        for p in quotas {
            s.activate(p, T0).unwrap();
        }
        let now = T0 + offset;
        let expected = s
            .quotas()
            .iter()
            .filter(|p| p.is_eligible(now))
            .min_by_key(|p| {
                (
                    p.terms().priority,
                    p.expires_at().unwrap_or(u64::MAX),
                    p.activation_seq(),
                )
            })
            .map(|p| p.id());
        let actual = s.select(now).map(|i| s.quotas()[i].id());
        prop_assert_eq!(actual, expected);

        // Crossing a quota's expiry can never resurrect it.
        for p in s.quotas() {
            if p.expires_at().is_some_and(|expires_at| now >= expires_at) {
                prop_assert!(!p.is_eligible(now));
            }
        }
    }

    #[test]
    fn selection_never_prefers_a_worse_key(
        quotas in prop::collection::vec(arb_quota(), 1..=8),
        offset in 0u64..(30 * DAY),
    ) {
        let mut s = Subscription::new(1);
        for p in quotas {
            s.activate(p, T0).unwrap();
        }
        let now = T0 + offset;
        if let Some(index) = s.select(now) {
            let chosen = &s.quotas()[index];
            for other in s.quotas() {
                if other.is_eligible(now) {
                    let chosen_key = (
                        chosen.terms().priority,
                        chosen.expires_at().unwrap_or(u64::MAX),
                        chosen.activation_seq(),
                    );
                    let other_key = (
                        other.terms().priority,
                        other.expires_at().unwrap_or(u64::MAX),
                        other.activation_seq(),
                    );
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
            for entry in &report.entries {
                prop_assert!(ids.contains(&entry.quota_id));
                prop_assert!(entry.bytes <= want);
            }
            charged += report.total_bytes();
            unconsumed += report.unconsumed;
        }

        let remaining: u64 = s
            .quotas()
            .iter()
            .map(|p| p.remaining_bytes().unwrap())
            .sum();
        prop_assert_eq!(remaining + charged, total_quota);
        prop_assert_eq!(charged + unconsumed, wanted);
        for (p, gb) in s.quotas().iter().zip(&quotas) {
            prop_assert!(p.remaining_bytes().unwrap() <= u64::from(*gb) * GB);
            prop_assert_eq!(p.used_bytes() + p.remaining_bytes().unwrap(), u64::from(*gb) * GB);
        }
    }
}

// ---------------------------------------------------------------------------
// Redemption
// ---------------------------------------------------------------------------

fn voucher_token(payload: &sheed::muv::VoucherPayload) -> String {
    sheed::muv::issue(&test_key(), payload).unwrap()
}

fn quota_opts() -> [u8; 16] {
    LegacyQuotaV1 {
        gb: 10,
        schedule: None,
        duration_h: 720,
        priority: 3,
        burnable: false,
    }
    .encode()
    .unwrap()
}

fn payload_at(now: u64, provider_id: u16, order_id: u32) -> sheed::muv::VoucherPayload {
    sheed::muv::VoucherPayload {
        contract_id: sheed::billing::CONTRACT_ID,
        created_ts: sheed::muv::created_ts_at(now).unwrap(),
        expiry_hr: 24,
        provider_id,
        product_id: 7,
        order_id,
        order_opts: quota_opts(),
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
        let now = sheed::muv::FIXED_EPOCH + 1_000_000;
        let payload = payload_at(now, provider_id, order_id);
        let token = voucher_token(&payload);
        let store = InMemoryRedemptionStore::new();

        let first = claim(&store, &test_key(), &token, now, sub_a).unwrap();
        prop_assert!(!first.already_redeemed);
        let second = claim(&store, &test_key(), &token, now, sub_a).unwrap();
        prop_assert!(second.already_redeemed);
        prop_assert_eq!(second.quota, first.quota);
        prop_assert_eq!(store.len(), 1);

        if sub_a != sub_b {
            prop_assert!(claim(&store, &test_key(), &token, now, sub_b).is_err());
        }
    }

    #[test]
    fn tampered_tokens_never_burn_the_slot(
        index in 0usize..sheed::muv::TOKEN_LEN,
        replacement in 0u8..62,
    ) {
        let now = sheed::muv::FIXED_EPOCH + 1_000_000;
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
        let now = sheed::muv::FIXED_EPOCH + 1_000_000;
        if s.len() != sheed::muv::TOKEN_LEN {
            prop_assert!(claim(&store, &test_key(), &s, now, 1).is_err());
            prop_assert!(store.is_empty());
        }
    }
}
