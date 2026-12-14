//! Property tests for the token envelope.
//!
//! These are deliberately independent of the billing quota semantics: `muv`
//! treats `order_opts` as opaque bytes.

use proptest::prelude::*;
use sheed::muv::{
    CIPHER_LEN, FIXED_EPOCH, KEY_LEN, MasterKey, PAYLOAD_LEN, TOKEN_LEN, VoucherPayload,
    base62_decode, base62_encode,
};

fn test_key() -> MasterKey {
    MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(7)))
}

fn base62_only(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || b.is_ascii_alphabetic())
}

fn arb_cipher() -> impl Strategy<Value = [u8; CIPHER_LEN]> {
    prop::collection::vec(any::<u8>(), CIPHER_LEN..=CIPHER_LEN)
        .prop_map(|bytes| bytes.try_into().expect("exact length"))
}

fn arb_payload() -> impl Strategy<Value = VoucherPayload> {
    (
        any::<u8>(),
        0u32..=100_000_000,
        0u16..=8_760,
        any::<u16>(),
        any::<u16>(),
        any::<u32>(),
        prop::array::uniform16(any::<u8>()),
    )
        .prop_map(
            |(
                contract_id,
                created_ts,
                expiry_hr,
                provider_id,
                product_id,
                order_id,
                order_opts,
            )| {
                VoucherPayload {
                    contract_id,
                    created_ts,
                    expiry_hr,
                    provider_id,
                    product_id,
                    order_id,
                    order_opts,
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn base62_roundtrips_every_cipher(cipher in arb_cipher()) {
        let encoded = base62_encode(&cipher);
        prop_assert_eq!(encoded.len(), TOKEN_LEN);
        prop_assert!(base62_only(&encoded));
        let decoded = base62_decode(&encoded).unwrap();
        prop_assert_eq!(decoded, cipher);
    }

    #[test]
    fn base62_encoding_is_zero_padded(cipher in arb_cipher()) {
        let encoded = base62_encode(&cipher);
        // Re-encoding can never grow or shrink; leading zeros are only there
        // to reach the fixed width.
        let mut shortest = encoded.trim_start_matches('0').to_owned();
        if shortest.is_empty() {
            shortest.push('0');
        }
        prop_assert!(shortest.len() <= TOKEN_LEN);
        prop_assert_eq!(base62_decode(&encoded).unwrap(), cipher);
    }

    #[test]
    fn arbitrary_strings_never_panic_in_the_decoder(s in ".{0,200}") {
        // The decoder must reject, never panic, for any UTF-8 input.
        let result = base62_decode(&s);
        if s.len() == TOKEN_LEN && base62_only(&s) {
            // A 64-character base62 string is expected to decode unless its
            // numeric value exceeds 47 bytes.
            if let Ok(bytes) = result {
                prop_assert_eq!(base62_encode(&bytes), s);
            }
        } else {
            prop_assert!(result.is_err());
        }
    }

    #[test]
    fn arbitrary_bytes_that_are_not_base62_are_rejected(bytes in prop::collection::vec(any::<u8>(), 0..=200)) {
        let s = String::from_utf8_lossy(&bytes);
        let result = base62_decode(&s);
        if result.is_ok() {
            prop_assert_eq!(s.len(), TOKEN_LEN);
            prop_assert!(base62_only(&s));
        }
    }

    #[test]
    fn issue_verify_roundtrip(payload in arb_payload()) {
        let token = sheed::muv::issue(&test_key(), &payload).unwrap();
        prop_assert_eq!(token.len(), TOKEN_LEN);
        prop_assert!(base62_only(&token));
        let decoded = sheed::muv::verify(&test_key(), &token).unwrap();
        prop_assert_eq!(decoded, payload);
    }

    #[test]
    fn tampering_any_character_is_rejected(
        payload in arb_payload(),
        index in 0usize..TOKEN_LEN,
        replacement in 0u8..62,
    ) {
        let token = sheed::muv::issue(&test_key(), &payload).unwrap();
        let alphabet = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let mut bytes = token.into_bytes();
        let new = alphabet[replacement as usize];
        prop_assume!(bytes[index] != new);
        bytes[index] = new;
        let tampered = String::from_utf8(bytes).unwrap();
        prop_assert!(sheed::muv::verify(&test_key(), &tampered).is_err());
    }

    #[test]
    fn a_different_key_cannot_verify(payload in arb_payload()) {
        let token = sheed::muv::issue(&test_key(), &payload).unwrap();
        let other = MasterKey::from_bytes([0x5a; KEY_LEN]);
        prop_assert!(sheed::muv::verify(&other, &token).is_err());
    }

    #[test]
    fn payload_packing_roundtrip(payload in arb_payload()) {
        let token = sheed::muv::issue(&test_key(), &payload).unwrap();
        let decoded = sheed::muv::verify(&test_key(), &token).unwrap();
        prop_assert_eq!(decoded.contract_id, payload.contract_id);
        prop_assert_eq!(decoded.created_ts, payload.created_ts);
        prop_assert_eq!(decoded.expiry_hr, payload.expiry_hr);
        prop_assert_eq!(decoded.provider_id, payload.provider_id);
        prop_assert_eq!(decoded.product_id, payload.product_id);
        prop_assert_eq!(decoded.order_id, payload.order_id);
        prop_assert_eq!(decoded.order_opts, payload.order_opts);
    }

    #[test]
    fn claim_boundary_is_exact(expiry_hr in 0u16..=8_760) {
        let payload = VoucherPayload {
            contract_id: 1,
            created_ts: 1_000,
            expiry_hr,
            provider_id: 7,
            product_id: 9,
            order_id: 11,
            order_opts: [0; 16],
        };
        let token = sheed::muv::issue(&test_key(), &payload).unwrap();
        let created = FIXED_EPOCH + u64::from(payload.created_ts);
        prop_assert!(!payload.is_expired(created));
        if expiry_hr == 0 {
            prop_assert!(sheed::muv::verify_at(&test_key(), &token, u64::MAX / 2).is_ok());
        } else {
            let end = created + u64::from(expiry_hr) * 3600;
            prop_assert!(sheed::muv::verify_at(&test_key(), &token, end).is_ok());
            prop_assert!(sheed::muv::verify_at(&test_key(), &token, end + 1).is_err());
        }
    }
}

#[test]
fn payload_is_exactly_31_bytes() {
    assert_eq!(PAYLOAD_LEN, 31);
    assert_eq!(CIPHER_LEN, 47);
    assert_eq!(TOKEN_LEN, 64);
}
