use super::*;

fn unhex(s: &str) -> Vec<u8> {
    hex_decode(&s.replace(' ', "")).unwrap()
}

fn vector_payload() -> VoucherPayload {
    VoucherPayload {
        contract_id: 1,
        created_ts: 63_115_200,
        expiry_hr: 720,
        provider_id: 42,
        product_id: 1001,
        order_id: 8841,
        order_opts: {
            let mut o = [0u8; 16];
            o.copy_from_slice(&unhex("000f43f0000232800000000000000000"));
            o
        },
    }
}

fn vector_token() -> &'static str {
    "0P7sZnozonZcLRmeNRYNHILHdqnIFP6A69hbyJxbhUvLyA4XZEOKd6oLCH4xcbDZ"
}

fn vector_key() -> MasterKey {
    MasterKey::from_bytes(core::array::from_fn(|i| i as u8))
}

#[test]
fn matches_muv_reference_vector() {
    let token = issue(&vector_key(), &vector_payload()).unwrap();
    assert_eq!(token, vector_token());
    let got = verify(&vector_key(), &token).unwrap();
    assert_eq!(got, vector_payload());
}

#[test]
fn ciphertext_matches_reference() {
    let mut siv = Aes256Siv::new_from_slice(vector_key().as_bytes()).unwrap();
    let mut buf = vector_payload().pack().to_vec();
    siv.encrypt_in_place(core::iter::empty::<&[u8]>(), &mut buf)
        .unwrap();
    assert_eq!(
        buf,
        unhex(
            "723ef94289b93613fd08cda726b54103c15b30f9b7bcf3579df5b350c05748e05bc455201bd1bd41c5bed5013572cb"
        )
    );
}

#[test]
fn rejects_tampering() {
    let mut token = vector_token().as_bytes().to_vec();
    token[0] = if token[0] == b'0' { b'1' } else { b'0' };
    let s = String::from_utf8(token).unwrap();
    assert_eq!(verify(&vector_key(), &s), Err(Error::Authentication));
}

#[test]
fn rejects_invalid_token_shapes() {
    assert_eq!(verify(&vector_key(), "short"), Err(Error::InvalidLength));
    let bad = "!".repeat(TOKEN_LEN);
    assert_eq!(verify(&vector_key(), &bad), Err(Error::InvalidCharacter));
    let overflow = "z".repeat(TOKEN_LEN);
    assert_eq!(verify(&vector_key(), &overflow), Err(Error::Overflow));
}

#[test]
fn claim_window() {
    let key = vector_key();
    let mut payload = vector_payload();
    payload.expiry_hr = 1;
    let token = issue(&key, &payload).unwrap();
    let created = payload.created_at_unix();
    assert!(verify_at(&key, &token, created).is_ok());
    assert!(verify_at(&key, &token, created + 3600).is_ok());
    assert_eq!(verify_at(&key, &token, created + 3601), Err(Error::Expired));

    payload.expiry_hr = 0;
    let token = issue(&key, &payload).unwrap();
    assert!(verify_at(&key, &token, u64::MAX / 2).is_ok());
}

#[test]
fn future_created_ts_is_rejected() {
    let key = vector_key();
    let mut payload = vector_payload();
    payload.created_ts = 1_000_000;
    let token = issue(&key, &payload).unwrap();
    let created = payload.created_at_unix();
    assert_eq!(
        verify_at(&key, &token, created - FUTURE_SKEW_SECONDS - 1),
        Err(Error::NotYetValid)
    );
    assert!(verify_at(&key, &token, created).is_ok());
}

#[test]
fn key_hex_roundtrip_and_redaction() {
    assert_eq!(MasterKey::from_hex("00").unwrap_err(), Error::InvalidKey);
    let hex = "00".repeat(KEY_LEN);
    let key = MasterKey::from_hex(&hex).unwrap();
    assert_eq!(key.to_hex(), hex);
    assert_eq!(format!("{key:?}"), "MasterKey(<redacted>)");
}

#[test]
fn base62_edge_values() {
    let zero = [0u8; CIPHER_LEN];
    let enc = base62_encode(&zero);
    assert_eq!(enc.len(), TOKEN_LEN);
    assert!(enc.bytes().all(|b| b == b'0'));
    assert_eq!(base62_decode(&enc).unwrap(), zero);

    let max = [0xffu8; CIPHER_LEN];
    let enc = base62_encode(&max);
    assert_eq!(base62_decode(&enc).unwrap(), max);
}

#[test]
fn created_ts_bounds() {
    assert_eq!(created_ts_at(FIXED_EPOCH).unwrap(), 0);
    assert_eq!(
        created_ts_at(FIXED_EPOCH - 1),
        Err(Error::TimestampOutOfRange)
    );
    assert!(created_ts_at(FIXED_EPOCH + u64::from(u32::MAX)).is_ok());
}

#[test]
fn payload_pack_roundtrip() {
    let p = vector_payload();
    assert_eq!(VoucherPayload::unpack(&p.pack()), p);
}
