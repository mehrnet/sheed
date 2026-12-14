//! `muv` — constant-width 64-character voucher tokens.
//!
//! Wire format (from the muv specification):
//!
//! ```text
//! 31-byte payload:
//!   1B contract_id | 4B created_ts | 2B expiry_hr | 2B provider_id
//!   | 2B product_id | 4B order_id | 16B order_opts
//!
//! AES-256-SIV(key, payload) -> 16B tag || 31B ciphertext = 47 bytes
//! 47-byte big-endian integer -> 64 base62 characters, zero padded
//! ```
//!
//! There is no nonce: SIV derives the IV from the authenticated payload.
//! `created_ts` is seconds since [`FIXED_EPOCH`].

use aes_siv::KeyInit;
use aes_siv::siv::Aes256Siv;
use core::fmt;
use zeroize::Zeroize;

pub const TOKEN_LEN: usize = 64;
pub const PAYLOAD_LEN: usize = 31;
pub const TAG_LEN: usize = 16;
pub const CIPHER_LEN: usize = 47;
pub const KEY_LEN: usize = 64;
pub const ORDER_OPTS_LEN: usize = 16;

/// 2026-09-22 00:00:00 (UTC+3:30) = Unix 1790022600.
pub const FIXED_EPOCH: u64 = 1_790_022_600;

/// Tolerated clock skew for `created_ts` when verifying.
pub const FUTURE_SKEW_SECONDS: u64 = 300;

const ALPHABET: &[u8; 62] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("token must be exactly 64 base62 characters")]
    InvalidLength,
    #[error("invalid base62 character")]
    InvalidCharacter,
    #[error("token value exceeds 47 bytes")]
    Overflow,
    #[error("token authentication failed")]
    Authentication,
    #[error("token expired")]
    Expired,
    #[error("token created in the future")]
    NotYetValid,
    #[error("key must be exactly 64 bytes")]
    InvalidKey,
    #[error("invalid hex")]
    InvalidHex,
    #[error("timestamp is outside the encodable range")]
    TimestampOutOfRange,
}

/// A shared 512-bit AES-256-SIV key.
///
/// Every voucher minter and the redeeming hub hold the same key. This is a
/// deliberate trust model: any holder can mint for any `provider_id`.
#[derive(Clone)]
pub struct MasterKey([u8; KEY_LEN]);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        MasterKey(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        let arr: [u8; KEY_LEN] = bytes.try_into().map_err(|_| Error::InvalidKey)?;
        Ok(MasterKey(arr))
    }

    /// Parse 128 hex characters (64 bytes).
    pub fn from_hex(s: &str) -> Result<Self, Error> {
        let s = s.trim();
        let mut bytes = hex_decode(s)?;
        let result = Self::from_slice(&bytes);
        bytes.zeroize();
        result
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The decoded, authenticated 31-byte payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoucherPayload {
    pub contract_id: u8,
    /// Seconds since [`FIXED_EPOCH`].
    pub created_ts: u32,
    /// Claim window in hours; `0` means "never expires".
    pub expiry_hr: u16,
    pub provider_id: u16,
    pub product_id: u16,
    /// Provider-local sequence. `(provider_id, order_id)` is the redemption key.
    pub order_id: u32,
    pub order_opts: [u8; ORDER_OPTS_LEN],
}

impl VoucherPayload {
    pub fn created_at_unix(&self) -> u64 {
        FIXED_EPOCH + u64::from(self.created_ts)
    }

    pub fn claim_expires_at_unix(&self) -> Option<u64> {
        if self.expiry_hr == 0 {
            None
        } else {
            Some(self.created_at_unix() + u64::from(self.expiry_hr) * 3600)
        }
    }

    /// `now` must be a Unix timestamp in seconds.
    pub fn is_expired(&self, now: u64) -> bool {
        match self.claim_expires_at_unix() {
            // Match the reference muv implementation: valid at the exact
            // boundary, expired one second later.
            Some(end) => now > end,
            None => false,
        }
    }

    fn pack(&self) -> [u8; PAYLOAD_LEN] {
        let mut out = [0u8; PAYLOAD_LEN];
        out[0] = self.contract_id;
        out[1..5].copy_from_slice(&self.created_ts.to_be_bytes());
        out[5..7].copy_from_slice(&self.expiry_hr.to_be_bytes());
        out[7..9].copy_from_slice(&self.provider_id.to_be_bytes());
        out[9..11].copy_from_slice(&self.product_id.to_be_bytes());
        out[11..15].copy_from_slice(&self.order_id.to_be_bytes());
        out[15..31].copy_from_slice(&self.order_opts);
        out
    }

    fn unpack(bytes: &[u8; PAYLOAD_LEN]) -> Self {
        let mut order_opts = [0u8; ORDER_OPTS_LEN];
        order_opts.copy_from_slice(&bytes[15..31]);
        VoucherPayload {
            contract_id: bytes[0],
            created_ts: u32::from_be_bytes(bytes[1..5].try_into().unwrap()),
            expiry_hr: u16::from_be_bytes(bytes[5..7].try_into().unwrap()),
            provider_id: u16::from_be_bytes(bytes[7..9].try_into().unwrap()),
            product_id: u16::from_be_bytes(bytes[9..11].try_into().unwrap()),
            order_id: u32::from_be_bytes(bytes[11..15].try_into().unwrap()),
            order_opts,
        }
    }
}

/// `created_ts` for an issuing time.
pub fn created_ts_at(now: u64) -> Result<u32, Error> {
    let delta = now
        .checked_sub(FIXED_EPOCH)
        .ok_or(Error::TimestampOutOfRange)?;
    u32::try_from(delta).map_err(|_| Error::TimestampOutOfRange)
}

/// Issue a 64-character token.
pub fn issue(key: &MasterKey, payload: &VoucherPayload) -> Result<String, Error> {
    let plain = payload.pack();
    let mut siv = Aes256Siv::new_from_slice(key.as_bytes()).map_err(|_| Error::InvalidKey)?;
    let mut buffer = plain.to_vec();
    siv.encrypt_in_place(core::iter::empty::<&[u8]>(), &mut buffer)
        .map_err(|_| Error::Authentication)?;
    debug_assert_eq!(buffer.len(), CIPHER_LEN);
    let cipher: [u8; CIPHER_LEN] = buffer.try_into().map_err(|_| Error::Authentication)?;
    Ok(base62_encode(&cipher))
}

/// Verify a token and return its authenticated payload.
pub fn verify(key: &MasterKey, token: &str) -> Result<VoucherPayload, Error> {
    let cipher = base62_decode(token)?;
    let mut siv = Aes256Siv::new_from_slice(key.as_bytes()).map_err(|_| Error::InvalidKey)?;
    let mut buffer = cipher.to_vec();
    siv.decrypt_in_place(core::iter::empty::<&[u8]>(), &mut buffer)
        .map_err(|_| Error::Authentication)?;
    let plain: [u8; PAYLOAD_LEN] = buffer.try_into().map_err(|_| Error::Authentication)?;
    Ok(VoucherPayload::unpack(&plain))
}

/// Verify a token and enforce its claim window and a future-skew check.
pub fn verify_at(key: &MasterKey, token: &str, now: u64) -> Result<VoucherPayload, Error> {
    let payload = verify(key, token)?;
    verify_payload_time(&payload, now)?;
    Ok(payload)
}

/// Enforce the claim window and future-skew policy on an already decrypted
/// payload.
///
/// This is separate from [`verify`] because an *already redeemed* token may
/// be replayed after its claim window: the master needs the authenticated
/// payload to find the existing redemption record, but must not accept a new
/// claim for an expired voucher.
pub fn verify_payload_time(payload: &VoucherPayload, now: u64) -> Result<(), Error> {
    if payload.created_at_unix() > now.saturating_add(FUTURE_SKEW_SECONDS) {
        return Err(Error::NotYetValid);
    }
    if payload.is_expired(now) {
        return Err(Error::Expired);
    }
    Ok(())
}

/// Fixed-width, zero-padded base62 encoding of 47 bytes.
pub fn base62_encode(bytes: &[u8; CIPHER_LEN]) -> String {
    let mut work = *bytes;
    let mut digits = Vec::with_capacity(TOKEN_LEN);
    loop {
        let mut rem = 0u32;
        let mut quotient_nonzero = false;
        for b in work.iter_mut() {
            let v = (rem << 8) | u32::from(*b);
            let q = v / 62;
            rem = v % 62;
            *b = q as u8;
            quotient_nonzero |= q != 0;
        }
        digits.push(ALPHABET[rem as usize]);
        if !quotient_nonzero {
            break;
        }
    }
    debug_assert!(digits.len() <= TOKEN_LEN);
    while digits.len() < TOKEN_LEN {
        digits.push(b'0');
    }
    digits.reverse();
    String::from_utf8(digits).expect("base62 alphabet is ASCII")
}

/// Decode exactly 64 base62 characters into 47 bytes.
///
/// Returns [`Error::Overflow`] if the value does not fit in 47 bytes.
pub fn base62_decode(s: &str) -> Result<[u8; CIPHER_LEN], Error> {
    let bytes = s.as_bytes();
    if bytes.len() != TOKEN_LEN {
        return Err(Error::InvalidLength);
    }
    let mut out = [0u8; CIPHER_LEN];
    for &ch in bytes {
        let d = decode_char(ch)?;
        let mut carry = u32::from(d);
        for b in out.iter_mut().rev() {
            let v = u32::from(*b) * 62 + carry;
            *b = v as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            return Err(Error::Overflow);
        }
    }
    Ok(out)
}

#[inline]
fn decode_char(ch: u8) -> Result<u8, Error> {
    match ch {
        b'0'..=b'9' => Ok(ch - b'0'),
        b'a'..=b'z' => Ok(ch - b'a' + 10),
        b'A'..=b'Z' => Ok(ch - b'A' + 36),
        _ => Err(Error::InvalidCharacter),
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>, Error> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err(Error::InvalidHex);
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0]).ok_or(Error::InvalidHex)?;
        let lo = hex_nibble(pair[1]).ok_or(Error::InvalidHex)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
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
}
