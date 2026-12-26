//! Time-based one-time passwords for panel owner login.

use anyhow::{Context, Result, bail};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

pub const STEP_SECONDS: u64 = 30;
pub const DIGITS: u32 = 6;

/// Generate a 160-bit secret encoded as unpadded RFC 4648 base32.
pub fn generate_secret() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    BASE32_NOPAD.encode(&bytes)
}

/// The six-digit code for a specific time step.
pub fn code_at(secret: &str, step: u64) -> Result<String> {
    let key = BASE32_NOPAD
        .decode(secret.to_ascii_uppercase().as_bytes())
        .context("TOTP secret is not valid base32")?;
    let mut mac = HmacSha1::new_from_slice(&key).context("invalid TOTP key")?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let binary = (u32::from(digest[offset]) & 0x7f) << 24
        | u32::from(digest[offset + 1]) << 16
        | u32::from(digest[offset + 2]) << 8
        | u32::from(digest[offset + 3]);
    Ok(format!("{:06}", binary % 10u32.pow(DIGITS)))
}

/// Verify a code in the previous, current, or next step.
///
/// Returns the accepted step so the caller can persist it and reject replays.
pub fn verify(secret: &str, code: &str, now: u64, last_step: Option<u64>) -> Result<Option<u64>> {
    let code = code.trim();
    if code.len() != DIGITS as usize || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("TOTP code must be six digits");
    }
    let current = now / STEP_SECONDS;
    for step in current.saturating_sub(1)..=current.saturating_add(1) {
        if last_step.is_some_and(|last| last >= step) {
            continue;
        }
        if code_at(secret, step)? == code {
            return Ok(Some(step));
        }
    }
    Ok(None)
}

/// Enrollment URI for authenticator apps.
pub fn otpauth_url(secret: &str, account: &str) -> String {
    let account = crate::url_util::percent_encode(account);
    format!(
        "otpauth://totp/sheed:{account}?secret={secret}&issuer=sheed&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6238_sha1_vector_matches() {
        // RFC 6238 uses the ASCII secret "12345678901234567890".
        let secret = BASE32_NOPAD.encode(b"12345678901234567890");
        assert_eq!(code_at(&secret, 1).unwrap(), "287082");
        assert_eq!(code_at(&secret, 59 / STEP_SECONDS).unwrap(), "287082");
    }

    #[test]
    fn verify_accepts_current_step_and_rejects_replay() {
        let secret = generate_secret();
        let now = 1_800_000_000;
        let code = code_at(&secret, now / STEP_SECONDS).unwrap();
        let step = verify(&secret, &code, now, None).unwrap();
        assert_eq!(step, Some(now / STEP_SECONDS));
        assert_eq!(verify(&secret, &code, now, step).unwrap(), None);
    }

    #[test]
    fn otpauth_url_encodes_the_account_label() {
        let url = otpauth_url("SECRET", "a&x=1?y#z/ü");
        assert!(url.contains("sheed:a%26x%3D1%3Fy%23z%2F%C3%BC?"), "{url}");
        assert_eq!(url.matches("secret=").count(), 1);
        assert_eq!(url.matches("issuer=").count(), 1);
    }

    #[test]
    fn verify_rejects_wrong_shape() {
        let secret = generate_secret();
        assert!(verify(&secret, "12345", 0, None).is_err());
        assert!(verify(&secret, "abcdef", 0, None).is_err());
    }
}
