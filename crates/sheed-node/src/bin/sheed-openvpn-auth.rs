//! OpenVPN `auth-user-pass-verify` helper.
//!
//! OpenVPN invokes this binary with a temporary file containing the username
//! and password, one per line. The credential database is a mode-0600 JSON file
//! referenced by `SHEED_OPENVPN_AUTH`:
//!
//! ```json
//! { "users": { "alice": { "sha256": "..." } } }
//! ```
//!
//! Exit status 0 accepts the user, 1 rejects, and 2 is a configuration error.

use std::env;
use std::fs;
use std::process::ExitCode;

use sha2::{Digest, Sha256};

fn main() -> ExitCode {
    match verify() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            eprintln!("sheed-openvpn-auth: {error}");
            ExitCode::from(2)
        }
    }
}

fn verify() -> Result<bool, String> {
    let credentials_path = env::args()
        .nth(1)
        .ok_or_else(|| "missing OpenVPN credential file argument".to_owned())?;
    let database_path =
        env::var("SHEED_OPENVPN_AUTH").map_err(|_| "SHEED_OPENVPN_AUTH is not set".to_owned())?;
    let credentials = fs::read_to_string(&credentials_path)
        .map_err(|error| format!("reading {credentials_path}: {error}"))?;
    let mut lines = credentials.lines();
    let username = lines.next().unwrap_or_default().trim();
    let password = lines.next().unwrap_or_default();
    if username.is_empty() {
        return Ok(false);
    }
    let database = fs::read_to_string(&database_path)
        .map_err(|error| format!("reading {database_path}: {error}"))?;
    let database: serde_json::Value = serde_json::from_str(&database)
        .map_err(|error| format!("parsing {database_path}: {error}"))?;
    let expected = database
        .get("users")
        .and_then(|users| users.get(username))
        .and_then(|user| user.get("sha256"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("user {username} is not provisioned"))?;
    Ok(hex_digest(password.as_bytes()).eq_ignore_ascii_case(expected))
}

fn hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}
