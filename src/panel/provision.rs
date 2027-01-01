//! Credential provisioning for subscription inbounds.
//!
//! When an Access Group is assigned, the subscription needs a user record in
//! every inbound the group allows. The panel owns every record; this module
//! generates the credentials it can derive (WireGuard keypairs and addresses).
//! Protocols the panel cannot derive are still stored by the panel, with the
//! values an admin enters through a panel action.

use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use curve25519_dalek::montgomery::MontgomeryPoint;
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Value, json};

use crate::store::CredentialOutcome;

/// Generate credentials for `protocol`, or `None` when the panel cannot own it
/// or generation failed. Callers that need to distinguish intentional manual
/// credentials from failures must use [`generate_outcome`].
///
/// `used` is the credentials of the inbound's existing users, used to avoid
/// handing out an address that is already taken.
pub fn generate(
    protocol: &str,
    settings: &Value,
    used: &[Value],
    existing_private: Option<&str>,
) -> Option<Value> {
    match generate_outcome(protocol, settings, used, existing_private) {
        CredentialOutcome::Generated(value) => Some(value),
        CredentialOutcome::NotNeeded | CredentialOutcome::Failed(_) => None,
    }
}

/// Generate credentials with an explicit outcome.
///
/// Protocols the panel does not derive are `NotNeeded` because an admin may
/// enter/manage their users separately. Known protocols with invalid settings
/// or exhausted address pools are `Failed` so provisioning can abort instead
/// of committing a subscription with missing credentials.
pub fn generate_outcome(
    protocol: &str,
    settings: &Value,
    used: &[Value],
    existing_private: Option<&str>,
) -> CredentialOutcome {
    match protocol {
        "wireguard" | "amneziawg" => wireguard_outcome(settings, used, existing_private),
        "shadowsocks" => shadowsocks_outcome(settings, used),
        "hysteria2" | "socks" | "http" | "mixed" => hysteria2_outcome(used),
        "trojan" => trojan_outcome(used),
        "vless" | "vmess" => xray_outcome(used),
        _ => CredentialOutcome::NotNeeded,
    }
}

fn xray_outcome(used: &[Value]) -> CredentialOutcome {
    let taken: BTreeSet<&str> = used
        .iter()
        .filter_map(|credentials| credentials.get("uuid")?.as_str())
        .collect();
    for _ in 0..8 {
        let mut bytes = [0u8; 16];
        OsRng.fill_bytes(&mut bytes);
        let uuid = format_uuid(bytes);
        if !taken.contains(uuid.as_str()) {
            return CredentialOutcome::Generated(json!({ "uuid": uuid }));
        }
    }
    CredentialOutcome::Failed("could not allocate a unique Xray uuid".into())
}

/// Format 16 random bytes as a version-4 UUID string.
pub fn format_uuid(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Key length in bytes for a Shadowsocks 2022 method.
pub fn shadowsocks_key_len(method: &str) -> Option<usize> {
    match method {
        "2022-blake3-aes-128-gcm" => Some(16),
        "2022-blake3-aes-256-gcm" => Some(32),
        _ => None,
    }
}

/// Whether `value` is base64 that decodes to exactly `len` bytes.
pub fn shadowsocks_key_valid(value: &str, len: usize) -> bool {
    BASE64
        .decode(value.trim())
        .map(|bytes| bytes.len() == len)
        .unwrap_or(false)
}

/// Generate a random base64 key of `len` bytes.
pub fn random_key(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    OsRng.fill_bytes(&mut bytes);
    BASE64.encode(bytes)
}

fn allocate_username(prefix: &str, used: &[Value]) -> Option<String> {
    let taken: BTreeSet<&str> = used
        .iter()
        .filter_map(|credentials| credentials.get("username")?.as_str())
        .collect();
    for _ in 0..8 {
        let mut bytes = [0u8; 8];
        OsRng.fill_bytes(&mut bytes);
        let candidate = format!("{prefix}{}", hex::encode(bytes));
        if !taken.contains(candidate.as_str()) {
            return Some(candidate);
        }
    }
    None
}

fn hysteria2_outcome(used: &[Value]) -> CredentialOutcome {
    let Some(username) = allocate_username("h", used) else {
        return CredentialOutcome::Failed("could not allocate a unique hysteria2 username".into());
    };
    let mut password = [0u8; 16];
    OsRng.fill_bytes(&mut password);
    CredentialOutcome::Generated(json!({
        "username": username,
        "password": BASE64.encode(password),
    }))
}

fn trojan_outcome(used: &[Value]) -> CredentialOutcome {
    let Some(username) = allocate_username("t", used) else {
        return CredentialOutcome::Failed("could not allocate a unique trojan username".into());
    };
    let mut password = [0u8; 32];
    OsRng.fill_bytes(&mut password);
    CredentialOutcome::Generated(json!({
        "username": username,
        "password": BASE64.encode(password),
    }))
}

fn shadowsocks_outcome(settings: &Value, used: &[Value]) -> CredentialOutcome {
    let Some(method) = settings.get("method").and_then(Value::as_str) else {
        return CredentialOutcome::Failed("shadowsocks method is missing".into());
    };
    let Some(key_len) = shadowsocks_key_len(method) else {
        return CredentialOutcome::Failed(format!("unsupported shadowsocks method `{method}`"));
    };
    let Some(username) = allocate_username("u", used) else {
        return CredentialOutcome::Failed(
            "could not allocate a unique shadowsocks username".into(),
        );
    };
    CredentialOutcome::Generated(json!({
        "username": username,
        "u_psk": random_key(key_len),
    }))
}

fn wireguard_outcome(
    settings: &Value,
    used: &[Value],
    existing_private: Option<&str>,
) -> CredentialOutcome {
    let Some(address) = settings
        .get("interface")
        .and_then(|interface| interface.get("address"))
        .and_then(Value::as_str)
    else {
        return CredentialOutcome::Failed("wireguard interface address is missing".into());
    };
    let Some((network, prefix)) = address.split_once('/') else {
        return CredentialOutcome::Failed(
            "wireguard interface address must include a /prefix".into(),
        );
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return CredentialOutcome::Failed("wireguard interface prefix is invalid".into());
    };
    // Only /24 pools are allocated automatically; other layouts stay manual.
    if prefix != 24 {
        return CredentialOutcome::Failed("wireguard address pool must use a /24 prefix".into());
    }
    let Ok(base) = network.parse::<std::net::Ipv4Addr>() else {
        return CredentialOutcome::Failed("wireguard interface network is invalid".into());
    };
    let octets = base.octets();
    let taken: BTreeSet<u8> = used
        .iter()
        .filter_map(|credentials| {
            let allowed = credentials.get("allowed_ips")?.as_str()?;
            allowed.split('/').next()?.split('.').nth(3)?.parse().ok()
        })
        .collect();
    let Some(host) = (2..=254u8).find(|host| !taken.contains(host)) else {
        return CredentialOutcome::Failed("wireguard address pool is exhausted".into());
    };

    // One client keypair is reused across all of a subscription's WireGuard
    // inbounds so a single config can hold every peer.
    let private_key = match existing_private {
        Some(private) => private.to_owned(),
        None => {
            let mut secret = [0u8; 32];
            OsRng.fill_bytes(&mut secret);
            BASE64.encode(secret)
        }
    };
    let Some(public_key) = wireguard_public_key(&private_key) else {
        return CredentialOutcome::Failed("wireguard private key is invalid".into());
    };
    CredentialOutcome::Generated(json!({
        "public_key": public_key,
        "private_key": private_key,
        "allowed_ips": format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], host).to_string() + "/32",
        "persistent_keepalive": 25,
    }))
}

/// Derive the WireGuard public key for a base64 private key.
pub fn wireguard_public_key(private_key: &str) -> Option<String> {
    let bytes = BASE64.decode(private_key.trim()).ok()?;
    let secret: [u8; 32] = bytes.try_into().ok()?;
    Some(BASE64.encode(MontgomeryPoint::mul_base_clamped(secret).to_bytes()))
}

#[cfg(test)]
mod tests;
