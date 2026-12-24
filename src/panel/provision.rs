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

/// Generate credentials for `protocol`, or `None` when the panel cannot own it.
///
/// `used` is the credentials of the inbound's existing users, used to avoid
/// handing out an address that is already taken.
pub fn generate(
    protocol: &str,
    settings: &Value,
    used: &[Value],
    existing_private: Option<&str>,
) -> Option<Value> {
    match protocol {
        "wireguard" | "amneziawg" => wireguard(settings, used, existing_private),
        "shadowsocks" => shadowsocks(settings, used),
        "hysteria2" | "socks" | "http" | "mixed" => hysteria2(used),
        "trojan" => trojan(used),
        _ => None,
    }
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

fn hysteria2(used: &[Value]) -> Option<Value> {
    let taken: BTreeSet<&str> = used
        .iter()
        .filter_map(|credentials| credentials.get("username")?.as_str())
        .collect();
    let mut username = String::new();
    for _ in 0..8 {
        let mut bytes = [0u8; 8];
        OsRng.fill_bytes(&mut bytes);
        let candidate = format!("h{}", hex::encode(bytes));
        if !taken.contains(candidate.as_str()) {
            username = candidate;
            break;
        }
    }
    if username.is_empty() {
        return None;
    }
    let mut password = [0u8; 16];
    OsRng.fill_bytes(&mut password);
    Some(json!({
        "username": username,
        "password": BASE64.encode(password),
    }))
}

fn trojan(used: &[Value]) -> Option<Value> {
    let taken: BTreeSet<&str> = used
        .iter()
        .filter_map(|credentials| credentials.get("username")?.as_str())
        .collect();
    let mut username = String::new();
    for _ in 0..8 {
        let mut bytes = [0u8; 8];
        OsRng.fill_bytes(&mut bytes);
        let candidate = format!("t{}", hex::encode(bytes));
        if !taken.contains(candidate.as_str()) {
            username = candidate;
            break;
        }
    }
    if username.is_empty() {
        return None;
    }
    let mut password = [0u8; 32];
    OsRng.fill_bytes(&mut password);
    Some(json!({
        "username": username,
        "password": BASE64.encode(password),
    }))
}

fn shadowsocks(settings: &Value, used: &[Value]) -> Option<Value> {
    let method = settings.get("method")?.as_str()?;
    let key_len = shadowsocks_key_len(method)?;
    let taken: BTreeSet<&str> = used
        .iter()
        .filter_map(|credentials| credentials.get("username")?.as_str())
        .collect();
    let mut username = String::new();
    for _ in 0..8 {
        let mut bytes = [0u8; 8];
        OsRng.fill_bytes(&mut bytes);
        let candidate = format!("u{}", hex::encode(bytes));
        if !taken.contains(candidate.as_str()) {
            username = candidate;
            break;
        }
    }
    if username.is_empty() {
        return None;
    }
    Some(json!({
        "username": username,
        "u_psk": random_key(key_len),
    }))
}

fn wireguard(settings: &Value, used: &[Value], existing_private: Option<&str>) -> Option<Value> {
    let address = settings.get("interface")?.get("address")?.as_str()?;
    let (network, prefix) = address.split_once('/')?;
    // Only /24 pools are allocated automatically; other layouts stay manual.
    if prefix.parse::<u8>().ok()? != 24 {
        return None;
    }
    let base: std::net::Ipv4Addr = network.parse().ok()?;
    let octets = base.octets();
    let taken: BTreeSet<u8> = used
        .iter()
        .filter_map(|credentials| {
            let allowed = credentials.get("allowed_ips")?.as_str()?;
            allowed.split('/').next()?.split('.').nth(3)?.parse().ok()
        })
        .collect();
    let host = (2..=254u8).find(|host| !taken.contains(host))?;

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
    let public_key = wireguard_public_key(&private_key)?;
    Some(json!({
        "public_key": public_key,
        "private_key": private_key,
        "allowed_ips": format!("{}.{}.{}.{}/32", octets[0], octets[1], octets[2], host),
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
