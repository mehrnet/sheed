//! Credential provisioning for granted inbounds.
//!
//! When a package is granted, the subscription needs a user record in every
//! inbound the package allows. The panel owns every record; this module
//! generates the credentials it can derive (WireGuard keypairs and addresses,
//! VLESS UUIDs). Protocols the panel cannot derive are still stored by the
//! panel, with the values an admin enters through a panel action.

use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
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
        "vless" => Some(json!({ "id": uuid_v4() })),
        _ => None,
    }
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

/// Derive the REALITY public key (`pbk`) from Xray's base64url private key.
pub fn reality_public_key(private_key: &str) -> Option<String> {
    let key = private_key.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(key)
        .or_else(|_| BASE64.decode(key))
        .ok()?;
    let secret: [u8; 32] = bytes.try_into().ok()?;
    Some(URL_SAFE_NO_PAD.encode(MontgomeryPoint::mul_base_clamped(secret).to_bytes()))
}

fn uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_allocates_the_next_free_host() {
        let settings = json!({"interface": {"address": "10.66.0.1/24"}});
        let used = vec![
            json!({"allowed_ips": "10.66.0.2/32"}),
            json!({"allowed_ips": "10.66.0.3/32"}),
        ];
        let credentials = generate("wireguard", &settings, &used, None).unwrap();
        assert_eq!(credentials["allowed_ips"], "10.66.0.4/32");
        assert!(credentials["public_key"].as_str().unwrap().len() > 20);
        assert!(credentials["private_key"].as_str().unwrap().len() > 20);
        assert_ne!(credentials["public_key"], credentials["private_key"]);
    }

    #[test]
    fn wireguard_public_key_matches_the_private_key() {
        let settings = json!({"interface": {"address": "10.9.0.1/24"}});
        let credentials = generate("wireguard", &settings, &[], None).unwrap();
        let private = BASE64
            .decode(credentials["private_key"].as_str().unwrap())
            .unwrap();
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&private);
        let expected = BASE64.encode(MontgomeryPoint::mul_base_clamped(secret).to_bytes());
        assert_eq!(credentials["public_key"], expected);
    }

    #[test]
    fn derives_a_public_key_from_a_private_key() {
        let credentials = generate(
            "wireguard",
            &json!({"interface": {"address": "10.9.0.1/24"}}),
            &[],
            None,
        )
        .unwrap();
        let private = credentials["private_key"].as_str().unwrap();
        assert_eq!(
            wireguard_public_key(private).as_deref(),
            credentials["public_key"].as_str()
        );
    }

    #[test]
    fn reuses_an_existing_private_key() {
        let settings = json!({"interface": {"address": "10.9.0.1/24"}});
        let first = generate("wireguard", &settings, &[], None).unwrap();
        let private = first["private_key"].as_str().unwrap();
        let second = generate("wireguard", &settings, &[], Some(private)).unwrap();
        assert_eq!(second["private_key"], private);
        assert_eq!(second["public_key"], first["public_key"]);
        assert_eq!(second["allowed_ips"], "10.9.0.2/32");
    }

    #[test]
    fn wireguard_rejects_unsupported_pools() {
        assert!(
            generate(
                "wireguard",
                &json!({"interface": {"address": "10.0.0.1/16"}}),
                &[],
                None
            )
            .is_none()
        );
        assert!(generate("wireguard", &json!({}), &[], None).is_none());
    }

    #[test]
    fn vless_gets_a_uuid() {
        let credentials = generate("vless", &json!({}), &[], None).unwrap();
        let id = credentials["id"].as_str().unwrap();
        assert_eq!(id.len(), 36);
        assert_eq!(id.as_bytes()[14], b'4');
    }

    #[test]
    fn unknown_protocols_are_not_provisioned() {
        assert!(generate("openvpn", &json!({}), &[], None).is_none());
        assert!(generate("l2tp", &json!({}), &[], None).is_none());
    }
}
