//! Credential provisioning for granted inbounds.
//!
//! When a package is granted, the subscription needs a user record in every
//! inbound the package allows. The panel owns every record; this module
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
    fn unknown_protocols_are_not_provisioned() {
        assert!(generate("openvpn", &json!({}), &[], None).is_none());
        assert!(generate("l2tp", &json!({}), &[], None).is_none());
    }
}
