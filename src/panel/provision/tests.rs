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

#[test]
fn shadowsocks_gets_a_username_and_matching_key() {
    let settings = json!({"method": "2022-blake3-aes-128-gcm"});
    let credentials = generate("shadowsocks", &settings, &[], None).unwrap();
    let username = credentials["username"].as_str().unwrap();
    assert!(username.starts_with('u'));
    let u_psk = credentials["u_psk"].as_str().unwrap();
    assert!(shadowsocks_key_valid(u_psk, 16), "{u_psk}");
    assert!(!shadowsocks_key_valid(u_psk, 32));
}

#[test]
fn shadowsocks_usernames_avoid_existing_users() {
    let settings = json!({"method": "2022-blake3-aes-256-gcm"});
    let first = generate("shadowsocks", &settings, &[], None).unwrap();
    let used = vec![first.clone()];
    let second = generate("shadowsocks", &settings, &used, None).unwrap();
    assert_ne!(first["username"], second["username"]);
    assert!(shadowsocks_key_valid(second["u_psk"].as_str().unwrap(), 32));
}

#[test]
fn shadowsocks_rejects_unknown_methods() {
    assert!(generate("shadowsocks", &json!({"method": "aes-256-gcm"}), &[], None).is_none());
    assert!(generate("shadowsocks", &json!({}), &[], None).is_none());
}

#[test]
fn shadowsocks_rejects_methods_the_pinned_core_does_not_implement() {
    assert!(
        generate(
            "shadowsocks",
            &json!({"method": "2022-blake3-chacha20-poly1305"}),
            &[],
            None
        )
        .is_none()
    );
    assert!(
        generate(
            "shadowsocks",
            &json!({"method": "chacha20-ietf-poly1305"}),
            &[],
            None
        )
        .is_none()
    );
}

#[test]
fn hysteria2_gets_a_username_and_password() {
    let credentials = generate("hysteria2", &json!({}), &[], None).unwrap();
    assert!(credentials["username"].as_str().unwrap().starts_with('h'));
    assert!(!credentials["password"].as_str().unwrap().is_empty());
}

#[test]
fn xray_generates_a_unique_uuid_credential() {
    let first = generate_outcome("vless", &json!({}), &[], None);
    let CredentialOutcome::Generated(first) = first else {
        panic!("expected generated VLESS credential");
    };
    let uuid = first["uuid"].as_str().unwrap().to_owned();
    assert!(crate::xray_config::valid_uuid(&uuid));
    let CredentialOutcome::Generated(second) =
        generate_outcome("vmess", &json!({}), &[first], None)
    else {
        panic!("expected generated VMess credential");
    };
    assert_ne!(second["uuid"], uuid);
}

#[test]
fn trojan_generates_a_unique_password_credential() {
    let used = vec![json!({"username": "t-fixed"})];
    let credentials = generate("trojan", &json!({}), &used, None).unwrap();
    assert!(credentials["username"].as_str().unwrap().starts_with('t'));
    assert_eq!(credentials["password"].as_str().unwrap().len(), 44);
    let second = generate("trojan", &json!({}), &used, None).unwrap();
    assert_ne!(credentials["password"], second["password"]);
}

#[test]
fn outcomes_distinguish_intentional_and_failed_provisioning() {
    assert_eq!(
        generate_outcome("l2tp", &json!({}), &[], None),
        CredentialOutcome::NotNeeded
    );
    assert_eq!(
        generate_outcome("openvpn", &json!({}), &[], None),
        CredentialOutcome::NotNeeded
    );
    assert!(matches!(
        generate_outcome(
            "wireguard",
            &json!({"interface": {"address": "10.0.0.1/16"}}),
            &[],
            None
        ),
        CredentialOutcome::Failed(_)
    ));
    assert!(matches!(
        generate_outcome("wireguard", &json!({}), &[], None),
        CredentialOutcome::Failed(_)
    ));
    let used: Vec<Value> = (2..=254)
        .map(|host| json!({"allowed_ips": format!("10.66.0.{host}/32")}))
        .collect();
    assert!(matches!(
        generate_outcome(
            "wireguard",
            &json!({"interface": {"address": "10.66.0.1/24"}}),
            &used,
            None
        ),
        CredentialOutcome::Failed(_)
    ));
    assert!(matches!(
        generate_outcome("shadowsocks", &json!({"method": "unknown"}), &[], None),
        CredentialOutcome::Failed(_)
    ));
}
