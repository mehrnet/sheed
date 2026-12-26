//! Generated-config field validation and response-header hardening tests.

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::{Value, json};

fn valid_cert_pem() -> &'static str {
    "-----BEGIN CERTIFICATE-----\nQ0E=\n-----END CERTIFICATE-----"
}

fn valid_key_pem() -> &'static str {
    "-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----"
}

fn valid_tls_crypt_key() -> &'static str {
    "-----BEGIN OpenVPN Static key V1-----\n00112233445566778899aabbccddeeff\n-----END OpenVPN Static key V1-----"
}

fn amneziawg_settings(jc: Value, h1: Value) -> Value {
    json!({
        "interface": {
            "private_key": SERVER_KEY,
            "address": "10.66.0.1/24",
            "listen_port": 51820,
            "mtu": 1380,
            "dns": "1.1.1.1",
            "post_up": "echo up",
            "post_down": "echo down",
            "jc": jc,
            "jmin": 40,
            "jmax": 70,
            "s1": 50,
            "s2": 100,
            "h1": h1,
            "h2": 300,
            "h3": 400,
            "h4": 500
        }
    })
}

#[sqlx::test(migrations = "./migrations")]
async fn generated_tunnel_settings_reject_unsafe_values_and_render_all_fields(pool: sqlx::PgPool) {
    let (app, token) = subscription_app(&pool, &"44".repeat(32), "vpn.test").await;
    let base = json!({
        "name": "awg",
        "protocol": "amneziawg",
        "settings": amneziawg_settings(json!(4), json!("100-200")),
        "node_ids": [NODE_ID],
        "users": [{
            "subscription_id": 1,
            "credentials": {
                "public_key": "gWhOGhX2MA7Lryn2UzEQvh6bqOL+KyD9gGG80JhkcnU=",
                "private_key": CLIENT_KEY,
                "allowed_ips": "10.66.0.2/32"
            },
            "enabled": true
        }],
        "enabled": true
    });
    let invalid_settings = [
        (
            "string jc",
            amneziawg_settings(json!("4"), json!("100-200")),
        ),
        ("negative jmin", {
            let mut settings = amneziawg_settings(json!(4), json!("100-200"));
            settings["interface"]["jmin"] = json!(-1);
            settings
        }),
        ("huge jmax", {
            let mut settings = amneziawg_settings(json!(4), json!("100-200"));
            settings["interface"]["jmax"] = json!(u64::from(u32::MAX) + 1);
            settings
        }),
        ("boolean s1", {
            let mut settings = amneziawg_settings(json!(4), json!("100-200"));
            settings["interface"]["s1"] = json!(true);
            settings
        }),
        (
            "newline h1",
            amneziawg_settings(json!(4), json!("100\n[Peer]")),
        ),
        ("uppercase newline H1", {
            let mut settings = amneziawg_settings(json!(4), json!("100-200"));
            settings["interface"].as_object_mut().unwrap().remove("h1");
            settings["interface"]["H1"] = json!("1\n[Peer]");
            settings
        }),
        ("duplicate h1 aliases", {
            let mut settings = amneziawg_settings(json!(4), json!("100-200"));
            settings["interface"]["H1"] = json!("100-200");
            settings
        }),
        ("whitespace h2", {
            let mut settings = amneziawg_settings(json!(4), json!("100-200"));
            settings["interface"]["h2"] = json!("300 400");
            settings
        }),
    ];
    for (label, settings) in invalid_settings {
        let mut payload = base.clone();
        payload["settings"] = settings;
        let (status, value) = action(&app, &token, "inbounds.import", payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {value}");
    }
    let mut payload = base.clone();
    payload["settings"]["interface"]["post_up"] = json!("echo one\necho two");
    let (status, value) = action(&app, &token, "inbounds.import", payload).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    // Outbound tunnel settings use the same obfuscation fields.
    let outbound = json!({
        "name": "awg-out",
        "protocol": "amneziawg",
        "settings": {
            "device": "awg0",
            "private_key": SERVER_KEY,
            "address": "10.66.0.5/32",
            "jc": "4"
        },
        "node_ids": [NODE_ID],
        "enabled": true
    });
    let (status, value) = action(&app, &token, "outbounds.import", outbound).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let inbound_id = import_inbound_id(&app, &token, base).await;
    let outbound_id = import_direct_outbound(&app, &token).await;
    let (_, granted) = import_and_apply_template(
        &app,
        &token,
        routed_access_template("AWG full fields", &inbound_id, &outbound_id),
        1,
    )
    .await;
    set_default_route(&app, &token, 1, &outbound_id).await;
    let config = fetch_profile_body(
        &app,
        granted["subscription_url"].as_str().unwrap(),
        "wireguard",
        "application/x-wireguard-profile",
        ".conf",
    )
    .await;
    for expected in [
        "PrivateKey = ",
        "Address = 10.66.0.2/32",
        "MTU = 1380",
        "DNS = 1.1.1.1",
        "Jc = 4",
        "Jmin = 40",
        "Jmax = 70",
        "S1 = 50",
        "S2 = 100",
        "H1 = 100-200",
        "H2 = 300",
        "H3 = 400",
        "H4 = 500",
        "Endpoint = vpn.test:51820",
    ] {
        assert!(
            config.contains(expected),
            "missing {expected:?} in {config}"
        );
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn openvpn_generated_profile_fields_reject_injection(pool: sqlx::PgPool) {
    let (app, token) = subscription_app(&pool, &"44".repeat(32), "vpn.test").await;
    let base = json!({
        "name": "ovpn",
        "protocol": "openvpn",
        "settings": {
            "port": 1194,
            "proto": "udp",
            "dev": "tun0",
            "server": "10.8.0.0 255.255.255.0",
            "ca_pem": valid_cert_pem(),
            "cert_pem": valid_cert_pem(),
            "key_pem": valid_key_pem(),
            "tls_crypt_key": valid_tls_crypt_key(),
            "auth_mode": "user_pass",
            "client_cert": false
        },
        "node_ids": [NODE_ID],
        "users": [{
            "subscription_id": 1,
            "credentials": {
                "username": "alice",
                "password": "secret",
                "ip": "10.8.0.2"
            },
            "enabled": true
        }],
        "enabled": true
    });
    let invalid_mutations: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        (
            "embedded closing tag",
            Box::new(|payload| {
                payload["settings"]["ca_pem"] =
                    json!(format!("{}\n</ca>\nredirect-gateway", valid_cert_pem()));
            }),
        ),
        (
            "wrong PEM marker",
            Box::new(|payload| {
                payload["settings"]["key_pem"] = json!(valid_cert_pem());
            }),
        ),
        (
            "tls-crypt injection",
            Box::new(|payload| {
                payload["settings"]["tls_crypt_key"] = json!(format!(
                    "{}\n</tls-crypt>\nscript-security 2",
                    valid_tls_crypt_key()
                ));
            }),
        ),
        (
            "newline in proto",
            Box::new(|payload| {
                payload["settings"]["proto"] = json!("udp\nredirect-gateway");
            }),
        ),
        (
            "whitespace in dev",
            Box::new(|payload| {
                payload["settings"]["dev"] = json!("tun0 extra");
            }),
        ),
        (
            "unknown auth mode",
            Box::new(|payload| {
                payload["settings"]["auth_mode"] = json!("bogus");
            }),
        ),
        (
            "non-boolean client_cert",
            Box::new(|payload| {
                // Without auth_mode the panel preserves the caller's type
                // instead of deriving client_cert from auth_mode.
                payload["settings"]
                    .as_object_mut()
                    .unwrap()
                    .remove("auth_mode");
                payload["settings"]["client_cert"] = json!("true");
            }),
        ),
        (
            "non-array dns",
            Box::new(|payload| {
                payload["settings"]["dns"] = json!("1.1.1.1");
            }),
        ),
        (
            "malformed server network",
            Box::new(|payload| {
                payload["settings"]["server"] = json!("not-a-network");
            }),
        ),
    ];
    for (label, mutate) in invalid_mutations {
        let mut payload = base.clone();
        mutate(&mut payload);
        let (status, value) = action(&app, &token, "inbounds.import", payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {value}");
    }

    let mut cert_payload = base.clone();
    cert_payload["settings"]["auth_mode"] = json!("cert");
    cert_payload["settings"]["client_cert"] = json!(true);
    cert_payload["users"][0]["credentials"]["client_cert_pem"] =
        json!(format!("{}\n</cert>", valid_cert_pem()));
    cert_payload["users"][0]["credentials"]["client_key_pem"] = json!(valid_key_pem());
    let (status, value) = action(&app, &token, "inbounds.import", cert_payload).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let mut empty_password = base.clone();
    empty_password["users"][0]["credentials"]["password"] = json!("");
    let (status, value) = action(&app, &token, "inbounds.import", empty_password).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
}

#[sqlx::test(migrations = "./migrations")]
async fn response_header_titles_reject_all_control_characters(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    for title in [
        "line\nbreak",
        "tab\tbreak",
        "bell\u{0007}",
        "escape\u{001b}",
    ] {
        let (status, value) = action(
            &app,
            &token,
            "subscription.settings.update",
            json!({ "settings": { "response_headers": { "profile_title": title } } }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{title:?}: {value}");
    }
}
