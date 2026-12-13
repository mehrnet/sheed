//! WireGuard, AmneziaWG, and OpenVPN subscription URI tests.

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use common::*;

use axum::body::Body;
use axum::http::StatusCode;
use serde_json::{Value, json};
use sheed_master::api::router;
use tower::ServiceExt;

const NODE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const SERVER_KEY: &str = "c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M=";
const CLIENT_KEY: &str = "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=";

async fn body_text(response: axum::response::Response) -> String {
    use http_body_util::BodyExt;
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn tunnel_uris_are_served_in_base64_xray_and_hybrid(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, _) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = action(
        &app,
        &token,
        "nodes.provision",
        json!({
            "node_id": NODE_ID,
            "token": "node-secret",
            "cert_fingerprint": "44".repeat(32)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "vpn.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let wg = json!({
        "name": "WG",
        "protocol": "wireguard",
        "settings": {
            "interface": {
                "private_key": SERVER_KEY,
                "address": "10.66.0.1/24",
                "listen_port": 51820,
                "mtu": 1380
            }
        },
        "node_ids": [NODE_ID],
        "users": [{
            "subscription_id": 1,
            "credentials": {
                "public_key": "client-public",
                "private_key": CLIENT_KEY,
                "allowed_ips": "10.66.0.2/32",
                "preshared_key": "psk-value",
                "persistent_keepalive": 25
            },
            "enabled": true
        }],
        "enabled": true
    });
    let (status, wg) = action(&app, &token, "inbounds.import", wg).await;
    assert_eq!(status, StatusCode::OK, "{wg}");
    let wg_id = wg["inbound_id"].as_str().unwrap().to_owned();

    let awg = json!({
        "name": "AWG",
        "protocol": "amneziawg",
        "settings": {
            "interface": {
                "private_key": SERVER_KEY,
                "address": "10.67.0.1/24",
                "listen_port": 51821,
                "mtu": 1280,
                "jc": 4,
                "jmin": 40,
                "jmax": 70,
                "s1": 15,
                "s2": 20,
                "h1": "100-200",
                "h2": 300,
                "h3": 400,
                "h4": 500
            }
        },
        "node_ids": [NODE_ID],
        "users": [{
            "subscription_id": 1,
            "credentials": {
                "public_key": "client-public-awg",
                "private_key": CLIENT_KEY,
                "allowed_ips": "10.67.0.2/32"
            },
            "enabled": true
        }],
        "enabled": true
    });
    let (status, awg) = action(&app, &token, "inbounds.import", awg).await;
    assert_eq!(status, StatusCode::OK, "{awg}");
    let awg_id = awg["inbound_id"].as_str().unwrap().to_owned();

    let ovpn = json!({
        "name": "OVPN",
        "protocol": "openvpn",
        "settings": {
            "port": 1194,
            "proto": "udp",
            "dev": "tun0",
            "server": "10.8.0.0 255.255.255.0",
            "cipher": "AES-256-GCM",
            "auth": "SHA256",
            "auth_mode": "none",
            "client_cert": false
        },
        "node_ids": [NODE_ID],
        "users": [],
        "enabled": true
    });
    let (status, ovpn) = action(&app, &token, "inbounds.import", ovpn).await;
    assert_eq!(status, StatusCode::OK, "{ovpn}");
    let ovpn_id = ovpn["inbound_id"].as_str().unwrap().to_owned();

    let (status, outbound) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "lab-direct",
            "protocol": "direct",
            "settings": {},
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{outbound}");
    let outbound_id = outbound["outbound_id"].as_str().unwrap().to_owned();

    let (status, package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "Tunnel package",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "inbound_ids": [wg_id.clone(), awg_id.clone(), ovpn_id.clone()],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{package}");
    let package_id = package["template_id"].as_str().unwrap().to_owned();
    let (status, granted) = action(
        &app,
        &token,
        "subscriptions.add_package",
        json!({ "subscription_id": 1, "template_id": package_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.set_route",
        json!({ "subscription_id": 1, "outbound_id": outbound_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let url = granted["subscription_url"].as_str().unwrap();
    let path = url
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default()
        .trim_start_matches('/');
    let base = format!("/{path}");

    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{base}?format=base64"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let payload = body_text(response).await;
    let links = String::from_utf8(BASE64.decode(payload.trim()).unwrap()).unwrap();
    assert!(
        links.lines().any(|link| link.starts_with("wireguard://")),
        "{links}"
    );
    let awg_link = links
        .lines()
        .find(|link| link.starts_with("awg://"))
        .expect("awg link");
    assert!(
        awg_link.contains("&jc=4&jmin=40&jmax=70&s1=15&s2=20"),
        "{awg_link}"
    );
    assert!(
        awg_link.contains("&h1=100-200&h2=300&h3=400&h4=500"),
        "{awg_link}"
    );
    let ovpn_link = links
        .lines()
        .find(|link| link.starts_with("ovpn://"))
        .expect("ovpn link");
    let profile = ovpn_link
        .strip_prefix("ovpn://")
        .unwrap()
        .split(['?', '#'])
        .next()
        .unwrap();
    let profile = String::from_utf8(BASE64.decode(profile).unwrap()).unwrap();
    assert!(profile.contains("remote vpn.test 1194"), "{profile}");
    assert!(profile.contains("<ca>"), "{profile}");

    // No User-Agent and no explicit format stays on base64 because every
    // selected inbound has a complete share link.
    let response = app
        .clone()
        .oneshot(request("GET", &base).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let default_payload = body_text(response).await;
    let default_links = String::from_utf8(BASE64.decode(default_payload.trim()).unwrap()).unwrap();
    assert!(default_links.contains("wireguard://"), "{default_links}");
    assert!(default_links.contains("awg://"), "{default_links}");
    assert!(default_links.contains("ovpn://"), "{default_links}");

    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{base}?format=links"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let links_again = body_text(response).await;
    let links_again = String::from_utf8(BASE64.decode(links_again.trim()).unwrap()).unwrap();
    assert!(links_again.contains("awg://"), "{links_again}");
    assert!(links_again.contains("ovpn://"), "{links_again}");

    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{base}?format=xray"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let xray: Value = serde_json::from_str(&body_text(response).await).unwrap();
    let xray = xray.as_array().unwrap();
    assert_eq!(xray.len(), 1, "{xray:?}");
    assert_eq!(xray[0]["remarks"], "[Tunnel package] vpn.test");
    let outbound = &xray[0]["outbounds"][0];
    assert_eq!(outbound["protocol"], "wireguard");
    assert_eq!(outbound["settings"]["secretKey"], CLIENT_KEY);
    assert_eq!(outbound["settings"]["address"][0], "10.66.0.2/32");
    assert_eq!(
        outbound["settings"]["peers"][0]["endpoint"],
        "vpn.test:51820"
    );
    assert_eq!(
        outbound["settings"]["peers"][0]["preSharedKey"],
        "psk-value"
    );
    assert_eq!(outbound["settings"]["peers"][0]["keepAlive"], 25);

    // No selected inbound needs an Xray-only config, so hybrid falls back to
    // the complete base64 link list.
    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{base}?format=hybrid"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let hybrid_payload = body_text(response).await;
    let hybrid_links = String::from_utf8(BASE64.decode(hybrid_payload.trim()).unwrap()).unwrap();
    assert!(hybrid_links.contains("wireguard://"), "{hybrid_links}");
    assert!(hybrid_links.contains("awg://"), "{hybrid_links}");
    assert!(hybrid_links.contains("ovpn://"), "{hybrid_links}");

    let (status, _) = action(
        &app,
        &token,
        "subscription.settings.update",
        json!({
            "settings": {
                "user_agent_rules": [
                    { "match": "Bamdad", "format": "hybrid" }
                ]
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response = app
        .oneshot(
            request("GET", &base)
                .header("user-agent", "Bamdad/1.9.3 (Android)")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value = body_text(response).await;
    let value = String::from_utf8(BASE64.decode(value.trim()).unwrap()).unwrap();
    assert!(value.contains("wireguard://"), "{value}");
    assert!(value.contains("awg://"), "{value}");
    assert!(value.contains("ovpn://"), "{value}");
}
