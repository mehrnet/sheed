//! Xray JSON subscription output tests.

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use common::*;

use axum::body::Body;
use axum::http::StatusCode;
use serde_json::{Value, json};
use tower::ServiceExt;

#[sqlx::test(migrations = "./migrations")]
async fn xray_subscriptions_include_custom_configs_and_defaults(pool: sqlx::PgPool) {
    let (app, token) = subscription_app(&pool, &"44".repeat(32), "vpn.test").await;

    let ss_inbound_id = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "SS custom",
            "protocol": "shadowsocks",
            "settings": {
                "method": "2022-blake3-aes-256-gcm",
                "port": 8088,
                "server_psk": "c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M=",
                "transport": "websocket",
                "ws": {
                    "host": "test.m2x.ir",
                    "path": "/api/v1/stream",
                    "client_host": "91.107.162.214",
                    "client_port": 443,
                    "tls": true
                },
                "subscription_xray_template": {
                    "xray_template": "custom-ss",
                    "note": "{{remark}}",
                    "inbounds": [{
                        "tag": "socks",
                        "listen": "127.0.0.1",
                        "port": 10808,
                        "protocol": "socks",
                        "settings": { "auth": "noauth", "udp": true }
                    }],
                    "outbounds": [
                        { "tag": "proxy" },
                        { "tag": "direct", "protocol": "freedom" }
                    ]
                }
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "username": "ss-user",
                    "u_psk": "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M="
                },
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;

    let trojan_inbound_id = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "Trojan default",
            "protocol": "trojan",
            "settings": {
                "port": 28443,
                "transport": "websocket",
                "ws": {
                    "host": "t-test.m2x.ir",
                    "path": "/api/v1/trojan",
                    "client_port": 443,
                    "tls": true
                }
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "username": "trojan-user",
                    "password": "trojan-password"
                },
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;

    let outbound_id = import_outbound_id(
        &app,
        &token,
        json!({
            "name": "lab-direct",
            "protocol": "direct",
            "settings": {
                "display_name": "Germany · Frankfurt",
                "country": "DE",
                "country_name": "Germany"
            },
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;

    let (_, granted) = import_and_apply_template(
        &app,
        &token,
        json!({
            "name": "Xray template",
            "description": "Xray output",
            "quota_bytes": 10737418240u64,
            "validity_seconds": 2592000,
            "burnable": true,
            "inbound_ids": [ss_inbound_id.clone(), trojan_inbound_id.clone()],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
        1,
    )
    .await;
    set_default_route(&app, &token, 1, &outbound_id).await;
    let base = subscription_path(granted["subscription_url"].as_str().unwrap());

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
    let configs: Value = serde_json::from_str(&body_text(response).await).unwrap();
    let configs = configs.as_array().expect("xray returns an array");
    assert_eq!(configs.len(), 2, "{configs:?}");

    let base_name = "🇩🇪 [Xray template] vpn.test";
    let remarks: Vec<_> = configs
        .iter()
        .map(|config| config["remarks"].as_str().unwrap())
        .collect();
    assert!(
        remarks.contains(&format!("{base_name}¹").as_str()),
        "{remarks:?}"
    );
    assert!(
        remarks.contains(&format!("{base_name}²").as_str()),
        "{remarks:?}"
    );
    let custom = configs
        .iter()
        .find(|config| config["xray_template"] == "custom-ss")
        .expect("custom Shadowsocks config");
    assert_eq!(custom["xray_template"], "custom-ss");
    assert!(
        custom["note"]
            .as_str()
            .is_some_and(|note| note.starts_with(base_name)),
        "{custom}"
    );
    assert_eq!(custom["outbounds"][0]["protocol"], "shadowsocks");
    assert_eq!(
        custom["outbounds"][0]["settings"]["servers"][0]["address"],
        "91.107.162.214"
    );
    assert_eq!(
        custom["outbounds"][0]["settings"]["servers"][0]["port"],
        443
    );
    assert_eq!(
        custom["outbounds"][0]["settings"]["servers"][0]["password"],
        "c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M=:Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M="
    );
    assert_eq!(custom["outbounds"][1]["tag"], "direct");

    let generated = configs
        .iter()
        .find(|config| config["outbounds"][0]["protocol"] == "trojan")
        .expect("generated Trojan config");
    assert_eq!(generated["outbounds"][0]["protocol"], "trojan");
    assert_eq!(
        generated["outbounds"][0]["settings"]["servers"][0]["password"],
        "trojan-password"
    );
    assert!(
        generated["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|outbound| outbound["tag"] == "direct")
    );

    let response = app
        .clone()
        .oneshot(
            request(
                "GET",
                &format!("{base}?format=xray&inbound={ss_inbound_id}&node={NODE_ID}"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let filtered: Value = serde_json::from_str(&body_text(response).await).unwrap();
    let filtered = filtered.as_array().unwrap();
    assert_eq!(filtered.len(), 1, "{filtered:?}");
    assert!(
        filtered[0]["remarks"]
            .as_str()
            .is_some_and(|remark| remark.starts_with(base_name)),
        "{filtered:?}"
    );

    // The legacy links name is an alias for the complete base64 link list,
    // even when the subscription contains WebSocket inbounds.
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
    let payload = body_text(response).await;
    let links = String::from_utf8(BASE64.decode(payload.trim()).unwrap()).unwrap();
    assert!(
        links.lines().any(|link| link.starts_with("ss://")),
        "{links}"
    );
    assert!(
        links.lines().any(|link| link.starts_with("trojan://")),
        "{links}"
    );
    assert!(
        links.contains("%5BXray%20template%5D%20vpn.test"),
        "{links}"
    );
    assert!(
        links.contains("%C2%B9") && links.contains("%C2%B2"),
        "{links}"
    );

    // This subscription has an SS WebSocket inbound, so hybrid keeps the Xray
    // configs together with any AWG/OpenVPN links.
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
    let hybrid: Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(hybrid["xray"].as_array().unwrap().len(), 2);
    assert!(hybrid["links"].as_array().unwrap().is_empty());

    // No User-Agent and no explicit format chooses Xray because this subscription
    // has an SS WebSocket and a custom template.
    let response = app
        .clone()
        .oneshot(request("GET", &base).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    let default_configs: Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(default_configs.as_array().unwrap().len(), 2);

    // Built-in policy: v2rayNG cannot import the ss:// plugin query, so it
    // receives Xray JSON; plugin-capable clients keep receiving links.
    let response = app
        .clone()
        .oneshot(
            request("GET", &base)
                .header("user-agent", "v2rayNG/1.10.12")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let v2rayng_configs: Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(v2rayng_configs.as_array().unwrap().len(), 2);

    let response = app
        .clone()
        .oneshot(
            request("GET", &base)
                .header("user-agent", "v2rayN/7.25.6")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("text/plain; charset=utf-8")
    );
    let payload = body_text(response).await;
    let v2rayn_links = String::from_utf8(BASE64.decode(payload.trim()).unwrap()).unwrap();
    assert!(v2rayn_links.contains("ss://"), "{v2rayn_links}");
    assert!(
        v2rayn_links.contains("plugin=v2ray-plugin"),
        "{v2rayn_links}"
    );

    let response = app
        .clone()
        .oneshot(
            request("GET", &base)
                .header("user-agent", "HiddifyNext/4.0.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("text/plain; charset=utf-8")
    );

    // Explicit ?format still overrides the built-in user-agent policy.
    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{base}?format=base64"))
                .header("user-agent", "v2rayNG/1.10.12")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let payload = body_text(response).await;
    let override_links = String::from_utf8(BASE64.decode(payload.trim()).unwrap()).unwrap();
    assert!(
        override_links.contains("plugin=v2ray-plugin"),
        "{override_links}"
    );

    // The format is valid in user-agent rules as well.
    let (status, _) = action(
        &app,
        &token,
        "subscription.settings.update",
        json!({
            "settings": {
                "user_agent_rules": [
                    { "match": "Bamdad", "format": "hybrid" },
                    { "match": "Happ", "format": "xray" }
                ]
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response = app
        .clone()
        .oneshot(
            request("GET", &base)
                .header("user-agent", "Happ/1.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let ua_configs: Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(ua_configs.as_array().unwrap().len(), 2);

    let response = app
        .oneshot(
            request("GET", &base)
                .header("user-agent", "Bamdad/1.9.3 (Windows)")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let ua_bundle: Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(ua_bundle["xray"].as_array().unwrap().len(), 2);
    assert!(ua_bundle["links"].as_array().unwrap().is_empty());
}
