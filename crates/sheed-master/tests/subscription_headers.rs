//! Subscription metadata response-header tests.

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use common::*;

use axum::body::Body;
use axum::http::{StatusCode, header};
use serde_json::json;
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

fn header_value<'a>(response: &'a axum::response::Response, name: &str) -> Option<&'a str> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn subscription_headers_are_configurable(pool: sqlx::PgPool) {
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

    let (status, inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "wg",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": SERVER_KEY,
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "public_key": "client-public",
                    "private_key": CLIENT_KEY,
                    "allowed_ips": "10.66.0.2/32"
                },
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inbound}");
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, outbound) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "direct",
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
            "name": "Test package",
            "description": "",
            "quota_gb": 10,
            "duration_h": 720,
            "device_limit": 0,
            "burnable": false,
            "inbound_ids": [inbound_id],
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

    let (status, _) = action(
        &app,
        &token,
        "subscription.settings.update",
        json!({
            "settings": {
                "response_headers": {
                    "subscription_userinfo": true,
                    "profile_title": "Sheed Test",
                    "profile_web_page_url": true,
                    "profile_update_interval": 12,
                    "announce": "Maintenance tonight",
                    "announce_url": "https://t.me/sheed_news",
                    "reset_day": 15,
                    "inject_body_comments": true
                }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let response = app
        .clone()
        .oneshot(request("GET", &base).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/plain; charset=utf-8")
    );
    let userinfo = header_value(&response, "subscription-userinfo").unwrap();
    assert!(userinfo.contains("upload=0"), "{userinfo}");
    assert!(userinfo.contains("download=0"), "{userinfo}");
    assert!(userinfo.contains("total=10737418240"), "{userinfo}");
    assert!(userinfo.contains("expire="), "{userinfo}");
    assert!(userinfo.contains("reset_day=15"), "{userinfo}");
    assert_eq!(header_value(&response, "profile-title"), Some("Sheed Test"));
    let expected_subscription_url = format!("http://127.0.0.1:54330{base}");
    assert_eq!(
        header_value(&response, "profile-web-page-url"),
        Some(expected_subscription_url.as_str())
    );
    assert!(header_value(&response, "support-url").is_none());
    assert_eq!(
        header_value(&response, "profile-update-interval"),
        Some("12")
    );
    assert_eq!(
        header_value(&response, "announce"),
        Some("Maintenance tonight")
    );
    assert_eq!(
        header_value(&response, "announce-url"),
        Some("https://t.me/sheed_news")
    );

    let body = body_text(response).await;
    let body = String::from_utf8(BASE64.decode(body.trim()).unwrap()).unwrap();
    assert!(
        body.lines()
            .next()
            .unwrap()
            .starts_with("#subscription-userinfo: "),
        "{body}"
    );
    assert!(body.contains("#profile-title: Sheed Test"), "{body}");
    assert!(
        body.contains(&format!(
            "#profile-web-page-url: {expected_subscription_url}"
        )),
        "{body}"
    );
    assert!(!body.contains("#support-url"), "{body}");
    assert!(body.contains("#announce: Maintenance tonight"), "{body}");
    assert!(
        body.contains("#announce-url: https://t.me/sheed_news"),
        "{body}"
    );

    let (status, _) = action(
        &app,
        &token,
        "subscription.settings.update",
        json!({
            "settings": {
                "response_headers": {
                    "profile_title": "شبکه من"
                }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response = app
        .clone()
        .oneshot(request("GET", &base).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let title = header_value(&response, "profile-title").unwrap();
    let encoded = title.strip_prefix("base64:").expect("base64 title");
    assert_eq!(
        String::from_utf8(BASE64.decode(encoded).unwrap()).unwrap(),
        "شبکه من"
    );

    let (status, _) = action(
        &app,
        &token,
        "subscription.settings.update",
        json!({
            "settings": {
                "response_headers": {
                    "announce_url": "javascript:alert(1)"
                }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
