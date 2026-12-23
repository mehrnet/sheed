//! Subscription metadata response-header tests.

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use common::*;

use axum::body::Body;
use axum::http::{StatusCode, header};
use serde_json::json;
use tower::ServiceExt;

fn header_value<'a>(response: &'a axum::response::Response, name: &str) -> Option<&'a str> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
}

#[sqlx::test(migrations = "./migrations")]
async fn subscription_headers_are_configurable(pool: sqlx::PgPool) {
    let (app, token) = subscription_app(&pool, &"44".repeat(32), "vpn.test").await;
    let inbound_id = import_inbound_id(&app, &token, standard_wireguard_inbound()).await;
    let outbound_id = import_outbound_id(
        &app,
        &token,
        json!({
            "name": "direct",
            "protocol": "direct",
            "settings": {},
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    let (_, granted) = import_and_apply_template(
        &app,
        &token,
        json!({
            "name": "Test template",
            "description": "",
            "quota_gb": 10,
            "duration_h": 720,
            "device_limit": 0,
            "burnable": false,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
        1,
    )
    .await;
    set_default_route(&app, &token, 1, &outbound_id).await;
    let base = subscription_path(granted["subscription_url"].as_str().unwrap());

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
    assert!(!body.contains("#announce"), "{body}");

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
                    "profile_update_interval": 0
                }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
