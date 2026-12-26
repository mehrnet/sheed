#![allow(dead_code)]

//! Shared fixtures for API integration tests.

use axum::body::Body;
use axum::http::{StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use sheed::panel::api::router;
use tower::ServiceExt;

use super::{
    CLIENT_KEY, NODE_ID, SERVER_KEY, action, body_text, create_empty_subscription,
    import_template_ok, provision_node, request, seed_owner, state,
};

/// Build the API router and seed an owner token for one test database.
pub async fn owner_app(pool: &sqlx::PgPool) -> (axum::Router, String) {
    let app = router(state(pool.clone()));
    let token = seed_owner(pool).await;
    (app, token)
}

/// Public path (starting at `/`) for a subscription URL returned by the API.
pub fn subscription_path(url: &str) -> String {
    let path = url
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default()
        .trim_start_matches('/');
    format!("/{path}")
}

/// API path for a subscription format request.
pub fn subscription_format_path(url: &str, format: &str) -> String {
    format!("{}?format={format}", subscription_path(url))
}

/// Seed the standard subscription 1 + node fixture used by subscription tests.
pub async fn subscription_app(
    pool: &sqlx::PgPool,
    fingerprint: &str,
    address: &str,
) -> (axum::Router, String) {
    let (app, token) = owner_app(pool).await;
    let _ = create_empty_subscription(&app, &token, 1).await;
    let _ = provision_node(&app, &token, NODE_ID, fingerprint).await;
    let (status, value) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": address }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    (app, token)
}

/// Import a provisioning template and grant it to a subscription, asserting
/// both mutations succeed. Returns `(template, granted)` API responses.
pub async fn import_and_apply_template(
    app: &axum::Router,
    token: &str,
    template: Value,
    subscription_id: u64,
) -> (Value, Value) {
    let template = import_template_ok(app, token, template).await;
    let template_id = template["template_id"].as_str().unwrap().to_owned();
    let (status, granted) = action(
        app,
        token,
        "subscriptions.apply_template",
        json!({ "subscription_id": subscription_id, "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    (template, granted)
}

/// Set a subscription-wide default route and assert the action succeeds.
pub async fn set_default_route(
    app: &axum::Router,
    token: &str,
    subscription_id: u64,
    outbound_id: &str,
) {
    let (status, value) = action(
        app,
        token,
        "subscriptions.set_route",
        json!({ "subscription_id": subscription_id, "outbound_id": outbound_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
}

/// Standard WireGuard inbound fixture with one enabled subscription-1 user.
pub fn standard_wireguard_inbound() -> Value {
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
                "public_key": "gWhOGhX2MA7Lryn2UzEQvh6bqOL+KyD9gGG80JhkcnU=",
                "private_key": CLIENT_KEY,
                "allowed_ips": "10.66.0.2/32"
            },
            "enabled": true
        }],
        "enabled": true
    })
}

/// Import one inbound and return its server-issued ID.
pub async fn import_inbound_id(app: &axum::Router, token: &str, input: Value) -> String {
    let inbound = super::import_inbound(app, token, input).await;
    inbound["inbound_id"].as_str().unwrap().to_owned()
}

/// Import one outbound and return its server-issued ID.
pub async fn import_outbound_id(app: &axum::Router, token: &str, input: Value) -> String {
    let outbound = super::import_outbound(app, token, input).await;
    outbound["outbound_id"].as_str().unwrap().to_owned()
}

/// Access-only provisioning template for one inbound, with zero quota.
pub fn free_access_template(name: &str, inbound_id: &str) -> Value {
    json!({
        "name": name,
        "description": "",
        "quota_gb": 0,
        "duration_h": 0,
        "device_limit": 0,
        "burnable": false,
        "inbound_ids": [inbound_id],
        "outbound_ids": [],
        "enabled": true
    })
}

/// Import a direct outbound on the standard test node.
pub async fn import_direct_outbound(app: &axum::Router, token: &str) -> String {
    import_outbound_id(
        app,
        token,
        json!({
            "name": "direct",
            "protocol": "direct",
            "settings": {},
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await
}

/// Access-only quota template with one allowed direct outbound.
pub fn routed_access_template(name: &str, inbound_id: &str, outbound_id: &str) -> Value {
    let mut template = free_access_template(name, inbound_id);
    template["outbound_ids"] = json!([outbound_id]);
    template
}

/// Apply a routed access-only template to one subscription and return the
/// granted response.
pub async fn import_and_apply_free_access(
    app: &axum::Router,
    token: &str,
    name: &str,
    inbound_id: &str,
    subscription_id: u64,
) -> Value {
    let outbound_id = import_direct_outbound(app, token).await;
    let (_, granted) = import_and_apply_template(
        app,
        token,
        routed_access_template(name, inbound_id, &outbound_id),
        subscription_id,
    )
    .await;
    granted
}

/// Read an inbound detail after asserting the action succeeds.
pub async fn inbound_detail(app: &axum::Router, token: &str, inbound_id: &str) -> Value {
    let (status, detail) = action(
        app,
        token,
        "inbounds.get",
        json!({ "inbound_id": inbound_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    detail
}

/// Fetch the JSON subscription view for a granted subscription URL.
pub async fn subscription_json_view(app: &axum::Router, url: &str) -> Value {
    let base = subscription_path(url);
    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{base}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    serde_json::from_str(&body_text(response).await).unwrap()
}

/// Fetch and decode the base64 link payload for a subscription URL.
pub async fn decode_base64_subscription(app: &axum::Router, url: &str) -> String {
    let path = subscription_format_path(url, "base64");
    let response = app
        .clone()
        .oneshot(request("GET", &path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let payload = body_text(response).await;
    let decoded = BASE64.decode(payload.trim()).expect("base64 subscription");
    String::from_utf8(decoded).expect("utf-8 subscription")
}

/// Fetch a downloadable client profile and check its download headers.
pub async fn fetch_profile_body(
    app: &axum::Router,
    url: &str,
    format: &str,
    content_type: &str,
    extension: &str,
) -> String {
    let path = subscription_format_path(url, format);
    let response = app
        .clone()
        .oneshot(request("GET", &path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        content_type
    );
    let disposition = response
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        disposition.starts_with("attachment; filename=\"user-1-"),
        "{disposition}"
    );
    assert!(disposition.contains(format), "{disposition}");
    assert!(
        disposition.ends_with(&format!("{extension}\"")),
        "{disposition}"
    );
    body_text(response).await
}

/// Import the shared wireguard inbound and direct outbound pair used by
/// quota/route tests.
pub async fn shared_wireguard_pair(
    app: &axum::Router,
    token: &str,
    inbound_name: &str,
) -> (String, String) {
    let inbound_id = import_inbound_id(
        app,
        token,
        json!({
            "name": inbound_name,
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": "xsN00mH5HkgmIK3DAjk/BFwtlC8HN6vUqC5IXpuYjno=",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    let outbound_id = import_outbound_id(
        app,
        token,
        json!({
            "name": "lab-direct",
            "protocol": "direct",
            "settings": { "display_name": "Direct" },
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    (inbound_id, outbound_id)
}
