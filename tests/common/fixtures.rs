#![allow(dead_code)]

//! Shared fixtures for API integration tests.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sheed::panel::api::router;

use super::{
    CLIENT_KEY, NODE_ID, SERVER_KEY, action, create_empty_subscription, import_template_ok,
    provision_node, seed_owner, state,
};

/// Build the API router and seed an owner token for one test database.
pub async fn owner_app(pool: &sqlx::PgPool) -> (axum::Router, String) {
    let app = router(state(pool.clone()));
    let token = seed_owner(pool).await;
    (app, token)
}

/// Public path (starting at `/`) for a subscription URL returned by the API.
pub fn subscription_path(url: impl AsRef<str>) -> String {
    let path = url
        .as_ref()
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default()
        .trim_start_matches('/');
    format!("/{path}")
}

/// API path for a subscription format request.
pub fn subscription_format_path(url: impl AsRef<str>, format: &str) -> String {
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
                "public_key": "client-public",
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
