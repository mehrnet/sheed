#![allow(dead_code, unused_imports)]

//! Shared helpers for master integration tests.

mod billing;
mod fixtures;
pub use billing::*;
pub use fixtures::*;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sheed::muv::MasterKey;
use sheed::panel::{ApiState, server::LifecycleState};
use sheed::store::PgStore;
use tokio::sync::watch;
use tower::ServiceExt;

pub const PASSWORD: &str = "correct horse battery staple";

pub fn key() -> MasterKey {
    MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(31)))
}

pub fn state(pool: sqlx::PgPool) -> ApiState {
    let (_tx, rx) = watch::channel(LifecycleState::Serving);
    let certs = std::env::temp_dir().join(format!("sheed-api-certs-{}", sheed::id::new()));
    ApiState::new(PgStore::from_pool(pool), key(), rx, None).with_certs_dir(certs)
}

pub async fn body(response: axum::response::Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).to_string()))
}

pub fn request(method: &str, path: &str) -> axum::http::request::Builder {
    Request::builder().method(method).uri(path)
}

pub async fn seed_owner(pool: &sqlx::PgPool) -> String {
    let store = PgStore::from_pool(pool.clone());
    let owner = store
        .create_owner("root", PASSWORD, 1_800_000_000)
        .await
        .unwrap();
    store
        .create_api_key(owner.user_id, "test", "", None, None, 1_800_000_000, None)
        .await
        .unwrap()
        .0
}

pub async fn action(
    app: &axum::Router,
    token: &str,
    action_id: &str,
    input: Value,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            request("POST", &format!("/api/v1/actions/{action_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(input.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    (status, body(response).await)
}

pub async fn login(app: &axum::Router, input: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(input.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    (status, body(response).await)
}

pub const NODE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
pub const SECOND_NODE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
pub const MISSING_NODE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
pub const SERVER_KEY: &str = "c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M=";
pub const CLIENT_KEY: &str = "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=";

pub async fn create_empty_subscription(
    app: &axum::Router,
    token: &str,
    subscription_id: u64,
) -> Value {
    create_empty_subscription_input(app, token, json!({ "subscription_id": subscription_id })).await
}

pub async fn create_empty_subscription_input(
    app: &axum::Router,
    token: &str,
    input: Value,
) -> Value {
    let (status, value) = action(app, token, "subscriptions.create_empty", input).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value
}

pub async fn provision_node(
    app: &axum::Router,
    token: &str,
    node_id: &str,
    fingerprint: impl AsRef<str>,
) -> Value {
    provision_node_with(app, token, node_id, "node-secret", fingerprint).await
}

pub async fn provision_node_with(
    app: &axum::Router,
    token: &str,
    node_id: &str,
    node_token: impl AsRef<str>,
    fingerprint: impl AsRef<str>,
) -> Value {
    let node_token = node_token.as_ref();
    let fingerprint = fingerprint.as_ref();
    let (status, value) = action(
        app,
        token,
        "nodes.provision",
        json!({
            "node_id": node_id,
            "token": node_token,
            "cert_fingerprint": fingerprint,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value
}

pub async fn import_inbound(app: &axum::Router, token: &str, input: Value) -> Value {
    let (status, value) = action(app, token, "inbounds.import", input).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value
}

pub async fn import_outbound(app: &axum::Router, token: &str, input: Value) -> Value {
    let (status, value) = action(app, token, "outbounds.import", input).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value
}

pub async fn import_template_ok(app: &axum::Router, token: &str, input: Value) -> Value {
    let (status, value) = import_template(app, token, input).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value
}

pub async fn body_text(response: axum::response::Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&bytes).into_owned()
}

pub async fn preview(
    app: &axum::Router,
    token: &str,
    action_id: &str,
    input: Value,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            request("POST", &format!("/api/v1/actions/{action_id}/preview"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(input.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    (status, body(response).await)
}

pub async fn import_template(app: &axum::Router, token: &str, input: Value) -> (StatusCode, Value) {
    let mut object = input.as_object().cloned().unwrap_or_default();
    if !object.contains_key("access_group_id") {
        let inbound_ids = object.remove("inbound_ids").unwrap_or_else(|| json!([]));
        let outbound_ids = object.remove("outbound_ids").unwrap_or_else(|| json!([]));
        let name = object
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Template")
            .to_owned();
        let (status, group) = action(
            app,
            token,
            "access_groups.import",
            json!({
                "name": name,
                "inbound_ids": inbound_ids,
                "outbound_ids": outbound_ids,
                "enabled": true,
            }),
        )
        .await;
        if !status.is_success() {
            return (status, group);
        }
        object.insert("access_group_id".into(), group["access_group_id"].clone());
    } else {
        object.remove("inbound_ids");
        object.remove("outbound_ids");
    }
    action(
        app,
        token,
        "provisioning_templates.import",
        Value::Object(object),
    )
    .await
}
