#![allow(dead_code)]

//! Shared helpers for master integration tests.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use muv::MasterKey;
use serde_json::Value;
use sheed_master::{ApiState, server::LifecycleState};
use sheed_store::PgStore;
use tokio::sync::watch;
use tower::ServiceExt;

pub const PASSWORD: &str = "correct horse battery staple";

pub fn key() -> MasterKey {
    MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(31)))
}

pub fn state(pool: sqlx::PgPool) -> ApiState {
    let (_tx, rx) = watch::channel(LifecycleState::Serving);
    let certs = std::env::temp_dir().join(format!("sheed-api-certs-{}", sheed_id::new()));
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
