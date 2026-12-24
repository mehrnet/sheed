//! Public subscription rendering concurrency and failure behavior.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::StatusCode;
use common::*;
use serde_json::json;
use tokio::sync::Semaphore;
use tower::ServiceExt;

#[sqlx::test(migrations = "./migrations")]
async fn public_subscription_render_slots_are_bounded(pool: sqlx::PgPool) {
    let mut api_state = state(pool.clone());
    api_state.subscription_render_slots = Arc::new(Semaphore::new(1));
    api_state.subscription_render_timeout = Duration::from_secs(5);
    let app = sheed::panel::api::router(api_state.clone());
    let token = seed_owner(&pool).await;

    let _ = create_empty_subscription(&app, &token, 1).await;
    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;
    let (status, value) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "vpn.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let inbound_id = import_inbound_id(&app, &token, standard_wireguard_inbound()).await;
    let granted = import_and_apply_free_access(&app, &token, "render", &inbound_id, 1).await;
    let url = granted["subscription_url"].as_str().unwrap();
    let path = format!("{}?format=json", subscription_path(url));

    // Saturating the render pool must fail fast instead of queueing or
    // blocking the async worker.
    let held = api_state
        .subscription_render_slots
        .clone()
        .acquire_owned()
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(request("GET", &path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    drop(held);

    // Once a slot is available the render completes normally.
    let response = app
        .clone()
        .oneshot(request("GET", &path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_text(response).await;
    assert!(body.contains("\"profiles\""), "{body}");
    assert!(!body.is_empty());
}
