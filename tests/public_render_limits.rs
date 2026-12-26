//! Public subscription rendering concurrency and failure behavior.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::StatusCode;
use common::*;
use serde_json::json;
use sheed::panel::ratelimit::LoginLimiter;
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

#[sqlx::test(migrations = "./migrations")]
async fn template_preview_rendering_is_bounded_and_off_worker(pool: sqlx::PgPool) {
    let mut bounded = state(pool.clone());
    bounded.subscription_render_slots = Arc::new(Semaphore::new(1));
    bounded.subscription_render_timeout = Duration::from_secs(5);
    let app = sheed::panel::api::router(bounded.clone());
    let token = seed_owner(&pool).await;

    let (status, rendered) = action(
        &app,
        &token,
        "subscription.templates.preview",
        json!({ "content": "<p>{{ name }}</p>" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rendered}");
    assert!(
        rendered["html"]
            .as_str()
            .unwrap()
            .contains("Sample subscription")
    );

    let held = bounded
        .subscription_render_slots
        .clone()
        .acquire_owned()
        .await
        .unwrap();
    let (status, busy) = action(
        &app,
        &token,
        "subscription.templates.preview",
        json!({ "content": "<p>{{ name }}</p>" }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{busy}");
    drop(held);

    let mut timed = state(pool.clone());
    timed.subscription_render_timeout = Duration::from_millis(1);
    let timed_app = sheed::panel::api::router(timed);
    let (status, timed_out) = action(
        &timed_app,
        &token,
        "subscription.templates.preview",
        json!({
            "content": "{% for i in range(0, 10000) %}{% for j in range(0, 10000) %}{% endfor %}{% endfor %}"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{timed_out}");
    assert!(
        timed_out["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("timed out"),
        "{timed_out}"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn public_subscription_requests_are_rate_limited_before_lookup(pool: sqlx::PgPool) {
    let mut api_state = state(pool);
    api_state = api_state.with_public_subscription_limiter(LoginLimiter::new(
        Duration::from_secs(60),
        1,
        Duration::from_secs(60),
    ));
    let app = sheed::panel::api::router(api_state);
    let response = app
        .clone()
        .oneshot(
            request("GET", "/sub/unknown-token?format=json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = body_text(response).await;
    assert!(body.contains("subscription unavailable"), "{body}");
    assert!(!body.contains("unknown-token"), "{body}");

    let response = app
        .oneshot(
            request("GET", "/sub/another-unknown-token?format=json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
}
