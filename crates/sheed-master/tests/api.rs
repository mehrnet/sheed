//! Action-manifest API tests.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use muv::MasterKey;
use serde_json::{Value, json};
use sheed_api::Manifest;
use sheed_master::api::router;
use sheed_master::{ApiState, server::LifecycleState};
use sheed_store::PgStore;
use tokio::sync::watch;
use tower::ServiceExt;

const NODE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const MISSING_NODE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";

fn key() -> MasterKey {
    MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(31)))
}

fn state(pool: sqlx::PgPool) -> ApiState {
    let (_tx, rx) = watch::channel(LifecycleState::Serving);
    ApiState::new(PgStore::from_pool(pool), key(), rx, None)
}

async fn body(response: axum::response::Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).to_string()))
}

fn request(method: &str, path: &str) -> axum::http::request::Builder {
    Request::builder().method(method).uri(path)
}

async fn setup_owner(app: &axum::Router) -> (String, Value) {
    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/setup")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username":"root","password":"correct horse battery staple"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value = body(response).await;
    let token = value["token"].as_str().unwrap().to_owned();
    (token, value)
}

async fn action(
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

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn setup_manifest_and_core_actions(pool: sqlx::PgPool) {
    let app = router(state(pool));

    let response = app
        .clone()
        .oneshot(request("GET", "/api/v1/setup").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body(response).await["needs_setup"], true);

    let (token, principal) = setup_owner(&app).await;
    assert_eq!(principal["principal"]["role"], "owner");

    // Setup is one-shot.
    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/setup")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username":"other","password":"another password"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let response = app
        .clone()
        .oneshot(
            request("GET", "/api/v1/manifest")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let manifest: Manifest = serde_json::from_value(body(response).await).unwrap();
    assert!(
        manifest
            .actions
            .iter()
            .any(|action| action.id == "subscriptions.create_empty")
    );
    assert!(
        manifest
            .actions
            .iter()
            .any(|action| action.id == "nodes.drain")
    );
    assert_eq!(manifest.principal.role, "owner");
    assert_eq!(manifest.principal.permissions, vec!["*"]);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["created"], true);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.credit",
        json!({"subscription_id": 1, "centi": 500}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["balance_centi"], 500);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["summary"]["balance_centi"], 500);
    assert_eq!(value["snapshot"]["id"], 1);

    let (status, value) = action(&app, &token, "subscriptions.list", json!({"limit": 10})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["subscriptions"].as_array().unwrap().len(), 1);

    let (status, value) = action(
        &app,
        &token,
        "nodes.provision",
        json!({
            "node_id": NODE_ID,
            "token": "node-secret",
            "cert_fingerprint": "11".repeat(32)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (status, value) = action(&app, &token, "nodes.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(value["nodes"][0]["node_id"], NODE_ID);

    let (status, value) = action(&app, &token, "server.status", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["subscriptions"], 1);
    assert_eq!(value["nodes"], 1);

    // Static shell and readiness.
    let response = app
        .clone()
        .oneshot(request("GET", "/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(body(response).await.as_str().unwrap().contains("sheed"));
    let response = app
        .oneshot(request("GET", "/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn login_bearer_and_auth_errors(pool: sqlx::PgPool) {
    let app = router(state(pool));
    let _ = setup_owner(&app).await;

    let response = app
        .clone()
        .oneshot(
            request("GET", "/api/v1/manifest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username":"root","password":"wrong password"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username":"root","password":"correct horse battery staple"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let token = body(response).await["token"].as_str().unwrap().to_owned();

    let response = app
        .clone()
        .oneshot(
            request("GET", "/api/v1/me")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body(response).await["username"], "root");

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({"subscription_id": 1, "unknown": true}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, _) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, value) = action(&app, &token, "nodes.drain", json!({"deadline_seconds": 5})).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{value}");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn empty_body_invalid_json_and_missing_resources(pool: sqlx::PgPool) {
    let app = router(state(pool));
    let (token, _) = setup_owner(&app).await;

    // A fieldless action accepts an entirely empty body.
    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/actions/nodes.list")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body(response).await["nodes"].as_array().unwrap().len(), 0);

    // Malformed JSON is a 400, not an empty input.
    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/actions/subscriptions.list")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from("{"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body(response).await["error"]["code"], "bad_request");

    let (status, value) = action(
        &app,
        &token,
        "nodes.revoke",
        json!({"node_id": MISSING_NODE_ID}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.assign",
        json!({"node_id": NODE_ID, "subscription_id": 404}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
}
