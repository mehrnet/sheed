//! Action-manifest API tests.

mod common;

use common::*;

use axum::body::Body;
use axum::http::{StatusCode, header};
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sheed_api::Manifest;
use sheed_master::api::router;
use sheed_master::ratelimit::LoginLimiter;
use sheed_store::{JournalAppend, NotificationInput, PgStore};
use std::time::Duration;
use tower::ServiceExt;

const NODE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const SECOND_NODE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
const MISSING_NODE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
async fn body_text(response: axum::response::Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&bytes).into_owned()
}

async fn preview(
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

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn setup_manifest_and_core_actions(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));

    let response = app
        .clone()
        .oneshot(request("GET", "/api/v1/setup").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body(response).await["needs_setup"], true);

    let token = seed_owner(&pool).await;

    // Owner creation is CLI-only; the HTTP setup route is GET-only.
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
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);

    let response = app
        .clone()
        .oneshot(request("GET", "/api/v1/setup").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body(response).await["needs_setup"], false);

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

    // The navigation contract is generated from the action registry, not a
    // second hand-maintained list.
    for item in &manifest.navigation {
        let expected: Vec<_> = manifest
            .actions
            .iter()
            .filter(|action| action.category == item.id)
            .map(|action| action.id.clone())
            .collect();
        assert_eq!(item.actions, expected, "navigation `{}` drifted", item.id);
    }
    for action in &manifest.actions {
        // Account settings actions are surfaced by the account menu instead of
        // a top-level navigation category.
        if action.category == "account" {
            continue;
        }
        assert!(
            manifest
                .navigation
                .iter()
                .any(|item| item.id == action.category),
            "action `{}` has no navigation category",
            action.id
        );
    }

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

async fn wait_for_job(app: &axum::Router, token: &str, job_id: u64) -> Value {
    for _ in 0..100 {
        let (status, value) = action(app, token, "jobs.get", json!({ "job_id": job_id })).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let job = value["job"].clone();
        if job["status"] != "pending" {
            return job;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("job {job_id} did not finish");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn assignment_jobs_apply_and_remove_nodes(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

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

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.set_assignments",
        json!({"subscription_id": 1, "node_ids": [NODE_ID]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["job"]["status"], "pending");
    let job_id = value["job"]["job_id"].as_u64().unwrap();
    let job = wait_for_job(&app, &token, job_id).await;
    assert_eq!(job["status"], "applied", "{job}");

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["assignments"], json!([NODE_ID]));

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.set_assignments",
        json!({"subscription_id": 1, "node_ids": []}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let job_id = value["job"]["job_id"].as_u64().unwrap();
    let job = wait_for_job(&app, &token, job_id).await;
    assert_eq!(job["status"], "applied", "{job}");

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["assignments"], json!([]));

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.set_assignments",
        json!({"subscription_id": 1, "node_ids": [MISSING_NODE_ID]}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn jobs_list_logs_and_replay(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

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

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.set_assignments",
        json!({"subscription_id": 1, "node_ids": [NODE_ID]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let job_id = value["job"]["job_id"].as_u64().unwrap();
    let job = wait_for_job(&app, &token, job_id).await;
    assert_eq!(job["status"], "applied", "{job}");

    let (status, value) = action(
        &app,
        &token,
        "jobs.list",
        json!({"status": "all", "limit": 10}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert!(!value["jobs"].as_array().unwrap().is_empty());
    assert!(value["counts"]["applied"].as_u64().unwrap() >= 1);

    let (status, value) = action(&app, &token, "jobs.get", json!({"job_id": job_id})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["job"]["kind"], "assignment.set");
    let messages: Vec<_> = value["logs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|log| log["message"].as_str())
        .collect();
    assert!(messages.contains(&"Job queued"), "{messages:?}");
    assert!(messages.contains(&"Job started"), "{messages:?}");
    assert!(messages.contains(&"Job applied"), "{messages:?}");

    let (status, value) = action(&app, &token, "jobs.replay", json!({"job_id": job_id})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["job"]["status"], "pending");
    assert_eq!(value["job"]["replay_count"], 1);
    let job = wait_for_job(&app, &token, job_id).await;
    assert_eq!(job["status"], "applied", "{job}");
    assert_eq!(job["replay_count"], 1);

    let (status, value) = action(&app, &token, "nodes.sync", json!({"node_id": NODE_ID})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let sync_job_id = value["job"]["job_id"].as_u64().unwrap();
    let job = wait_for_job(&app, &token, sync_job_id).await;
    assert_eq!(job["status"], "applied", "{job}");
    assert_eq!(job["kind"], "node.sync");
    assert_eq!(job["result"]["notified"], true);

    let (status, value) = action(
        &app,
        &token,
        "jobs.list",
        json!({"status": "applied", "limit": 10}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert!(value["jobs"].as_array().unwrap().len() >= 2);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn preview_is_dry_run_and_journal_lists_actions_and_jobs(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.credit",
        json!({"subscription_id": 1, "centi": 100}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

    let (status, value) = preview(
        &app,
        &token,
        "subscriptions.credit",
        json!({"subscription_id": 1, "centi": 500}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["dry_run"], true);
    assert!(
        value["summary"]
            .as_str()
            .unwrap()
            .contains("Balance will increase")
    );
    assert_eq!(value["changes"][0]["before"], 100);
    assert_eq!(value["changes"][0]["after"], 600);

    // The preview must not mutate the ledger.
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["summary"]["balance_centi"], 100);

    let (status, value) = preview(&app, &token, "subscriptions.list", json!({"limit": 5})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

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

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.set_assignments",
        json!({"subscription_id": 1, "node_ids": [NODE_ID]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let job_id = value["job"]["job_id"].as_u64().unwrap();
    let _ = wait_for_job(&app, &token, job_id).await;

    let (status, value) = action(
        &app,
        &token,
        "journal.list",
        json!({"source": "all", "level": "all", "limit": 100}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let messages: Vec<_> = value["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["message"].as_str())
        .collect();
    assert!(messages.contains(&"Action completed"), "{messages:?}");
    assert!(messages.contains(&"Job applied"), "{messages:?}");
    assert!(messages.contains(&"Action previewed"), "{messages:?}");
    let action_entry = value["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["source"] == "action")
        .unwrap();
    assert_eq!(action_entry["actor"], "root");
    assert!(
        action_entry["context"]["input"]["token"].is_null()
            || action_entry["context"]["input"]["token"] == "[redacted]"
    );

    let (status, value) = action(
        &app,
        &token,
        "journal.list",
        json!({"source": "job", "level": "all", "limit": 100}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert!(
        value["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["source"] == "job")
    );

    let (status, value) = action(
        &app,
        &token,
        "journal.list",
        json!({"source": "all", "level": "error", "limit": 100}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["entries"].as_array().unwrap().len(), 0);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn login_is_rate_limited_and_security_headers_are_sent(pool: sqlx::PgPool) {
    let state = state(pool.clone()).with_login_limiter(LoginLimiter::new(
        Duration::from_secs(60),
        2,
        Duration::from_secs(60),
    ));
    let app = router(state);
    let _ = seed_owner(&pool).await;

    let response = app
        .clone()
        .oneshot(request("GET", "/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|value| value.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        response
            .headers()
            .get(header::X_FRAME_OPTIONS)
            .and_then(|value| value.to_str().ok()),
        Some("DENY")
    );
    assert!(
        response
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("frame-ancestors 'none'"))
    );

    for _ in 0..2 {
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
    }

    let response = app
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
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn routing_graph_returns_assignment_topology(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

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

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.set_assignments",
        json!({"subscription_id": 1, "node_ids": [NODE_ID]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let job_id = value["job"]["job_id"].as_u64().unwrap();
    let _ = wait_for_job(&app, &token, job_id).await;

    let (status, value) = action(&app, &token, "routing.graph", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["summary"]["subscriptions"], 1);
    assert_eq!(value["summary"]["nodes"], 1);
    assert_eq!(value["summary"]["assignments"], 1);
    assert_eq!(value["summary"]["unassigned"], 0);
    assert_eq!(value["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(value["edges"].as_array().unwrap().len(), 1);
    assert_eq!(value["edges"][0]["from"], "subscription-1");
    assert_eq!(value["edges"][0]["to"], format!("node-{NODE_ID}"));
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn login_bearer_and_auth_errors(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let _ = seed_owner(&pool).await;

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

    // A browser login token authenticates, but it is a session rather than
    // an API key and must not appear in the key list.
    let (status, keys) = action(&app, &token, "api_keys.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{keys}");
    assert!(
        keys["keys"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["name"] != "login")
    );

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
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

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

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn subscription_search_pagination_and_event_feed(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    for id in 1..=3 {
        let (status, value) = action(
            &app,
            &token,
            "subscriptions.create_empty",
            json!({ "subscription_id": id }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
    }

    let (status, page) = action(&app, &token, "subscriptions.list", json!({ "limit": 2 })).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["subscriptions"].as_array().unwrap().len(), 2);
    assert_eq!(page["total"], 3);
    assert_eq!(page["next_cursor"], "2");

    let (status, page) = action(
        &app,
        &token,
        "subscriptions.list",
        json!({ "limit": 2, "cursor": "2" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["subscriptions"].as_array().unwrap().len(), 1);
    assert_eq!(page["subscriptions"][0]["subscription_id"], 3);
    assert!(page["next_cursor"].is_null());

    let (status, page) = action(
        &app,
        &token,
        "subscriptions.list",
        json!({ "limit": 10, "query": "2" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["subscriptions"].as_array().unwrap().len(), 1);
    assert_eq!(page["subscriptions"][0]["subscription_id"], 2);

    // Event feed: ticket requires auth, and the backlog is immediately available.
    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/events/ticket")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let ticket = body(response).await["ticket"].as_str().unwrap().to_owned();

    let response = app
        .clone()
        .oneshot(
            request(
                "GET",
                &format!("/api/v1/events/poll?ticket={ticket}&since=0"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let batch = body(response).await;
    assert!(!batch["events"].as_array().unwrap().is_empty());
    assert!(batch["cursor"].as_u64().unwrap() >= 1);

    let response = app
        .oneshot(
            request("POST", "/api/v1/events/ticket")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn batch_credit_debit_and_errors(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;
    for id in 1..=2 {
        let (status, value) = action(
            &app,
            &token,
            "subscriptions.create_empty",
            json!({ "subscription_id": id }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
    }

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.batch_credit",
        json!({ "subscriptions": [1, 2], "centi": 500 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["applied"], 2);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["summary"]["balance_centi"], 500);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.batch_debit",
        json!({ "subscriptions": [1, 2], "centi": 200 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["applied"], 2);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.batch_debit",
        json!({ "subscriptions": [1, 2], "centi": 400 }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert!(
        value["error"]["message"]
            .as_str()
            .unwrap()
            .contains("insufficient")
    );

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": 2 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["summary"]["balance_centi"], 300);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.batch_credit",
        json!({ "subscriptions": [1, 99], "centi": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn create_subscription_allocates_machine_ids(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, first) = action(&app, &token, "subscriptions.create", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let first_id = first["subscription_id"].as_u64().unwrap();
    assert_eq!(first["created"], true);

    let (status, second) = action(&app, &token, "subscriptions.create", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    let second_id = second["subscription_id"].as_u64().unwrap();
    assert_ne!(first_id, second_id);

    let (status, list) = action(&app, &token, "subscriptions.list", json!({ "limit": 10 })).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["total"], 2);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn create_subscription_accepts_name_balance_and_starter_package(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({
            "name": "alice",
            "balance_centi": 500,
            "gb": 5,
            "duration_h": 24,
            "device_limit": 2,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let id = created["subscription_id"].as_u64().unwrap();
    assert_eq!(created["name"], "alice");
    assert_eq!(created["balance_centi"], 500);
    assert!(created["quota_id"].as_u64().is_some());

    let (status, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["name"], "alice");
    assert_eq!(detail["summary"]["balance_centi"], 500);
    assert_eq!(detail["summary"]["quotas"], 1);
    assert_eq!(detail["summary"]["packages"], 0);

    let (status, list) = action(
        &app,
        &token,
        "subscriptions.list",
        json!({ "query": "alice" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["total"], 1);
    assert_eq!(list["subscriptions"][0]["name"], "alice");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn create_subscription_can_issue_a_user_template(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, outbound) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "direct",
            "protocol": "direct",
            "settings": {},
            "node_ids": [],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{outbound}");
    let outbound_id = outbound["outbound_id"].as_str().unwrap();

    let (status, template) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "Eco",
            "description": "1 GB test",
            "quota_gb": 1,
            "duration_h": 720,
            "device_limit": 3,
            "burnable": true,
            "inbound_ids": [],
            "outbound_ids": [outbound_id],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    let template_id = template["template_id"].as_str().unwrap();

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({
            "name": "eco-user",
            "balance_centi": 0,
            "template_id": template_id,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let id = created["subscription_id"].as_u64().unwrap();
    assert_eq!(created["template_id"], template_id);
    assert!(created["package_id"].as_str().is_some());
    assert!(created["quota_id"].as_u64().is_some());

    let (status, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["summary"]["packages"], 1);
    assert_eq!(detail["summary"]["quotas"], 1);
    assert_eq!(detail["packages"][0]["name"], "Eco");
    assert_eq!(detail["packages"][0]["template_id"], template_id);
    assert_eq!(
        detail["packages"][0]["quota_ids"].as_array().unwrap().len(),
        1
    );

    let (status, access) = action(
        &app,
        &token,
        "subscriptions.access",
        json!({ "subscription_id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{access}");
    assert_eq!(access["routes"].as_array().unwrap().len(), 1);
    assert_eq!(access["routes"][0]["inbound_id"], Value::Null);
    assert_eq!(access["routes"][0]["outbound_id"], outbound_id);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn change_password_requires_the_current_password(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, value) = action(
        &app,
        &token,
        "account.password.change",
        json!({
            "current_password": "wrong password",
            "new_password": "a brand new password",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "account.password.change",
        json!({
            "current_password": PASSWORD,
            "new_password": "a brand new password",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

    let store = PgStore::from_pool(pool);
    assert!(
        store
            .verify_login("root", "a brand new password")
            .await
            .unwrap()
            .is_some()
    );
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn own_subscription_scope_filters_users(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());

    let (status, admin) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "own-scope",
            "password": "own-scope-password",
            "permissions": [],
            "own_permissions": ["subscriptions.read", "subscriptions.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    let admin_id = admin["admin"]["admin_id"].as_u64().unwrap();
    assert_eq!(
        admin["admin"]["own_permissions"],
        json!(["subscriptions.read", "subscriptions.write"])
    );
    let admin_token = store
        .create_api_key(
            admin_id,
            "own-scope-client",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;
    // The call above uses the old argument order intentionally caught by
    // the compiler if it changes again.

    let (status, _) = action(
        &app,
        &owner_token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1, "name": "owner-user" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Rows created outside an authenticated panel path are unowned. They stay
    // owner-only: own-scoped admins neither list nor fetch them.
    store
        .insert_subscription_named(
            &sheed_billing::Subscription::new(3),
            Some("unowned-user"),
            1,
            1_800_000_000,
        )
        .await
        .unwrap();
    let (status, created) = action(
        &app,
        &admin_token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 2, "name": "admin-user" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["created"], true);

    let (status, listed) = action(&app, &admin_token, "subscriptions.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let users = listed["subscriptions"].as_array().unwrap();
    assert_eq!(users.len(), 1, "{listed}");
    assert_eq!(users[0]["subscription_id"], 2);

    let (status, denied) = action(
        &app,
        &admin_token,
        "subscriptions.get",
        json!({ "subscription_id": 3 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
    let (status, owner_unowned) = action(
        &app,
        &owner_token,
        "subscriptions.get",
        json!({ "subscription_id": 3 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_unowned}");

    let (status, denied) = action(
        &app,
        &admin_token,
        "subscriptions.get",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
    let (status, denied) = action(
        &app,
        &admin_token,
        "subscriptions.credit",
        json!({ "subscription_id": 1, "centi": 100 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
    let (status, credit) = action(
        &app,
        &admin_token,
        "subscriptions.credit",
        json!({ "subscription_id": 2, "centi": 100 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{credit}");

    let (status, owner_list) = action(&app, &owner_token, "subscriptions.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{owner_list}");
    assert_eq!(owner_list["subscriptions"].as_array().unwrap().len(), 3);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn api_keys_lifecycle_and_scope_limits(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());

    let (status, created) = action(
        &app,
        &owner_token,
        "api_keys.create",
        json!({
            "name": "restricted",
            "description": "read only",
            "expires_in_days": 30,
            "inherit_permissions": false,
            "permissions": ["subscriptions.read", "api_keys.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let key_id = created["key"]["key_id"].as_u64().unwrap();
    let raw_key = created["token"].as_str().unwrap().to_owned();
    assert_eq!(created["key"]["permissions"][0], "subscriptions.read");

    // The key can list its own metadata but cannot create more keys.
    let (status, listed) = action(&app, &raw_key, "api_keys.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert!(
        listed["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key["key_id"] == key_id)
    );
    let (status, denied) = action(
        &app,
        &raw_key,
        "api_keys.create",
        json!({ "name": "escalated" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

    // Removing api_keys.read from the key immediately removes that access.
    let (status, updated) = action(
        &app,
        &owner_token,
        "api_keys.update",
        json!({
            "key_id": key_id,
            "permissions_mode": "custom",
            "permissions": ["subscriptions.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["key"]["permissions"], json!(["subscriptions.read"]));
    let (status, denied) = action(&app, &raw_key, "api_keys.list", json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

    let (status, manager_key) = action(
        &app,
        &owner_token,
        "api_keys.create",
        json!({
            "name": "scoped manager",
            "inherit_permissions": false,
            "permissions": ["subscriptions.read", "api_keys.read", "api_keys.create"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{manager_key}");
    let manager_raw = manager_key["token"].as_str().unwrap().to_owned();
    let (status, denied) = action(
        &app,
        &manager_raw,
        "api_keys.create",
        json!({
            "name": "escalated key",
            "inherit_permissions": false,
            "permissions": ["nodes.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{denied}");

    // A custom key cannot exceed its owning admin.
    let (status, admin) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "keys-admin",
            "password": "keys-admin-password",
            "permissions": [
                "subscriptions.read",
                "api_keys.read",
                "api_keys.create",
                "api_keys.update",
                "api_keys.delete"
            ]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    let admin_id = admin["admin"]["admin_id"].as_u64().unwrap();
    let (status, denied) = action(
        &app,
        &owner_token,
        "api_keys.create",
        json!({
            "admin_id": admin_id,
            "name": "too-wide",
            "inherit_permissions": false,
            "permissions": ["nodes.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{denied}");

    let (status, target_key) = action(
        &app,
        &owner_token,
        "api_keys.create",
        json!({
            "admin_id": admin_id,
            "name": "target key",
            "inherit_permissions": false,
            "permissions": ["subscriptions.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{target_key}");
    let target_raw = target_key["token"].as_str().unwrap().to_owned();
    let (status, subscriptions) = action(&app, &target_raw, "subscriptions.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{subscriptions}");
    let (status, denied) = action(&app, &target_raw, "api_keys.list", json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

    // Reducing the owning admin's permissions immediately limits its keys.
    let (status, narrowed) = action(
        &app,
        &owner_token,
        "panel.admins.update",
        json!({ "admin_id": admin_id, "permissions": ["api_keys.read"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{narrowed}");
    let (status, denied) = action(&app, &target_raw, "subscriptions.list", json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

    // A scoped admin cannot manage the owner's keys.
    let admin_token = store
        .create_api_key(
            admin_id,
            "admin-session",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;
    let (status, denied) = action(
        &app,
        &admin_token,
        "api_keys.list",
        json!({ "admin_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");

    // Revocation invalidates the raw key, and deleted metadata disappears.
    let target_key_id = target_key["key"]["key_id"].as_u64().unwrap();
    let (status, revoked) = action(
        &app,
        &owner_token,
        "api_keys.update",
        json!({ "key_id": target_key_id, "revoked": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    let (status, _) = action(&app, &target_raw, "subscriptions.list", json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, deleted) = action(
        &app,
        &owner_token,
        "api_keys.delete",
        json!({ "key_id": target_key_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["deleted"], true);

    let (status, settings) = action(&app, &owner_token, "account.settings.get", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{settings}");
    assert!(settings.get("tokens").is_none());
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn listing_subscriptions_includes_names(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    store
        .insert_subscription_named(&sheed_billing::Subscription::new(1), Some("alice"), 1, 10)
        .await
        .unwrap();
    store
        .insert_subscription_named(&sheed_billing::Subscription::new(2), None, 1, 10)
        .await
        .unwrap();

    let page = store
        .list_subscriptions_page(Some("alice"), None, 10)
        .await
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].name.as_deref(), Some("alice"));
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn acknowledging_an_alert_notification_silences_the_rule(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let now = 1_800_000_000u64;
    assert!(
        store
            .claim_alert("nodes_offline", now, 3_600)
            .await
            .unwrap()
    );
    let users = store.panel_admin_ids().await.unwrap();
    let notification = store
        .create_notification(
            &NotificationInput {
                scope: "panel".into(),
                kind: "alert.nodes_offline".into(),
                severity: "warn".into(),
                title: "Nodes are offline".into(),
                body: None,
                context: None,
                source: None,
                source_id: None,
                subscription_id: None,
                created_at: now,
            },
            &users,
            &[],
        )
        .await
        .unwrap();

    let (status, value) = action(
        &app,
        &token,
        "notifications.ack",
        json!({ "notification_id": notification.id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

    let states = store.list_alert_states().await.unwrap();
    assert_eq!(states[0].status, "acknowledged");
    assert!(
        !store
            .claim_alert("nodes_offline", now + 7_200, 3_600)
            .await
            .unwrap()
    );
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn journal_audit_attribution_chain_export_and_metrics(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    // Failed login is audited with actor, status, and request attribution.
    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-request-id", "login-failure-1")
                .body(Body::from(
                    json!({"username":"root","password":"wrong password"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A mutating action carries the request id into its journal entry.
    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/actions/subscriptions.create")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-request-id", "action-request-1")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("x-request-id").unwrap(),
        "action-request-1"
    );

    let (status, value) = action(
        &app,
        &token,
        "journal.list",
        json!({"source": "security", "limit": 10}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let security = value["entries"].as_array().unwrap();
    assert!(security.iter().any(|entry| {
        entry["message"] == "Login failed"
            && entry["status"] == "failure"
            && entry["request_id"] == "login-failure-1"
            && entry["entry_hash"].is_string()
    }));
    assert!(value["counts"]["security"].as_u64().unwrap() >= 1);

    let (status, value) = action(
        &app,
        &token,
        "journal.list",
        json!({"source": "action", "request_id": "action-request-1", "limit": 10}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let actions = value["entries"].as_array().unwrap();
    assert!(actions.iter().any(|entry| {
        entry["message"] == "Action completed"
            && entry["request_id"] == "action-request-1"
            && entry["status"] == "success"
            && entry["duration_ms"].is_number()
    }));

    let (status, value) = action(&app, &token, "journal.verify", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["valid"], true);
    assert!(value["checked"].as_u64().unwrap() >= 2);

    let (status, value) = action(
        &app,
        &token,
        "journal.export",
        json!({"format": "csv", "limit": 10}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        value["content"]
            .as_str()
            .unwrap()
            .starts_with("id,created_at")
    );

    // The journal is append-only even for a database-level caller.
    let update = sqlx::query("UPDATE journal SET message = 'tampered'")
        .execute(&pool)
        .await;
    assert!(update.is_err());

    let response = app
        .clone()
        .oneshot(request("GET", "/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let text = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(text.contains("sheed_up 1"));
    assert!(text.contains("sheed_journal_entries{source=\"security\"}"));
    assert!(text.contains("sheed_actions_total{outcome=\"completed\"}"));
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn jobs_get_returns_the_request_trace(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());

    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/actions/nodes.provision")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(
                    json!({
                        "node_id": NODE_ID,
                        "token": "node-secret",
                        "cert_fingerprint": "00".repeat(32),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/actions/nodes.sync")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-request-id", "trace-request-1")
                .body(Body::from(json!({ "node_id": NODE_ID }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value = body(response).await;
    let job_id = value["job"]["job_id"].as_u64().unwrap();
    assert_eq!(value["job"]["request_id"], "trace-request-1");

    let mut entry = JournalAppend::new("system", "info", "Control dispatch", 1_800_000_001);
    entry.source_id = Some(NODE_ID.to_owned());
    entry.request_id = Some("trace-request-1".into());
    entry.status = Some("success".into());
    entry.context = Some(json!({
        "kind": "sync",
        "node_id": NODE_ID,
        "request_id": "trace-request-1",
    }));
    store.append_journal(entry).await.unwrap();

    let (status, value) = action(&app, &token, "jobs.get", json!({ "job_id": job_id })).await;
    assert_eq!(status, StatusCode::OK);
    let trace = value["trace"].as_array().unwrap();
    assert!(trace.iter().any(|entry| {
        entry["message"] == "Control dispatch"
            && entry["request_id"] == "trace-request-1"
            && entry["source"] == "system"
    }));
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn direct_assignment_records_the_action_request_id(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());

    let (status, value) = action(&app, &token, "subscriptions.create", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let subscription_id = value["subscription_id"].as_u64().unwrap();

    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/actions/nodes.provision")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(
                    json!({
                        "node_id": NODE_ID,
                        "token": "node-secret",
                        "cert_fingerprint": "00".repeat(32),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/actions/subscriptions.assign")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-request-id", "assign-trace-1")
                .body(Body::from(
                    json!({
                        "node_id": NODE_ID,
                        "subscription_id": subscription_id,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let node = sheed_id::parse(NODE_ID).unwrap();
    let requests = store
        .latest_assignment_requests(node, &[subscription_id])
        .await
        .unwrap();
    assert_eq!(
        requests.get(&subscription_id).cloned().flatten().as_deref(),
        Some("assign-trace-1")
    );
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn action_journal_records_client_ip_user_agent_and_type(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());

    let (status, value) = action(&app, &token, "subscriptions.create", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let subscription_id = value["subscription_id"].as_u64().unwrap();

    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/actions/subscriptions.credit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-request-id", "client-attr-1")
                .header("x-sheed-client", "cli")
                .header("x-sheed-client-version", "9.9.9")
                .header("user-agent", "sheed-cli/9.9.9")
                .header("x-forwarded-for", "203.0.113.9, 10.0.0.1")
                .body(Body::from(
                    json!({ "subscription_id": subscription_id, "centi": 1 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let (status, value) = action(
        &app,
        &token,
        "journal.list",
        json!({ "source": "action", "request_id": "client-attr-1", "limit": 10 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let entry = value["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["message"] == "Action completed")
        .expect("completed action entry");
    assert_eq!(entry["client_type"], "cli");
    assert_eq!(entry["client_version"], "9.9.9");
    assert_eq!(entry["actor_ip"], "203.0.113.9");
    assert_eq!(entry["user_agent"], "sheed-cli/9.9.9");

    let context = store
        .request_context("client-attr-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(context.client_type.as_deref(), Some("cli"));
    assert_eq!(context.client_version.as_deref(), Some("9.9.9"));
    assert_eq!(context.actor_ip.as_deref(), Some("203.0.113.9"));
    assert_eq!(context.user_agent.as_deref(), Some("sheed-cli/9.9.9"));
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn audit_reads_and_unknown_routes_are_journaled(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/actions/does.not.exist")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let response = app
        .clone()
        .oneshot(
            request("GET", "/api/v1/does-not-exist")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let (status, _) = action(
        &app,
        &token,
        "journal.export",
        json!({ "format": "jsonl", "limit": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, value) = action(
        &app,
        &token,
        "journal.list",
        json!({ "source": "security", "limit": 20 }),
    )
    .await;
    let security = value["entries"].as_array().unwrap();
    assert!(
        security
            .iter()
            .any(|entry| entry["message"] == "Unknown action")
    );
    assert!(
        security
            .iter()
            .any(|entry| entry["message"] == "Unknown route")
    );

    let (_, value) = action(
        &app,
        &token,
        "journal.list",
        json!({ "source": "action", "query": "Action read", "limit": 20 }),
    )
    .await;
    let reads = value["entries"].as_array().unwrap();
    assert!(reads.iter().any(|entry| {
        entry["message"] == "Action read"
            && entry["source_id"] == "journal.export"
            && entry["status"] == "success"
    }));
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn idempotency_key_replays_success_and_rejects_reuse(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, value) = action(&app, &token, "subscriptions.create", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let subscription_id = value["subscription_id"].as_u64().unwrap();

    let credit = |key: &'static str| {
        let app = app.clone();
        let token = token.clone();
        async move {
            let response = app
                .oneshot(
                    request("POST", "/api/v1/actions/subscriptions.credit")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .header("idempotency-key", key)
                        .body(Body::from(
                            json!({ "subscription_id": subscription_id, "centi": 10 }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            (status, body(response).await)
        }
    };

    let (first_status, first) = credit("idem-credit-1").await;
    assert_eq!(first_status, StatusCode::OK);
    assert_eq!(first["credited_centi"], 10);

    let (second_status, second) = credit("idem-credit-1").await;
    assert_eq!(second_status, StatusCode::OK);
    assert_eq!(second, first);

    let (_, subscription) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": subscription_id }),
    )
    .await;
    assert_eq!(subscription["summary"]["balance_centi"], 10);

    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/actions/subscriptions.debit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("idempotency-key", "idem-credit-1")
                .body(Body::from(
                    json!({ "subscription_id": subscription_id, "centi": 1 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn notifications_are_read_acknowledged_and_can_open_logs(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, sent) = action(
        &app,
        &token,
        "notifications.send",
        json!({
            "scope": "panel",
            "title": "Hello operator",
            "body": "Something happened",
            "severity": "warn",
            "kind": "custom.test",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let notification_id = sent["notification_id"].as_u64().unwrap();

    let (_, list) = action(
        &app,
        &token,
        "notifications.list",
        json!({ "scope": "panel", "limit": 20 }),
    )
    .await;
    let item = list["notifications"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["notification_id"] == notification_id)
        .cloned()
        .expect("notification is listed");
    assert!(item["read_at"].is_null());
    assert!(item["acknowledged_at"].is_null());

    let (status, _) = action(
        &app,
        &token,
        "notifications.read",
        json!({ "notification_id": notification_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = action(
        &app,
        &token,
        "notifications.ack",
        json!({ "notification_id": notification_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, list) = action(
        &app,
        &token,
        "notifications.list",
        json!({ "scope": "panel", "limit": 20 }),
    )
    .await;
    let item = list["notifications"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["notification_id"] == notification_id)
        .cloned()
        .expect("notification is listed");
    assert!(!item["read_at"].is_null());
    assert!(!item["acknowledged_at"].is_null());

    let (_, journal) = action(&app, &token, "journal.list", json!({ "limit": 1 })).await;
    let log_id = journal["entries"][0]["log_id"].as_u64().unwrap();
    let (status, entry) = action(&app, &token, "journal.get", json!({ "id": log_id })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(entry["entry"]["log_id"], log_id);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn inbounds_are_imported_assigned_and_deleted(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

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

    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "wg-main",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": "private-key",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "public_key": "peer-one",
                    "allowed_ips": "10.66.0.2/32"
                },
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let inbound_id = value["inbound_id"].as_str().unwrap().to_owned();
    assert_eq!(value["protocol"], "wireguard");
    assert_eq!(value["nodes"], json!([NODE_ID]));
    assert_eq!(value["users"], 1);
    assert_eq!(value["enabled_users"], 1);

    let (status, value) = action(&app, &token, "inbounds.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["inbounds"].as_array().unwrap().len(), 1);

    let (status, value) = action(
        &app,
        &token,
        "inbounds.get",
        json!({"inbound_id": inbound_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["settings"]["interface"]["address"], "10.66.0.1/24");
    assert_eq!(value["nodes"], json!([NODE_ID]));
    assert_eq!(value["users"][0]["subscription_id"], 1);
    assert_eq!(value["users"][0]["credentials"]["public_key"], "peer-one");

    let (status, value) = action(
        &app,
        &token,
        "inbounds.set_enabled",
        json!({"inbound_id": inbound_id, "enabled": false}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["enabled"], false);
    assert_eq!(value["generation"], 2);

    let (status, value) = action(
        &app,
        &token,
        "inbounds.assign",
        json!({"inbound_id": inbound_id, "node_ids": []}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["nodes"], json!([]));

    let (status, value) = action(
        &app,
        &token,
        "inbounds.delete",
        json!({"inbound_id": inbound_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (status, value) = action(&app, &token, "inbounds.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["inbounds"], json!([]));
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn outbounds_packages_and_routes_are_validated(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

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

    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "wg-main",
            "protocol": "wireguard",
            "settings": {"interface": {"private_key": "key", "address": "10.66.0.1/24"}},
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"public_key": "peer", "allowed_ips": "10.66.0.2/32"}
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let inbound_id = value["inbound_id"].as_str().unwrap().to_owned();

    let (status, value) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "direct",
            "protocol": "direct",
            "settings": {},
            "node_ids": [NODE_ID]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let direct_id = value["outbound_id"].as_str().unwrap().to_owned();

    let (status, value) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "wg-eu",
            "protocol": "wireguard",
            "settings": {"device": "wg0", "gateway": "10.0.0.1", "interface": {"private_key": "egress"}},
            "node_ids": [NODE_ID]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let tunnel_id = value["outbound_id"].as_str().unwrap().to_owned();

    let (status, value) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "broken",
            "protocol": "wireguard",
            "settings": {},
            "node_ids": [NODE_ID]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "outbounds.get",
        json!({"outbound_id": tunnel_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["protocol"], "wireguard");
    assert_eq!(value["settings"]["interface"]["private_key"], "egress");

    let (status, value) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "tier-a",
            "description": "WG and direct",
            "inbound_ids": [inbound_id],
            "outbound_ids": [direct_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let package_id = value["template_id"].as_str().unwrap().to_owned();
    assert_eq!(value["inbound_ids"], json!([inbound_id]));

    let (status, value) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "broken",
            "inbound_ids": ["missing"],
            "outbound_ids": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.add_package",
        json!({"subscription_id": 1, "template_id": package_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert!(value["package"]["package_id"].as_str().is_some());
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.access",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert!(value["fwmark"].as_u64().unwrap() >= 1000);
    assert_eq!(value["inbound_ids"], json!([inbound_id]));
    assert_eq!(value["outbound_ids"], json!([direct_id]));

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.set_route",
        json!({"subscription_id": 1, "outbound_id": direct_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["routes"][0]["outbound_id"], direct_id);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.set_route",
        json!({"subscription_id": 1, "outbound_id": tunnel_id}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.set_access",
        json!({
            "subscription_id": 1,
            "inbound_ids": [inbound_id],
            "outbound_ids": [tunnel_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert!(
        value["outbound_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == &tunnel_id)
    );

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.set_route",
        json!({"subscription_id": 1, "inbound_id": inbound_id, "outbound_id": tunnel_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert!(
        value["routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|route| route["inbound_id"] == inbound_id && route["outbound_id"] == tunnel_id)
    );

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.access",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["template_ids"], json!([package_id]));
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn openvpn_inbounds_are_validated(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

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

    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "ovpn-main",
            "protocol": "openvpn",
            "settings": {
                "port": 1194,
                "server": "10.8.0.0 255.255.255.0",
                "ca": "certs/openvpn/ca.crt",
                "cert": "certs/openvpn/server.crt",
                "key": "certs/openvpn/server.key"
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"username": "alice", "password": "secret", "ip": "10.8.0.2"}
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["protocol"], "openvpn");

    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "ovpn-broken",
            "protocol": "openvpn",
            "settings": {
                "port": 1194,
                "server": "10.8.0.0 255.255.255.0",
                "ca": "certs/openvpn/ca.crt",
                "cert": "certs/openvpn/server.crt",
                "key": "certs/openvpn/server.key"
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"username": "alice", "password": "secret"}
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn l2tp_inbounds_are_validated(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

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

    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "l2tp-main",
            "protocol": "l2tp",
            "settings": {"port": 1701, "gateway": "10.10.0.1", "pool": "10.10.0.2-254"},
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"username": "alice", "password": "secret", "ip": "10.10.0.2"}
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["protocol"], "l2tp");

    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "l2tp-broken",
            "protocol": "l2tp",
            "settings": {"port": 1701, "gateway": "10.10.0.1", "pool": "10.10.0.2-254"},
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"username": "alice", "password": "secret"}
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn l2tp_ipsec_and_ikev2_inbounds_are_validated(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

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

    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "l2tp-ipsec",
            "protocol": "l2tp-ipsec",
            "settings": {
                "port": 1701,
                "gateway": "10.10.0.1",
                "pool": "10.10.0.2-254",
                "ipsec": {"server_id": "vpn.example.com", "psk": "shared-secret"}
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"username": "alice", "password": "secret", "ip": "10.10.0.2"}
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "ikev2",
            "protocol": "ikev2",
            "settings": {
                "server_id": "vpn.example.com",
                "pool": "10.20.0.0/24",
                "cert": "certs/ikev2/server.crt",
                "key": "certs/ikev2/server.key",
                "ca": "certs/ikev2/ca.crt"
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"username": "alice", "password": "secret"}
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "l2tp-ipsec-broken",
            "protocol": "l2tp-ipsec",
            "settings": {"port": 1701, "gateway": "10.10.0.1", "pool": "10.10.0.2-254"},
            "node_ids": [NODE_ID],
            "users": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn live_metrics_endpoint_returns_node_snapshot(pool: sqlx::PgPool) {
    let token = seed_owner(&pool).await;
    let state = state(pool);
    state.live.publish(
        sheed_control::NodeMetrics {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            boot_id: "boot-1".into(),
            seq: 1,
            sampled_at: 1_800_000_000,
            health: sheed_control::NodeHealth {
                load1_centi: 10,
                mem_used_bytes: 20,
                mem_total_bytes: 30,
                process_rss_bytes: 40,
                uptime_secs: 50,
            },
            cores: vec![],
            routes: vec![sheed_control::RouteMetrics {
                subscription_id: 42,
                fwmark: 1000,
                rx_bytes: 100,
                tx_bytes: 200,
                rx_packets: 1,
                tx_packets: 2,
                drops: 3,
            }],
        },
        1_800_000_000,
    );
    let app = router(state);
    let response = app
        .oneshot(
            request("GET", "/api/v1/live/metrics")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value = body(response).await;
    assert_eq!(value["nodes"][0]["latest"]["rx_bytes"], 100);
    assert_eq!(value["nodes"][0]["latest"]["drops"], 3);
    assert_eq!(value["nodes"][0]["routes"][0]["subscription_id"], 42);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn packages_issue_and_serve_a_subscription_url(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({ "name": "grantee" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let subscription_id = created["subscription_id"].as_u64().unwrap();

    let (status, package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "VIP",
            "description": "one location",
            "quota_gb": 10,
            "duration_h": 720,
            "device_limit": 3,
            "burnable": false,
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{package}");
    let package_id = package["template_id"].as_str().unwrap().to_owned();

    let (status, granted) = action(
        &app,
        &token,
        "subscriptions.add_package",
        json!({ "subscription_id": subscription_id, "template_id": package_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    let grant_id = granted["package"]["package_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let url = granted["subscription_url"].as_str().unwrap().to_owned();
    assert!(url.contains(&grant_id), "{url}");
    assert!(
        granted["package"]["quota_ids"]
            .as_array()
            .is_some_and(|ids| !ids.is_empty())
    );

    // The public URL is the path part of the issued link.
    let path = url.splitn(4, '/').nth(3).unwrap_or_default();
    let path = format!("/{}", path.trim_start_matches('/'));
    let response = app
        .clone()
        .oneshot(request("GET", &path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let served = body(response).await;
    assert_eq!(served["package_id"], grant_id);
    assert_eq!(served["packages"][0]["name"], "VIP");

    // Rotating the package token invalidates the old public URL immediately.
    let (status, rotated) = action(
        &app,
        &token,
        "subscriptions.rotate_package_token",
        json!({ "package_id": grant_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let rotated_url = rotated["subscription_url"].as_str().unwrap();
    let rotated_path = format!(
        "/{}",
        rotated_url
            .splitn(4, '/')
            .nth(3)
            .unwrap_or_default()
            .trim_start_matches('/')
    );
    let response = app
        .clone()
        .oneshot(request("GET", &rotated_path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = app
        .clone()
        .oneshot(request("GET", &path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // A wrong token must look exactly like an unknown grant.
    let tampered = rotated_path
        .rsplit_once('/')
        .map(|(head, _)| format!("{head}/wrong"))
        .unwrap();
    let response = app
        .clone()
        .oneshot(request("GET", &tampered).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let (status, revoked) = action(
        &app,
        &token,
        "subscriptions.revoke_package",
        json!({ "package_id": grant_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    let response = app
        .oneshot(request("GET", &rotated_path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn granting_a_package_provisions_inbound_credentials(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");

    let (status, node) = action(
        &app,
        &token,
        "nodes.provision",
        json!({
            "node_id": NODE_ID,
            "token": "node-secret",
            "cert_fingerprint": "22".repeat(32)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{node}");
    let (status, node) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "vpn.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{node}");

    let (status, inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "wg-grant",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "address": "10.77.0.1/24",
                    "listen_port": 51820
                }
            },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inbound}");
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "WG access",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "inbound_ids": [inbound_id],
            "outbound_ids": [],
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
    let grant_id = granted["package"]["package_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, detail) = action(
        &app,
        &token,
        "inbounds.get",
        json!({ "inbound_id": inbound_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let users = detail["users"].as_array().unwrap();
    assert_eq!(users.len(), 1, "{detail}");
    assert_eq!(users[0]["subscription_id"], 1);
    assert_eq!(users[0]["credentials"]["allowed_ips"], "10.77.0.2/32");
    assert!(users[0]["credentials"]["private_key"].as_str().is_some());

    let url = granted["subscription_url"].as_str().unwrap();
    let path = url.splitn(4, '/').nth(3).unwrap_or_default();
    let path = format!("/{}?format=wireguard", path.trim_start_matches('/'));
    let response = app
        .clone()
        .oneshot(request("GET", &path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/x-wireguard-profile"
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
    assert!(disposition.contains("wireguard"), "{disposition}");
    assert!(disposition.ends_with(".conf\""), "{disposition}");
    let config = body_text(response).await;
    assert!(config.contains("Address = 10.77.0.2/32"), "{config}");
    assert!(config.contains("Endpoint = vpn.test:51820"), "{config}");
    assert!(config.contains("PrivateKey = "), "{config}");

    // The v2ray-style link list carries a wireguard:// link for the same grant.
    let links_path = format!(
        "/{}?format=links",
        url.splitn(4, '/')
            .nth(3)
            .unwrap_or_default()
            .trim_start_matches('/')
    );
    let response = app
        .clone()
        .oneshot(request("GET", &links_path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let payload = body_text(response).await;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(payload.trim())
        .expect("base64 subscription");
    let decoded = String::from_utf8(decoded).expect("utf-8 subscription");
    assert!(decoded.starts_with("wireguard://"), "{decoded}");
    assert!(decoded.contains("@vpn.test:51820?"), "{decoded}");
    assert!(decoded.contains("address=10.77.0.2%2F32"), "{decoded}");
    assert!(decoded.contains("&mtu=1280"), "{decoded}");
    assert!(decoded.contains("#"), "{decoded}");

    let (status, _) = action(
        &app,
        &token,
        "subscriptions.revoke_package",
        json!({ "package_id": grant_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, detail) = action(
        &app,
        &token,
        "inbounds.get",
        json!({ "inbound_id": inbound_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert!(detail["users"].as_array().unwrap().is_empty(), "{detail}");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn shadowsocks_inbounds_are_validated_and_serve_links(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");

    let (status, node) = action(
        &app,
        &token,
        "nodes.provision",
        json!({
            "node_id": NODE_ID,
            "token": "node-secret",
            "cert_fingerprint": "33".repeat(32)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{node}");
    let (status, node) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "ss.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{node}");

    // An empty server_psk is generated by the panel.
    let (status, inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "ss-main",
            "protocol": "shadowsocks",
            "settings": {
                "method": "2022-blake3-aes-128-gcm",
                "port": 8388,
                "mtu": 1400
            },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inbound}");
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();
    let (status, detail) = action(
        &app,
        &token,
        "inbounds.get",
        json!({ "inbound_id": inbound_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let server_psk = detail["settings"]["server_psk"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(&server_psk)
            .unwrap()
            .len(),
        16
    );

    // A bad key length is rejected.
    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "ss-bad",
            "protocol": "shadowsocks",
            "settings": {
                "method": "2022-blake3-aes-256-gcm",
                "port": 8389,
                "server_psk": server_psk.clone()
            },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "SS access",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "inbound_ids": [inbound_id],
            "outbound_ids": [],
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

    let (status, detail) = action(
        &app,
        &token,
        "inbounds.get",
        json!({ "inbound_id": inbound_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let users = detail["users"].as_array().unwrap();
    assert_eq!(users.len(), 1, "{detail}");
    assert_eq!(users[0]["subscription_id"], 1);
    let username = users[0]["credentials"]["username"].as_str().unwrap();
    assert!(username.starts_with('u'), "{username}");
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(users[0]["credentials"]["u_psk"].as_str().unwrap())
            .unwrap()
            .len(),
        16
    );

    let url = granted["subscription_url"].as_str().unwrap();
    let links_path = format!(
        "/{}?format=links",
        url.splitn(4, '/')
            .nth(3)
            .unwrap_or_default()
            .trim_start_matches('/')
    );
    let response = app
        .clone()
        .oneshot(request("GET", &links_path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let payload = body_text(response).await;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(payload.trim())
        .expect("base64 subscription");
    let decoded = String::from_utf8(decoded).expect("utf-8 subscription");
    assert!(
        decoded.starts_with("ss://2022-blake3-aes-128-gcm:"),
        "{decoded}"
    );
    assert!(decoded.contains("@ss.test:8388#"), "{decoded}");

    // Duplicate usernames are rejected.
    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "ss-duplicate",
            "protocol": "shadowsocks",
            "settings": {
                "method": "2022-blake3-aes-128-gcm",
                "port": 8390,
                "server_psk": server_psk
            },
            "node_ids": [NODE_ID],
            "users": [
                { "subscription_id": 1, "credentials": { "username": "same", "u_psk": "oE/s2z9Q8EWORAB8B3UCxw==" }, "enabled": true },
                { "subscription_id": 2, "credentials": { "username": "same", "u_psk": "hWXLOSW/r/LtNKynrA3S8Q==" }, "enabled": true }
            ],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn hysteria2_inbounds_are_validated_and_serve_links(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");

    let (status, node) = action(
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
    assert_eq!(status, StatusCode::OK, "{node}");
    let (status, node) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "hy.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{node}");

    // Missing TLS material is rejected.
    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "hy2-bad",
            "protocol": "hysteria2",
            "settings": { "port": 443 },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "hy2-main",
            "protocol": "hysteria2",
            "settings": {
                "port": 443,
                "cert_pem": "CERT",
                "key_pem": "KEY",
                "sni": "hy.test"
            },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inbound}");
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "HY2 access",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "inbound_ids": [inbound_id],
            "outbound_ids": [],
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

    let (status, detail) = action(
        &app,
        &token,
        "inbounds.get",
        json!({ "inbound_id": inbound_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let users = detail["users"].as_array().unwrap();
    assert_eq!(users.len(), 1, "{detail}");
    assert_eq!(users[0]["subscription_id"], 1);
    let username = users[0]["credentials"]["username"].as_str().unwrap();
    assert!(username.starts_with('h'), "{username}");
    assert!(
        !users[0]["credentials"]["password"]
            .as_str()
            .unwrap()
            .is_empty()
    );

    let url = granted["subscription_url"].as_str().unwrap();
    let links_path = format!(
        "/{}?format=links",
        url.splitn(4, '/')
            .nth(3)
            .unwrap_or_default()
            .trim_start_matches('/')
    );
    let response = app
        .clone()
        .oneshot(request("GET", &links_path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let payload = body_text(response).await;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(payload.trim())
        .expect("base64 subscription");
    let decoded = String::from_utf8(decoded).expect("utf-8 subscription");
    assert!(decoded.starts_with("hysteria2://"), "{decoded}");
    assert!(decoded.contains("@hy.test:443/"), "{decoded}");
    assert!(decoded.contains("sni=hy.test"), "{decoded}");

    let link_path = format!(
        "/{}?format=link&inbound={inbound_id}&node={NODE_ID}",
        url.splitn(4, '/')
            .nth(3)
            .unwrap_or_default()
            .trim_start_matches('/')
    );
    let response = app
        .oneshot(request("GET", &link_path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let link = body_text(response).await;
    assert!(link.starts_with("hysteria2://"), "{link}");
    assert!(link.contains("@hy.test:443/"), "{link}");
    assert!(link.contains("sni=hy.test"), "{link}");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn enrolling_a_node_issues_a_one_time_bundle(pool: sqlx::PgPool) {
    let api = state(pool.clone());
    let ca = sheed_transport::certs::GeneratedCa::generate().unwrap();
    std::fs::create_dir_all(&api.certs_dir).unwrap();
    std::fs::write(api.certs_dir.join("ca.crt"), &ca.cert_pem).unwrap();
    std::fs::write(api.certs_dir.join("ca.key"), &ca.key_pem).unwrap();
    let app = router(api);
    let token = seed_owner(&pool).await;

    let (status, value) = action(
        &app,
        &token,
        "nodes.enroll",
        json!({ "name": "Germany · Frankfurt", "address": "vpn.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let node_id = value["node_id"].as_str().unwrap();
    assert_eq!(node_id.len(), 26);
    let fingerprint = value["fingerprint"].as_str().unwrap();
    assert_eq!(fingerprint.len(), 64);
    assert!(value.get("token").is_none(), "{value}");
    assert!(value.get("private_key").is_none(), "{value}");
    let bundle = std::path::Path::new(value["bundle"].as_str().unwrap());
    for file in ["node.crt", "node.key", "ca.crt", "token", "README"] {
        assert!(bundle.join(file).exists(), "{file}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in ["node.key", "token"] {
            let mode = std::fs::metadata(bundle.join(file))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{file}");
        }
    }

    let (status, list) = action(&app, &token, "nodes.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let node = list["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["node_id"].as_str() == Some(node_id))
        .expect("enrolled node");
    assert_eq!(node["cert_fingerprint"], fingerprint);
    assert_eq!(node["address"], "vpn.test");
    assert_eq!(node["display_name"], "Germany · Frankfurt");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn openvpn_inbounds_get_panel_certificates_and_a_client_profile(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");

    let (status, node) = action(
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
    assert_eq!(status, StatusCode::OK, "{node}");
    let (status, _) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "vpn.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // No ca/cert/key paths: the panel issues them.
    let (status, inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "ovpn",
            "protocol": "openvpn",
            "settings": {
                "port": 1194,
                "proto": "udp",
                "dev": "tun0",
                "server": "10.8.0.0 255.255.255.0",
                "cipher": "AES-256-GCM",
                "auth": "SHA256",
                "client_cert": false
            },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inbound}");
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, detail) = action(
        &app,
        &token,
        "inbounds.get",
        json!({ "inbound_id": inbound_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert!(
        detail["settings"]["ca_pem"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
    assert!(
        detail["settings"]["cert_pem"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
    assert!(
        detail["settings"]["key_pem"]
            .as_str()
            .unwrap()
            .contains("PRIVATE KEY")
    );
    assert_eq!(detail["settings"]["client_cert"], false);

    let (status, package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "OVPN access",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "inbound_ids": [inbound_id],
            "outbound_ids": [],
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
    let url = granted["subscription_url"].as_str().unwrap();
    let path = url.splitn(4, '/').nth(3).unwrap_or_default();
    let path = format!("/{}?format=openvpn", path.trim_start_matches('/'));

    let response = app
        .oneshot(request("GET", &path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/x-openvpn-profile"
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
    assert!(disposition.contains("openvpn"), "{disposition}");
    assert!(disposition.ends_with(".ovpn\""), "{disposition}");
    let profile = body_text(response).await;
    assert!(profile.contains("remote vpn.test 1194"), "{profile}");
    assert!(profile.contains("auth-user-pass"), "{profile}");
    assert!(profile.contains("data-ciphers AES-256-GCM"), "{profile}");
    assert!(profile.contains("auth SHA256"), "{profile}");
    assert!(profile.contains("<ca>"), "{profile}");
    // Without a client certificate the profile must tell OpenVPN Connect not
    // to look for one in the OS keychain.
    assert!(profile.contains("setenv CLIENT_CERT 0"), "{profile}");
    assert!(!profile.contains("<cert>"), "{profile}");
    // OpenVPN only accepts the closing tag on its own line.
    assert!(profile.contains("\n</ca>"), "{profile}");
    assert!(!profile.contains(" </ca>"), "{profile}");
    assert!(profile.contains("<tls-crypt>"), "{profile}");
    assert!(profile.contains("</tls-crypt>"), "{profile}");
    assert!(profile.contains("dev tun\n"), "{profile}");
    assert!(
        profile.contains("verify-x509-name \"ovpn\" name"),
        "{profile}"
    );
    assert!(profile.contains("username: u1"), "{profile}");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn openvpn_cert_mode_profile_embeds_a_client_certificate(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");

    let (status, node) = action(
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
    assert_eq!(status, StatusCode::OK, "{node}");
    let (status, _) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "vpn.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The panel issues the client certificate for the supplied user.
    let (status, inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "ovpn-cert",
            "protocol": "openvpn",
            "settings": {
                "port": 1194,
                "proto": "udp",
                "dev": "tun0",
                "server": "10.8.0.0 255.255.255.0",
                "cipher": "AES-256-GCM",
                "auth": "SHA256",
                "auth_mode": "cert",
                "client_cert": true
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": { "username": "u1", "ip": "10.8.0.2" },
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inbound}");
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, detail) = action(
        &app,
        &token,
        "inbounds.get",
        json!({ "inbound_id": inbound_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert!(
        detail["users"][0]["credentials"]["client_cert_pem"]
            .as_str()
            .is_some_and(|value| value.contains("BEGIN CERTIFICATE")),
        "{detail}"
    );

    let (status, package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "OVPN cert access",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "inbound_ids": [inbound_id],
            "outbound_ids": [],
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
    let url = granted["subscription_url"].as_str().unwrap();
    let path = url.splitn(4, '/').nth(3).unwrap_or_default();
    let path = format!("/{}?format=openvpn", path.trim_start_matches('/'));

    let response = app
        .oneshot(request("GET", &path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/x-openvpn-profile"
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
    assert!(disposition.contains("openvpn"), "{disposition}");
    assert!(disposition.ends_with(".ovpn\""), "{disposition}");
    let profile = body_text(response).await;
    assert!(profile.contains("remote vpn.test 1194"), "{profile}");
    assert!(profile.contains("<cert>"), "{profile}");
    assert!(profile.contains("<key>"), "{profile}");
    assert!(profile.contains("\n</cert>"), "{profile}");
    assert!(profile.contains("\n</key>"), "{profile}");
    assert!(!profile.contains("auth-user-pass"), "{profile}");
    assert!(!profile.contains("setenv CLIENT_CERT 0"), "{profile}");
    assert!(profile.contains("<tls-crypt>"), "{profile}");
    assert!(profile.contains("</tls-crypt>"), "{profile}");
    assert!(profile.contains("dev tun\n"), "{profile}");
    assert!(
        profile.contains("verify-x509-name \"ovpn-cert\" name"),
        "{profile}"
    );
    assert!(profile.contains("username: u1"), "{profile}");
    assert!(!profile.contains("# password:"), "{profile}");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn subscription_page_templates_and_overrides(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1, "name": "grantee" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");

    let (status, package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "VIP",
            "description": "one location",
            "quota_gb": 10,
            "duration_h": 720,
            "device_limit": 3,
            "burnable": false,
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{package}");
    let template_id = package["template_id"].as_str().unwrap().to_owned();

    let (status, granted) = action(
        &app,
        &token,
        "subscriptions.add_package",
        json!({ "subscription_id": 1, "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    let url = granted["subscription_url"].as_str().unwrap().to_owned();
    let path = format!(
        "/{}",
        url.splitn(4, '/')
            .nth(3)
            .unwrap_or_default()
            .trim_start_matches('/')
    );

    let (status, invalid) = action(
        &app,
        &token,
        "subscription.templates.create",
        json!({
            "name": "Broken",
            "content": "{% if %}"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}");

    let (status, template) = action(
        &app,
        &token,
        "subscription.templates.create",
        json!({
            "name": "Branded",
            "description": "default page",
            "content": "<html><body><h1>{{ settings.title }}</h1><p>{{ name }}</p>{% for p in packages %}<span>{{ p.name }}</span>{% endfor %}<a href=\"{{ settings.support_url }}\">{{ settings.support_url }}</a></body></html>"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    let default_template = template["template"]["template_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, updated) = action(
        &app,
        &token,
        "subscription.settings.update",
        json!({
            "default_template_id": default_template,
            "settings": {"title": "Default title", "support_url": "https://support.test"}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["settings"]["title"], "Default title");

    let response = app
        .clone()
        .oneshot(
            request("GET", &path)
                .header("accept", "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/html; charset=utf-8")
    );
    assert!(
        response
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("sandbox")),
        "custom templates must be sandboxed"
    );
    let html = body_text(response).await;
    assert!(html.contains("Default title"), "{html}");
    assert!(html.contains("grantee"), "{html}");
    assert!(html.contains("VIP"), "{html}");

    let response = app
        .clone()
        .oneshot(request("GET", &path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let view = body(response).await;
    assert_eq!(view["settings"]["title"], "Default title");
    assert_eq!(view["page_template"]["id"], default_template);

    let (status, user_template) = action(
        &app,
        &token,
        "subscription.templates.create",
        json!({
            "name": "User page",
            "content": "<html><body><p>USER {{ settings.title }}</p></body></html>"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{user_template}");
    let user_template_id = user_template["template"]["template_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, override_page) = action(
        &app,
        &token,
        "subscription.overrides.update",
        json!({
            "user_id": 1,
            "template_id": user_template_id,
            "settings": {"title": "User title"}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{override_page}");
    let (status, effective) = action(
        &app,
        &token,
        "subscription.overrides.get",
        json!({"user_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{effective}");
    assert_eq!(effective["effective"]["template_id"], user_template_id);
    assert_eq!(effective["override"]["settings"]["title"], "User title");

    let response = app
        .clone()
        .oneshot(
            request("GET", &path)
                .header("accept", "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let html = body_text(response).await;
    assert!(html.contains("USER User title"), "{html}");
    assert!(!html.contains("Default title"), "{html}");

    let (status, preview) = action(
        &app,
        &token,
        "subscription.templates.preview",
        json!({"content": "<p>{{ name }} / {{ settings.title }}</p>", "settings": {"title": "Preview title"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert!(
        preview["html"]
            .as_str()
            .unwrap()
            .contains("Sample subscription")
    );

    let (status, removed) = action(
        &app,
        &token,
        "subscription.overrides.delete",
        json!({"user_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    assert_eq!(removed["deleted"], true);

    let (status, deleted) = action(
        &app,
        &token,
        "subscription.templates.delete",
        json!({"template_id": default_template}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["deleted"], true);

    let response = app
        .clone()
        .oneshot(
            request("GET", &path)
                .header("accept", "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_text(response).await;
    assert!(html.contains("<div id=\"root\">"), "{html}");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn subscription_url_serves_a_page_and_json(pool: sqlx::PgPool) {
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
                    "private_key": "c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M=",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "public_key": "client-public",
                    "private_key": "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=",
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
    assert_eq!(status, StatusCode::OK, "{outbound}");
    let outbound_id = outbound["outbound_id"].as_str().unwrap().to_owned();

    let (status, package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "Test package",
            "description": "A test",
            "quota_gb": 10,
            "duration_h": 720,
            "device_limit": 3,
            "burnable": true,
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
    let view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(view["subscription_id"], 1);
    assert!(view.get("quota").is_none());
    assert!(view.get("profiles").is_none());
    assert_eq!(view["packages"][0]["name"], "Test package");
    assert_eq!(
        view["packages"][0]["total_bytes"].as_u64(),
        Some(10 * 1_073_741_824)
    );
    assert_eq!(
        view["packages"][0]["remaining_bytes"].as_u64(),
        Some(10 * 1_073_741_824)
    );
    assert_eq!(view["packages"][0]["used_bytes"].as_u64(), Some(0));
    assert_eq!(view["packages"][0]["active"], true);
    assert_eq!(view["packages"][0]["revoked"], false);
    assert!(view["packages"][0]["expires_at"].as_u64().unwrap() > 0);
    assert_eq!(view["packages"][0]["quotas"].as_array().unwrap().len(), 1);
    assert_eq!(
        view["packages"][0]["quotas"][0]["remaining_bytes"].as_u64(),
        Some(10 * 1_073_741_824)
    );
    assert_eq!(view["packages"][0]["quotas"][0]["active"], true);
    assert!(
        view["subscription_url"]
            .as_str()
            .unwrap()
            .starts_with("/sub/")
    );
    assert_eq!(
        view["packages"][0]["profiles"][0]["display_name"],
        "Germany · Frankfurt"
    );
    assert_eq!(view["packages"][0]["profiles"][0]["country"], "DE");
    assert_eq!(
        view["packages"][0]["profiles"][0]["country_name"],
        "Germany"
    );
    assert_eq!(
        view["packages"][0]["profiles"][0]["endpoints"][0]["address"],
        "vpn.test"
    );
    assert_eq!(
        view["packages"][0]["profiles"][0]["endpoints"][0]["options"][0]["protocol"],
        "wireguard"
    );
    assert!(
        view["packages"][0]["profiles"][0]["endpoints"][0]["options"][0]["url"]
            .as_str()
            .unwrap()
            .contains("format=wireguard")
    );

    // A direct activate_quota package has no catalog grant of its own. It
    // must still appear in the subscription view and unblock the exhausted
    // grant card.
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.burn_quota",
        json!({ "subscription_id": 1, "quota_id": 0 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.activate_quota",
        json!({
            "subscription_id": 1,
            "gb": 100,
            "duration_h": 720,
            "priority": 10,
            "device_limit": 0,
            "burnable": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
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
    let topped: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    let card = &topped["packages"][0];
    assert_eq!(card["total_bytes"].as_u64(), Some(100 * 1_073_741_824));
    assert_eq!(card["remaining_bytes"].as_u64(), Some(100 * 1_073_741_824));
    assert_eq!(card["active"], true);
    let quotas = card["quotas"].as_array().unwrap();
    assert_eq!(quotas.len(), 2, "{topped}");
    assert!(quotas.iter().any(|quota| quota["burned"] == true));
    assert!(quotas.iter().any(|quota| quota["active"] == true));

    let response = app
        .clone()
        .oneshot(request("GET", "/app.js").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/javascript; charset=utf-8")
    );
    assert!(response.headers().get(header::CONTENT_ENCODING).is_none());

    let response = app
        .clone()
        .oneshot(
            request("GET", &base)
                .header("accept", "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-cache")
    );
    let html = body_text(response).await;
    assert!(html.contains("<div id=\"root\">"), "{html}");
    assert!(html.contains("/app.js"), "{html}");

    // User-agent rules choose the format only when ?format is absent.
    let (status, _) = action(
        &app,
        &token,
        "subscription.settings.update",
        json!({
            "settings": {
                "user_agent_rules": [
                    { "match": "v2rayNG", "format": "base64" },
                    { "match": "Mozilla", "format": "html" }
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
                .header(header::USER_AGENT, "v2rayNG/1.10.12")
                .body(Body::empty())
                .unwrap(),
        )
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
    let links = body_text(response).await;
    assert!(!links.starts_with("<html"), "{links}");
    assert!(!links.starts_with('{'), "{links}");

    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{base}?format=json"))
                .header(header::USER_AGENT, "v2rayNG/1.10.12")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(value["subscription_id"], 1);

    let response = app
        .oneshot(
            request("GET", &base)
                .header(header::USER_AGENT, "Mozilla/5.0")
                .header("accept", "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/html; charset=utf-8")
    );
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn amneziawg_package_profiles_and_download_are_served(pool: sqlx::PgPool) {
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
            "cert_fingerprint": "55".repeat(32)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "awg.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "awg-main",
            "protocol": "amneziawg",
            "settings": {
                "interface": {
                    "private_key": "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820,
                    "jc": 4,
                    "jmin": 40,
                    "jmax": 70,
                    "s1": 50,
                    "s2": 100,
                    "h1": 1,
                    "h2": 2,
                    "h3": 3,
                    "h4": 4
                }
            },
            "node_ids": [NODE_ID],
            "users": [],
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
    assert_eq!(status, StatusCode::OK, "{outbound}");
    let outbound_id = outbound["outbound_id"].as_str().unwrap().to_owned();

    let (status, template) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "AWG package",
            "description": "AmneziaWG only",
            "quota_gb": 1,
            "duration_h": 720,
            "device_limit": 3,
            "burnable": true,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    let template_id = template["template_id"].as_str().unwrap().to_owned();

    let (status, granted) = action(
        &app,
        &token,
        "subscriptions.add_package",
        json!({ "subscription_id": 1, "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    let (status, detail) = action(
        &app,
        &token,
        "inbounds.get",
        json!({ "inbound_id": inbound_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["users"][0]["subscription_id"], 1);
    assert!(
        detail["users"][0]["credentials"]["private_key"]
            .as_str()
            .is_some_and(|key| !key.is_empty())
    );

    // Package issuance must create a default route; otherwise the public page
    // has no profile to download.
    let (status, access) = action(
        &app,
        &token,
        "subscriptions.access",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{access}");
    let routes = access["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 1, "{access}");
    assert!(routes[0]["inbound_id"].is_null(), "{access}");
    assert_eq!(routes[0]["outbound_id"], outbound_id);

    let url = granted["subscription_url"].as_str().unwrap();
    let path = url
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default()
        .trim_start_matches('/');
    let base = format!("/{path}");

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
    let view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    let profiles = view["packages"][0]["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 1, "{view}");
    let options = profiles[0]["endpoints"][0]["options"].as_array().unwrap();
    assert_eq!(options.len(), 1, "{view}");
    assert_eq!(options[0]["protocol"], "amneziawg");
    let download = options[0]["url"].as_str().unwrap();
    assert!(download.contains("format=wireguard"), "{download}");

    let response = app
        .oneshot(request("GET", download).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/x-wireguard-profile"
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
    assert!(disposition.contains("wireguard"), "{disposition}");
    assert!(disposition.ends_with(".conf\""), "{disposition}");
    let config = body_text(response).await;
    assert!(config.starts_with("[Interface]"), "{config}");
    assert!(config.contains("PrivateKey = "), "{config}");
    assert!(config.contains("Address = 10.66.0.2/32"), "{config}");
    assert!(config.contains("Jc = 4"), "{config}");
    assert!(config.contains("Jmin = 40"), "{config}");
    assert!(config.contains("Jmax = 70"), "{config}");
    assert!(config.contains("S1 = 50"), "{config}");
    assert!(config.contains("S2 = 100"), "{config}");
    assert!(config.contains("H1 = 1"), "{config}");
    assert!(config.contains("Endpoint = awg.test:51820"), "{config}");
    assert!(config.contains("AllowedIPs = 0.0.0.0/0"), "{config}");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn subscription_urls_show_all_packages_and_share_the_canonical_url(pool: sqlx::PgPool) {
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
            "cert_fingerprint": "55".repeat(32)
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

    let (status, economy_inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "economy-wg",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": "server-private-economy",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "public_key": "client-public-economy",
                    "allowed_ips": "10.66.0.2/32"
                },
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{economy_inbound}");
    let economy_inbound_id = economy_inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, vip_inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "vip-wg",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": "server-private-vip",
                    "address": "10.67.0.1/24",
                    "listen_port": 51821
                }
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "public_key": "client-public-vip",
                    "allowed_ips": "10.67.0.2/32"
                },
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vip_inbound}");
    let vip_inbound_id = vip_inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, economy_outbound) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "economy-exit",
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
    assert_eq!(status, StatusCode::OK, "{economy_outbound}");
    let economy_outbound_id = economy_outbound["outbound_id"].as_str().unwrap().to_owned();

    let (status, vip_outbound) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "vip-exit",
            "protocol": "direct",
            "settings": {
                "display_name": "United States · New York",
                "country": "US",
                "country_name": "United States"
            },
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vip_outbound}");
    let vip_outbound_id = vip_outbound["outbound_id"].as_str().unwrap().to_owned();

    let (status, economy_package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "Economy",
            "description": "Everyday browsing",
            "quota_gb": 5,
            "duration_h": 720,
            "device_limit": 3,
            "burnable": false,
            "inbound_ids": [economy_inbound_id.clone()],
            "outbound_ids": [economy_outbound_id.clone()],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{economy_package}");
    let economy_package_id = economy_package["template_id"].as_str().unwrap().to_owned();

    let (status, vip_package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "VIP",
            "description": "Fast dedicated location",
            "quota_gb": 50,
            "duration_h": 720,
            "device_limit": 5,
            "burnable": false,
            "inbound_ids": [vip_inbound_id.clone()],
            "outbound_ids": [vip_outbound_id.clone()],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vip_package}");
    let vip_package_id = vip_package["template_id"].as_str().unwrap().to_owned();

    let (status, economy_grant) = action(
        &app,
        &token,
        "subscriptions.add_package",
        json!({ "subscription_id": 1, "template_id": economy_package_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{economy_grant}");
    let economy_grant_id = economy_grant["package"]["package_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let economy_url = economy_grant["subscription_url"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, vip_grant) = action(
        &app,
        &token,
        "subscriptions.add_package",
        json!({ "subscription_id": 1, "template_id": vip_package_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vip_grant}");
    let vip_grant_id = vip_grant["package"]["package_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let vip_url = vip_grant["subscription_url"].as_str().unwrap().to_owned();

    for (inbound_id, outbound_id) in [
        (economy_inbound_id.clone(), economy_outbound_id.clone()),
        (vip_inbound_id.clone(), vip_outbound_id.clone()),
    ] {
        let (status, _) = action(
            &app,
            &token,
            "subscriptions.set_route",
            json!({
                "subscription_id": 1,
                "inbound_id": inbound_id,
                "outbound_id": outbound_id
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let path = economy_url
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default()
        .trim_start_matches('/');
    let base = format!("/{path}");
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
    let economy_view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    let economy_packages = economy_view["packages"].as_array().unwrap();
    assert_eq!(economy_packages.len(), 2, "{economy_view}");
    let economy = economy_packages
        .iter()
        .find(|package| package["name"] == "Economy")
        .unwrap();
    let vip = economy_packages
        .iter()
        .find(|package| package["name"] == "VIP")
        .unwrap();
    assert!(
        economy_view["subscription_url"]
            .as_str()
            .unwrap()
            .contains(&economy_grant_id)
    );
    assert!(
        !economy_view["subscription_url"]
            .as_str()
            .unwrap()
            .contains(&vip_grant_id)
    );
    let vip_path = vip_url
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default()
        .trim_start_matches('/');
    let vip_base = format!("/{vip_path}");
    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{vip_base}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let vip_view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(vip_view["packages"].as_array().unwrap().len(), 2);
    assert_eq!(
        vip_view["subscription_url"],
        economy_view["subscription_url"]
    );

    assert_eq!(economy["total_bytes"].as_u64(), Some(5 * 1_073_741_824));
    assert_eq!(vip["total_bytes"].as_u64(), Some(50 * 1_073_741_824));
    assert_eq!(economy["profiles"].as_array().unwrap().len(), 1);
    assert_eq!(vip["profiles"].as_array().unwrap().len(), 1);
    assert_eq!(
        economy["profiles"][0]["display_name"],
        "Germany · Frankfurt"
    );
    assert_eq!(
        vip["profiles"][0]["display_name"],
        "United States · New York"
    );
    let economy_config = economy["profiles"][0]["endpoints"][0]["options"][0]["url"]
        .as_str()
        .unwrap();
    assert!(economy_config.contains(&economy_inbound_id));
    assert!(economy_config.contains(&economy_grant_id));
    let vip_config = vip["profiles"][0]["endpoints"][0]["options"][0]["url"]
        .as_str()
        .unwrap();
    assert!(vip_config.contains(&vip_inbound_id));
    assert!(vip_config.contains(&vip_grant_id));
    assert!(!vip_config.contains(&economy_grant_id));
    assert!(!vip_config.contains("subscription="));
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn direct_outbound_profiles_use_each_nodes_location(pool: sqlx::PgPool) {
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

    for (node_id, address, display_name, country, country_name) in [
        (NODE_ID, "de.test", "Germany · Frankfurt", "DE", "Germany"),
        (
            SECOND_NODE_ID,
            "fi.test",
            "Finland · Helsinki",
            "FI",
            "Finland",
        ),
    ] {
        let (status, _) = action(
            &app,
            &token,
            "nodes.provision",
            json!({
                "node_id": node_id,
                "token": format!("node-secret-{node_id}"),
                "cert_fingerprint": "66".repeat(32)
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = action(
            &app,
            &token,
            "nodes.set_address",
            json!({ "node_id": node_id, "address": address }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = action(
            &app,
            &token,
            "nodes.set_location",
            json!({
                "node_id": node_id,
                "display_name": display_name,
                "country": country,
                "country_name": country_name
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let (status, inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "lab-wg",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": "server-private",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            },
            "node_ids": [NODE_ID, SECOND_NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "public_key": "client-public",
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
            "name": "lab-direct",
            "protocol": "direct",
            "settings": { "display_name": "Direct" },
            "node_ids": [NODE_ID, SECOND_NODE_ID],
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
            "name": "Lab",
            "description": "",
            "quota_gb": 10,
            "duration_h": 720,
            "device_limit": 3,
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
    let response = app
        .oneshot(
            request("GET", &format!("{base}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    let profiles = view["packages"][0]["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 2, "{view}");
    let germany = profiles
        .iter()
        .find(|profile| profile["country"] == "DE")
        .unwrap();
    assert_eq!(germany["display_name"], "Germany · Frankfurt");
    assert_eq!(germany["endpoints"][0]["address"], "de.test");
    assert!(
        germany["endpoints"][0]["options"][0]["url"]
            .as_str()
            .unwrap()
            .contains(NODE_ID)
    );
    let finland = profiles
        .iter()
        .find(|profile| profile["country"] == "FI")
        .unwrap();
    assert_eq!(finland["display_name"], "Finland · Helsinki");
    assert_eq!(finland["endpoints"][0]["address"], "fi.test");
    assert!(
        finland["endpoints"][0]["options"][0]["url"]
            .as_str()
            .unwrap()
            .contains(SECOND_NODE_ID)
    );
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn grants_of_the_same_package_brand_share_one_package_card(pool: sqlx::PgPool) {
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
            "cert_fingerprint": "77".repeat(32)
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
            "name": "eco-wg",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": "server-private",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "public_key": "client-public",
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
            "name": "lab-direct",
            "protocol": "direct",
            "settings": { "display_name": "Direct" },
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{outbound}");
    let outbound_id = outbound["outbound_id"].as_str().unwrap().to_owned();

    let (status, older_package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "Eco",
            "description": "5 GB · 7 days",
            "quota_gb": 5,
            "duration_h": 168,
            "device_limit": 3,
            "burnable": true,
            "inbound_ids": [inbound_id.clone()],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{older_package}");
    let older_package_id = older_package["template_id"].as_str().unwrap().to_owned();

    let (status, newer_package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "Eco",
            "description": "10 GB · 30 days",
            "quota_gb": 10,
            "duration_h": 720,
            "device_limit": 3,
            "burnable": true,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{newer_package}");
    let newer_package_id = newer_package["template_id"].as_str().unwrap().to_owned();

    let (status, older_grant) = action(
        &app,
        &token,
        "subscriptions.add_package",
        json!({ "subscription_id": 1, "template_id": older_package_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{older_grant}");
    let older_grant_id = older_grant["package"]["package_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let older_url = older_grant["subscription_url"].as_str().unwrap().to_owned();

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let (status, newer_grant) = action(
        &app,
        &token,
        "subscriptions.add_package",
        json!({ "subscription_id": 1, "template_id": newer_package_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{newer_grant}");
    let newer_grant_id = newer_grant["package"]["package_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let newer_url = newer_grant["subscription_url"].as_str().unwrap().to_owned();

    let newer_path = newer_url
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default()
        .trim_start_matches('/');
    let newer_base = format!("/{newer_path}");
    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{newer_base}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    let packages = view["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 2, "{view}");
    let older_package = packages
        .iter()
        .find(|package| package["package_id"] == older_grant_id.as_str())
        .unwrap();
    let newer_package = packages
        .iter()
        .find(|package| package["package_id"] == newer_grant_id.as_str())
        .unwrap();
    assert_eq!(older_package["name"], "Eco");
    assert_eq!(older_package["description"], "5 GB · 7 days");
    assert_eq!(older_package["quotas"].as_array().unwrap().len(), 1);
    assert_eq!(
        older_package["quotas"][0]["total_bytes"].as_u64(),
        Some(5 * 1_073_741_824)
    );
    assert_eq!(older_package["quotas"][0]["active"], true);
    assert_eq!(newer_package["quotas"].as_array().unwrap().len(), 1);
    assert_eq!(newer_package["quotas"][0]["queued"], true);
    assert_eq!(newer_package["quotas"][0]["active"], false);
    assert!(
        view["subscription_url"]
            .as_str()
            .unwrap()
            .contains(&older_grant_id)
    );
    assert!(
        !view["subscription_url"]
            .as_str()
            .unwrap()
            .contains(&newer_grant_id)
    );
    let older_path = older_url
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default()
        .trim_start_matches('/');
    let older_base = format!("/{older_path}");
    let response = app
        .oneshot(
            request("GET", &format!("{older_base}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let older_view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(older_view["packages"].as_array().unwrap().len(), 2);
    assert!(
        older_view["packages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|package| package["package_id"] == older_grant_id.as_str())
    );
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn multi_channel_user_aggregates_packages_and_active_quotas(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, _) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1, "name": "Eco" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 2, "user_id": 1, "name": "Pro" }),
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
            "cert_fingerprint": "88".repeat(32)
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
            "name": "shared-wg",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": "server-private",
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
    assert_eq!(status, StatusCode::OK, "{inbound}");
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, outbound) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "lab-direct",
            "protocol": "direct",
            "settings": { "display_name": "Direct" },
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{outbound}");
    let outbound_id = outbound["outbound_id"].as_str().unwrap().to_owned();

    let (status, eco_package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "Eco",
            "description": "5 GB · 7 days",
            "quota_gb": 5,
            "duration_h": 168,
            "device_limit": 3,
            "burnable": true,
            "inbound_ids": [inbound_id.clone()],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{eco_package}");
    let eco_package_id = eco_package["template_id"].as_str().unwrap().to_owned();

    let (status, pro_package) = action(
        &app,
        &token,
        "user_templates.import",
        json!({
            "name": "Pro",
            "description": "10 GB · 7 days",
            "quota_gb": 10,
            "duration_h": 168,
            "device_limit": 5,
            "burnable": true,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pro_package}");
    let pro_package_id = pro_package["template_id"].as_str().unwrap().to_owned();

    let (status, eco_grant) = action(
        &app,
        &token,
        "subscriptions.add_package",
        json!({ "subscription_id": 1, "template_id": eco_package_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{eco_grant}");
    let eco_grant_id = eco_grant["package"]["package_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let eco_url = eco_grant["subscription_url"].as_str().unwrap().to_owned();

    let (status, pro_grant) = action(
        &app,
        &token,
        "subscriptions.add_package",
        json!({ "subscription_id": 2, "template_id": pro_package_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pro_grant}");
    let pro_grant_id = pro_grant["package"]["package_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let pro_url = pro_grant["subscription_url"].as_str().unwrap().to_owned();

    for subscription_id in [1, 2] {
        let (status, _) = action(
            &app,
            &token,
            "subscriptions.set_route",
            json!({ "subscription_id": subscription_id, "outbound_id": outbound_id }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let path = eco_url
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default()
        .trim_start_matches('/');
    let base = format!("/{path}");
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
    let view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    let packages = view["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 2, "{view}");
    let eco = packages
        .iter()
        .find(|package| package["channel_id"] == 1)
        .unwrap();
    let pro = packages
        .iter()
        .find(|package| package["channel_id"] == 2)
        .unwrap();
    assert_eq!(eco["name"], "Eco");
    assert_eq!(pro["name"], "Pro");
    assert_eq!(eco["active"], true);
    assert_eq!(pro["active"], true);
    assert_eq!(eco["total_bytes"].as_u64(), Some(5 * 1_073_741_824));
    assert_eq!(pro["total_bytes"].as_u64(), Some(10 * 1_073_741_824));
    assert!(
        view["subscription_url"]
            .as_str()
            .unwrap()
            .contains(&eco_grant_id)
    );
    assert!(
        !view["subscription_url"]
            .as_str()
            .unwrap()
            .contains(&pro_grant_id)
    );
    let pro_config = pro["profiles"][0]["endpoints"][0]["options"][0]["url"]
        .as_str()
        .unwrap();
    assert!(pro_config.contains(&pro_grant_id), "{pro_config}");
    assert!(!pro_config.contains(&eco_grant_id), "{pro_config}");
    assert!(!pro_config.contains("subscription="), "{pro_config}");

    let pro_path = pro_url
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default()
        .trim_start_matches('/');
    let pro_base = format!("/{pro_path}");
    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{pro_base}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let pro_view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(pro_view["packages"].as_array().unwrap().len(), 2);
    assert_eq!(pro_view["subscription_url"], view["subscription_url"]);

    let (status, channels) = action(
        &app,
        &token,
        "subscriptions.channels",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{channels}");
    assert_eq!(channels["user_id"], 1);
    assert_eq!(channels["channels"].as_array().unwrap().len(), 2);
    assert!(
        channels["canonical_url"]
            .as_str()
            .unwrap()
            .contains(&eco_grant_id)
    );
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn panel_admin_management_actions_and_public_docs(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));

    let response = app
        .clone()
        .oneshot(request("GET", "/docs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let docs = body_text(response).await;
    assert!(docs.contains("panel.admins.create"), "{docs}");
    assert!(docs.contains("Panel management API"), "{docs}");
    assert!(docs.contains("Owner and admin accounts"), "{docs}");
    assert!(docs.contains("Users are subscriptions"), "{docs}");
    assert!(docs.contains("backups.write"), "{docs}");

    let response = app
        .clone()
        .oneshot(request("GET", "/api/v1/docs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let docs = body(response).await;
    assert!(
        docs["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|action| { action["id"] == "panel.admins.create" })
    );
    let scopes = docs["scopes"].as_array().unwrap();
    let scope_ids = scopes
        .iter()
        .map(|scope| scope["id"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(scope_ids.contains(&"backups.write"));
    assert!(scope_ids.contains(&"panel.admins.write"));
    assert_eq!(docs["account_model"]["panel_accounts"][1], "admin");
    assert_eq!(docs["contract_hash"], sheed_master::api_contract::hash());
    for action in docs["actions"].as_array().unwrap() {
        for permission in action["permissions"].as_array().unwrap() {
            let permission = permission.as_str().unwrap();
            assert!(
                scope_ids.contains(&permission),
                "action {} uses undocumented scope {permission}",
                action["id"]
            );
        }
    }

    let token = seed_owner(&pool).await;
    let (status, created) = action(
        &app,
        &token,
        "panel.admins.create",
        json!({
            "username":"ops",
            "password":"ops-password",
            "permissions":["subscriptions.read","nodes.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let admin_id = created["admin"]["admin_id"].as_u64().unwrap();
    assert_eq!(created["admin"]["role"], "admin");
    assert_eq!(created["admin"]["permissions"][0], "subscriptions.read");

    let (status, listed) = action(&app, &token, "panel.admins.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["admins"].as_array().unwrap().len(), 2);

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
    let owner_manifest = body(response).await;
    assert!(
        owner_manifest["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|action| { action["id"] == "panel.admins.create" })
    );

    let admin_token = PgStore::from_pool(pool.clone())
        .create_api_key(admin_id, "ops-api", "", None, None, 1_800_000_000, None)
        .await
        .unwrap()
        .0;
    let response = app
        .clone()
        .oneshot(
            request("GET", "/api/v1/manifest")
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let admin_manifest = body(response).await;
    assert!(
        !admin_manifest["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|action| { action["id"] == "panel.admins.create" })
    );

    let (status, updated) = action(
        &app,
        &token,
        "panel.admins.update",
        json!({"admin_id":admin_id,"disabled":true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["admin"]["disabled"], true);

    let (status, deleted) = action(
        &app,
        &token,
        "panel.admins.delete",
        json!({"admin_id":admin_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["deleted"], true);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn scoped_panel_admins_cannot_escalate_permissions(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let manager_scopes = json!([
        "panel.admins.read",
        "panel.admins.write",
        "subscriptions.read",
        "backups.write"
    ]);
    let (status, manager) = action(
        &app,
        &token,
        "panel.admins.create",
        json!({
            "username":"scoped",
            "password":"scoped-password",
            "permissions":manager_scopes
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{manager}");
    let manager_id = manager["admin"]["admin_id"].as_u64().unwrap();
    let manager_token = PgStore::from_pool(pool.clone())
        .create_api_key(
            manager_id,
            "scoped-api",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;

    // A scoped manager sees itself, but not the owner or more-privileged admins.
    let (status, listed) = action(&app, &manager_token, "panel.admins.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let admins = listed["admins"].as_array().unwrap();
    assert_eq!(admins.len(), 1, "{listed}");
    assert_eq!(admins[0]["admin_id"], manager_id);

    // It can grant scopes it holds.
    let (status, lower) = action(
        &app,
        &manager_token,
        "panel.admins.create",
        json!({
            "username":"lower",
            "password":"lower-password",
            "permissions":["subscriptions.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{lower}");

    // It cannot grant a scope it does not hold.
    let (status, denied) = action(
        &app,
        &manager_token,
        "panel.admins.create",
        json!({
            "username":"escalated",
            "password":"escalated-password",
            "permissions":["nodes.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{denied}");

    // It cannot add the missing scope to itself.
    let (status, denied) = action(
        &app,
        &manager_token,
        "panel.admins.update",
        json!({
            "admin_id":manager_id,
            "permissions":[
                "panel.admins.read",
                "panel.admins.write",
                "subscriptions.read",
                "backups.write",
                "nodes.write"
            ]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{denied}");

    // It cannot touch the owner.
    let (status, denied) = action(
        &app,
        &manager_token,
        "panel.admins.delete",
        json!({"admin_id":1}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");

    // The backup scope is independent from other system mutations.
    let response = app
        .clone()
        .oneshot(
            request("GET", "/api/v1/manifest")
                .header(header::AUTHORIZATION, format!("Bearer {manager_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let manifest = body(response).await;
    let actions = manifest["actions"].as_array().unwrap();
    assert!(actions.iter().any(|action| action["id"] == "system.backup"));
    assert!(!actions.iter().any(|action| action["id"] == "journal.prune"));
}
