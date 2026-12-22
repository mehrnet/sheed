//! Core action-manifest API tests.

mod common;
use common::*;

use axum::body::Body;
use axum::http::{StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sheed::api::Manifest;
use sheed::panel::api::router;
use sheed::panel::ratelimit::LoginLimiter;
use sheed::store::{JournalAppend, NotificationInput, PgStore};
use std::time::Duration;
use tower::ServiceExt;

#[sqlx::test(migrations = "./migrations")]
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

    let value = create_empty_subscription(&app, &token, 1).await;
    assert_eq!(value["created"], true);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["snapshot"]["id"], 1);

    let (status, value) = action(&app, &token, "subscriptions.list", json!({"limit": 10})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["subscriptions"].as_array().unwrap().len(), 1);

    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;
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

#[sqlx::test(migrations = "./migrations")]
async fn assignment_jobs_apply_and_remove_nodes(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let _ = create_empty_subscription(&app, &token, 1).await;

    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;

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

#[sqlx::test(migrations = "./migrations")]
async fn jobs_list_logs_and_replay(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let _ = create_empty_subscription(&app, &token, 1).await;

    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;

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

#[sqlx::test(migrations = "./migrations")]
async fn preview_is_dry_run_and_journal_lists_actions_and_jobs(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let _ = create_empty_subscription(&app, &token, 1).await;

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.activate_quota",
        json!({"subscription_id": 1, "gb": 1, "duration_h": 24}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

    let (status, value) = preview(
        &app,
        &token,
        "subscriptions.activate_quota",
        json!({"subscription_id": 1, "gb": 5, "duration_h": 24}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["dry_run"], true);
    assert!(value["summary"].as_str().unwrap().contains("data quota"));
    assert_eq!(value["changes"][0]["before"], 1);
    assert_eq!(value["changes"][0]["after"], 2);

    // The preview must not mutate the ledger.
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["summary"]["quotas"], 1);

    let (status, value) = preview(&app, &token, "subscriptions.list", json!({"limit": 5})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;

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

#[sqlx::test(migrations = "./migrations")]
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

#[sqlx::test(migrations = "./migrations")]
async fn routing_graph_returns_assignment_topology(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let _ = create_empty_subscription(&app, &token, 1).await;

    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;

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

#[sqlx::test(migrations = "./migrations")]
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

    let _ = create_empty_subscription(&app, &token, 1).await;

    let (status, value) = action(&app, &token, "nodes.drain", json!({"deadline_seconds": 5})).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{value}");
}

#[sqlx::test(migrations = "./migrations")]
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

#[sqlx::test(migrations = "./migrations")]
async fn subscription_search_pagination_and_event_feed(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    for id in 1..=3 {
        let _ =
            create_empty_subscription_input(&app, &token, json!({ "subscription_id": id })).await;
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

#[sqlx::test(migrations = "./migrations")]
async fn batch_quota_activation_and_errors(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;
    for id in 1..=2 {
        let _ =
            create_empty_subscription_input(&app, &token, json!({ "subscription_id": id })).await;
    }

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.batch_activate_quota",
        json!({ "subscriptions": [1, 2], "gb": 5, "duration_h": 24 }),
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
    assert_eq!(value["summary"]["quotas"], 1);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": 2 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["summary"]["quotas"], 1);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.batch_activate_quota",
        json!({ "subscriptions": [1, 99], "gb": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
}

#[sqlx::test(migrations = "./migrations")]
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

#[sqlx::test(migrations = "./migrations")]
async fn create_subscription_accepts_name_and_starter_package(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({
            "name": "alice",
            "gb": 5,
            "duration_h": 24,
            "device_limit": 2,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let id = created["subscription_id"].as_u64().unwrap();
    assert_eq!(created["name"], "alice");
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
    assert_eq!(detail["summary"]["quotas"], 1);
    assert!(detail["summary"]["access_group_id"].is_null());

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

#[sqlx::test(migrations = "./migrations")]
async fn create_subscription_can_issue_a_user_template(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let outbound = import_outbound(
        &app,
        &token,
        json!({
            "name": "direct",
            "protocol": "direct",
            "settings": {},
            "node_ids": [],
        }),
    )
    .await;
    let outbound_id = outbound["outbound_id"].as_str().unwrap();

    let template = import_template_ok(
        &app,
        &token,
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
    let template_id = template["template_id"].as_str().unwrap();

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({
            "name": "eco-user",
            "template_id": template_id,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let id = created["subscription_id"].as_u64().unwrap();
    assert_eq!(created["template_id"], template_id);
    assert!(created["subscription_url"].as_str().is_some());
    assert!(created["quota_id"].as_u64().is_some());

    let (status, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["summary"]["quotas"], 1);
    assert_eq!(
        detail["summary"]["access_group_id"],
        template["access_group_id"]
    );
    assert!(detail.get("packages").is_none());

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

#[sqlx::test(migrations = "./migrations")]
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

#[sqlx::test(migrations = "./migrations")]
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
            &sheed::billing::Subscription::new(3),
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
        "subscriptions.set_devices",
        json!({ "subscription_id": 1, "devices": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
    let (status, credit) = action(
        &app,
        &admin_token,
        "subscriptions.set_devices",
        json!({ "subscription_id": 2, "devices": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{credit}");

    let (status, owner_list) = action(&app, &owner_token, "subscriptions.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{owner_list}");
    assert_eq!(owner_list["subscriptions"].as_array().unwrap().len(), 3);
}

#[sqlx::test(migrations = "./migrations")]
async fn own_scope_cannot_mutate_shared_access_configuration(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let (status, admin) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "own-scope-config",
            "password": "own-scope-password",
            "permissions": [],
            "own_permissions": ["subscriptions.read", "subscriptions.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    let admin_id = admin["admin"]["admin_id"].as_u64().unwrap();
    let admin_token = store
        .create_api_key(
            admin_id,
            "own-scope-config-client",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;

    let (status, group) = action(
        &app,
        &owner_token,
        "access_groups.import",
        json!({
            "name": "owner group",
            "description": "",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let group_id = group["access_group_id"].as_str().unwrap().to_owned();
    let (status, template) = action(
        &app,
        &owner_token,
        "provisioning_templates.import",
        json!({
            "access_group_id": group_id,
            "name": "owner template",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    let template_id = template["template_id"].as_str().unwrap().to_owned();

    let (status, _) = action(
        &app,
        &admin_token,
        "access_groups.import",
        json!({
            "name": "admin group",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = action(
        &app,
        &admin_token,
        "access_groups.set_access",
        json!({
            "access_group_id": group_id,
            "inbound_ids": [],
            "outbound_ids": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = action(
        &app,
        &admin_token,
        "access_groups.delete",
        json!({ "access_group_id": group_id }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = action(
        &app,
        &admin_token,
        "provisioning_templates.import",
        json!({
            "access_group_id": group_id,
            "name": "admin template",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = action(
        &app,
        &admin_token,
        "provisioning_templates.delete",
        json!({ "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, group_after) = action(
        &app,
        &owner_token,
        "access_groups.get",
        json!({ "access_group_id": group_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group_after}");
    assert_eq!(group_after["name"], "owner group");
    assert_eq!(group_after["inbound_ids"], json!([]));
    assert_eq!(group_after["outbound_ids"], json!([]));
}

#[sqlx::test(migrations = "./migrations")]
async fn own_scope_channels_do_not_leak_sibling_subscriptions(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let (status, admin) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "own-scope-channels",
            "password": "own-scope-password",
            "permissions": [],
            "own_permissions": ["subscriptions.read", "subscriptions.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    let admin_id = admin["admin"]["admin_id"].as_u64().unwrap();
    let admin_token = store
        .create_api_key(
            admin_id,
            "own-scope-channels-client",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;

    let _ = create_empty_subscription(&app, &owner_token, 1).await;
    let (status, group) = action(
        &app,
        &owner_token,
        "access_groups.import",
        json!({
            "name": "Shared group",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let group_id = group["access_group_id"].as_str().unwrap().to_owned();
    let (status, template) = action(
        &app,
        &owner_token,
        "provisioning_templates.import",
        json!({
            "access_group_id": group_id,
            "name": "Shared template",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    let template_id = template["template_id"].as_str().unwrap().to_owned();
    let (status, owner_granted) = action(
        &app,
        &owner_token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_granted}");
    let owner_url = owner_granted["subscription_url"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _) = action(
        &app,
        &admin_token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 2, "name": "admin-channel" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, admin_granted) = action(
        &app,
        &admin_token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 2, "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin_granted}");
    let admin_url = admin_granted["subscription_url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(owner_url, admin_url);

    // Put both channels under the same public user while keeping distinct managers.
    let (status, moved) = action(
        &app,
        &owner_token,
        "subscriptions.set_user",
        json!({ "subscription_id": 2, "user_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{moved}");

    let (status, channels) = action(
        &app,
        &admin_token,
        "subscriptions.channels",
        json!({ "subscription_id": 2 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{channels}");
    let entries = channels["channels"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{channels}");
    assert_eq!(entries[0]["subscription_id"], 2);
    assert_eq!(entries[0]["subscription_url"], admin_url);
    assert_eq!(channels["canonical_url"], admin_url);
}

#[sqlx::test(migrations = "./migrations")]
async fn creating_with_disabled_template_group_leaves_no_orphan(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;
    let (status, group) = action(
        &app,
        &token,
        "access_groups.import",
        json!({
            "name": "Disabled group",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let group_id = group["access_group_id"].as_str().unwrap().to_owned();
    let (status, template) = action(
        &app,
        &token,
        "provisioning_templates.import",
        json!({
            "access_group_id": group_id,
            "name": "Disabled group template",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    let template_id = template["template_id"].as_str().unwrap().to_owned();
    let (status, rejected) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({ "name": "orphan-check", "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    let (status, listed) = action(&app, &token, "subscriptions.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["total"], 0, "{listed}");

    let (status, missing) = action(
        &app,
        &token,
        "provisioning_templates.import",
        json!({
            "access_group_id": "missing-group",
            "name": "Broken template",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
}

#[sqlx::test(migrations = "./migrations")]
async fn live_metrics_requires_node_or_system_read(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let (status, scoped) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "metrics-own-only",
            "password": "metrics-own-password",
            "permissions": [],
            "own_permissions": ["subscriptions.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scoped}");
    let scoped_id = scoped["admin"]["admin_id"].as_u64().unwrap();
    let scoped_token = store
        .create_api_key(
            scoped_id,
            "metrics-own-client",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;
    let response = app
        .clone()
        .oneshot(
            request("GET", "/api/v1/live/metrics")
                .header(header::AUTHORIZATION, format!("Bearer {scoped_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/events/ticket")
                .header(header::AUTHORIZATION, format!("Bearer {scoped_token}"))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let (status, reader) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "metrics-reader",
            "password": "metrics-reader-password",
            "permissions": ["nodes.read"],
            "own_permissions": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reader}");
    let reader_id = reader["admin"]["admin_id"].as_u64().unwrap();
    let reader_token = store
        .create_api_key(
            reader_id,
            "metrics-reader-client",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;
    let response = app
        .oneshot(
            request("GET", "/api/v1/live/metrics")
                .header(header::AUTHORIZATION, format!("Bearer {reader_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[sqlx::test(migrations = "./migrations")]
async fn scoped_admins_cannot_manage_more_privileged_admins(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());

    let create_admin =
        |username: &'static str, permissions: Vec<&'static str>, own: Vec<&'static str>| {
            let app = app.clone();
            let owner_token = owner_token.clone();
            async move {
                let (status, value) = action(
                    &app,
                    &owner_token,
                    "panel.admins.create",
                    json!({
                        "username": username,
                        "password": "scoped-password",
                        "permissions": permissions,
                        "own_permissions": own
                    }),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{value}");
                value["admin"]["admin_id"].as_u64().unwrap()
            }
        };

    let caller = create_admin(
        "admin-caller",
        vec!["panel.admins.read", "panel.admins.write"],
        vec!["subscriptions.write"],
    )
    .await;
    let own_only = create_admin("admin-own-only", vec![], vec!["subscriptions.read"]).await;
    let all_data = create_admin("admin-all-data", vec!["subscriptions.write"], vec![]).await;
    let caller_token = store
        .create_api_key(caller, "caller-client", "", None, None, 1_800_000_000, None)
        .await
        .unwrap()
        .0;

    let (status, listed) = action(&app, &caller_token, "panel.admins.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let ids: Vec<u64> = listed["admins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|admin| admin["admin_id"].as_u64().unwrap())
        .collect();
    assert!(ids.contains(&caller), "{listed}");
    assert!(!ids.contains(&own_only), "{listed}");
    assert!(!ids.contains(&all_data), "{listed}");

    for target in [own_only, all_data] {
        let (status, denied) = action(
            &app,
            &caller_token,
            "panel.admins.password.reset",
            json!({ "admin_id": target, "new_password": "new-password-123" }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
        let (status, denied) = action(
            &app,
            &caller_token,
            "panel.admins.update",
            json!({ "admin_id": target, "disabled": true }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
    }
}

#[sqlx::test(migrations = "./migrations")]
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

    let (status, inherited) = action(
        &app,
        &owner_token,
        "api_keys.update",
        json!({ "key_id": key_id, "permissions_mode": "inherit" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inherited}");
    assert!(inherited["key"]["permissions"].is_null());
    assert_eq!(inherited["key"]["own_permissions"], json!([]));
    let (status, listed) = action(&app, &raw_key, "api_keys.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");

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

#[sqlx::test(migrations = "./migrations")]
async fn listing_subscriptions_includes_names(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    store
        .insert_subscription_named(&sheed::billing::Subscription::new(1), Some("alice"), 1, 10)
        .await
        .unwrap();
    store
        .insert_subscription_named(&sheed::billing::Subscription::new(2), None, 1, 10)
        .await
        .unwrap();

    let page = store
        .list_subscriptions_page(Some("alice"), None, 10)
        .await
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].name.as_deref(), Some("alice"));
}

#[sqlx::test(migrations = "./migrations")]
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

#[sqlx::test(migrations = "./migrations")]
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

#[sqlx::test(migrations = "./migrations")]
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

#[sqlx::test(migrations = "./migrations")]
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

    let node = sheed::id::parse(NODE_ID).unwrap();
    let requests = store
        .latest_assignment_requests(node, &[subscription_id])
        .await
        .unwrap();
    assert_eq!(
        requests.get(&subscription_id).cloned().flatten().as_deref(),
        Some("assign-trace-1")
    );
}

#[sqlx::test(migrations = "./migrations")]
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
            request("POST", "/api/v1/actions/subscriptions.set_devices")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-request-id", "client-attr-1")
                .header("x-sheed-client", "cli")
                .header("x-sheed-client-version", "9.9.9")
                .header("user-agent", "sheed-cli/9.9.9")
                .header("x-forwarded-for", "203.0.113.9, 10.0.0.1")
                .body(Body::from(
                    json!({ "subscription_id": subscription_id, "devices": 1 }).to_string(),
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

#[sqlx::test(migrations = "./migrations")]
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

#[sqlx::test(migrations = "./migrations")]
async fn idempotency_key_replays_success_and_rejects_reuse(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, value) = action(&app, &token, "subscriptions.create", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let subscription_id = value["subscription_id"].as_u64().unwrap();

    let activate = |key: &'static str| {
        let app = app.clone();
        let token = token.clone();
        async move {
            let response = app
                .oneshot(
                    request("POST", "/api/v1/actions/subscriptions.activate_quota")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .header("idempotency-key", key)
                        .body(Body::from(
                            json!({
                                "subscription_id": subscription_id,
                                "gb": 5,
                                "duration_h": 24,
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            (status, body(response).await)
        }
    };

    let (first_status, first) = activate("idem-quota-1").await;
    assert_eq!(first_status, StatusCode::OK);
    assert!(first["quota_id"].as_u64().is_some());

    let (second_status, second) = activate("idem-quota-1").await;
    assert_eq!(second_status, StatusCode::OK);
    assert_eq!(second, first);

    let (_, subscription) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": subscription_id }),
    )
    .await;
    assert_eq!(subscription["summary"]["quotas"], 1);

    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/actions/subscriptions.set_devices")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("idempotency-key", "idem-quota-1")
                .body(Body::from(
                    json!({ "subscription_id": subscription_id, "devices": 1 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);

    // A different admin cannot replay the first admin's response body.
    let (status, other) = action(
        &app,
        &token,
        "panel.admins.create",
        json!({
            "username": "idem-other",
            "password": "idem-other-password",
            "permissions": ["subscriptions.write"],
            "own_permissions": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{other}");
    let other_id = other["admin"]["admin_id"].as_u64().unwrap();
    let other_token = PgStore::from_pool(pool.clone())
        .create_api_key(
            other_id,
            "idem-other-client",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;
    let (status, created) = action(
        &app,
        &other_token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 99, "name": "other-user" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/actions/subscriptions.activate_quota")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {other_token}"))
                .header("idempotency-key", "idem-quota-1")
                .body(Body::from(
                    json!({
                        "subscription_id": 99,
                        "gb": 5,
                        "duration_h": 24,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
}

#[sqlx::test(migrations = "./migrations")]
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
