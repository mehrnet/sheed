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
    let (app, token) = owner_app(&pool).await;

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
    let (app, token) = owner_app(&pool).await;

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
    let (app, token) = owner_app(&pool).await;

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
    assert!(
        response
            .headers()
            .get(header::STRICT_TRANSPORT_SECURITY)
            .is_none()
    );

    // Malformed usernames fail validation before consuming limiter attempts
    // or writing journal entries.
    let response = app
        .clone()
        .oneshot(
            request("GET", "/api/v1/manifest")
                .header("x-forwarded-proto", "https")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        response
            .headers()
            .get(header::STRICT_TRANSPORT_SECURITY)
            .is_none(),
        "forwarded proto is ignored without trusted-proxy configuration"
    );
    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username":"ab\n","password":"wrong password"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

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
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
        assert!(
            response
                .headers()
                .get(header::STRICT_TRANSPORT_SECURITY)
                .is_none()
        );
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
    let (app, token) = owner_app(&pool).await;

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
    let (app, token) = owner_app(&pool).await;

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
    let (app, token) = owner_app(&pool).await;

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

#[path = "panel_api_cases/access.rs"]
mod access;
#[path = "panel_api_cases/audit.rs"]
mod audit;
#[path = "panel_api_cases/subscriptions.rs"]
mod subscriptions;
