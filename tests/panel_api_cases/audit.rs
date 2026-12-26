use super::*;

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
    let (app, token) = owner_app(&pool).await;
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
    let (app, token) = owner_app(&pool).await;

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
    let (app, token) = owner_app(&pool).await;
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
    let (app, token) = owner_app(&pool).await;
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
    let (app, token) = owner_app(&pool).await;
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
    let (app, token) = owner_app(&pool).await;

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
    let (app, token) = owner_app(&pool).await;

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
    let (app, token) = owner_app(&pool).await;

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

#[sqlx::test(migrations = "./migrations")]
async fn stale_admin_action_idempotency_key_fails_closed_without_double_apply(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let (status, created) = action(&app, &token, "subscriptions.create", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let subscription_id = created["subscription_id"].as_u64().unwrap();

    // Simulate an admin request that committed/failed without completing its
    // idempotency row (e.g. process death after the mutation transaction).
    let store = PgStore::from_pool(pool.clone());
    assert!(matches!(
        store
            .begin_idempotent(
                "stale-admin-action",
                "subscriptions.activate_quota",
                Some("root"),
                Some("request-that-died"),
                1,
            )
            .await
            .unwrap(),
        sheed::store::IdempotencyState::Started
    ));

    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/actions/subscriptions.activate_quota")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("idempotency-key", "stale-admin-action")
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
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let error = body(response).await;
    assert_eq!(error["error"]["code"], "idempotency_expired", "{error}");
    let (_, subscription) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": subscription_id }),
    )
    .await;
    assert_eq!(
        subscription["summary"]["quotas"], 0,
        "stale idempotency key must not re-run the mutation: {subscription}"
    );
}
