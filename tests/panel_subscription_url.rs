//! Subscription URL format selection tests.

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use common::*;

use axum::body::Body;
use axum::http::{StatusCode, header};
use serde_json::json;
use sheed::panel::api::router;
use sheed::url_util::PublicUrl;
use tower::ServiceExt;

#[sqlx::test(migrations = "./migrations")]
async fn subscription_url_serves_a_page_and_json(pool: sqlx::PgPool) {
    let (app, token) = subscription_app(&pool, &"44".repeat(32), "vpn.test").await;
    let inbound_id = import_inbound_id(&app, &token, standard_wireguard_inbound()).await;
    let outbound_id = import_outbound_id(
        &app,
        &token,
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
    let (template, granted) = import_and_apply_template(
        &app,
        &token,
        json!({
            "name": "Test template",
            "description": "A test",
            "quota_bytes": 10737418240u64,
            "validity_seconds": 2592000,
            "burnable": true,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
        1,
    )
    .await;
    let access_group_id = template["access_group_id"].as_str().unwrap().to_owned();
    set_default_route(&app, &token, 1, &outbound_id).await;
    let base = subscription_path(granted["subscription_url"].as_str().unwrap());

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
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        response
            .headers()
            .get(header::VARY)
            .and_then(|value| value.to_str().ok()),
        Some("Accept, User-Agent")
    );
    let view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(view["subscription_id"], 1);
    assert!(view.get("quota").is_none());
    assert!(view.get("packages").is_none());
    assert_eq!(view["access_group_name"], "Test template");
    assert_eq!(view["total_bytes"].as_u64(), Some(10 * 1_073_741_824));
    assert_eq!(view["remaining_bytes"].as_u64(), Some(10 * 1_073_741_824));
    assert_eq!(view["used_bytes"].as_u64(), Some(0));
    assert_eq!(view["active"], true);
    assert!(view["expires_at"].as_u64().unwrap() > 0);
    assert_eq!(view["quotas"].as_array().unwrap().len(), 1);
    assert_eq!(
        view["quotas"][0]["remaining_bytes"].as_u64(),
        Some(10 * 1_073_741_824)
    );
    assert_eq!(view["quotas"][0]["active"], true);
    assert!(
        view["subscription_url"]
            .as_str()
            .unwrap()
            .starts_with("/sub/")
    );
    assert_eq!(view["profiles"][0]["display_name"], "Germany · Frankfurt");
    assert_eq!(view["profiles"][0]["country"], "DE");
    assert_eq!(view["profiles"][0]["country_name"], "Germany");
    assert_eq!(view["profiles"][0]["endpoints"][0]["address"], "vpn.test");
    assert_eq!(
        view["profiles"][0]["endpoints"][0]["options"][0]["protocol"],
        "wireguard"
    );
    assert!(
        view["profiles"][0]["endpoints"][0]["options"][0]["url"]
            .as_str()
            .unwrap()
            .contains("format=wireguard")
    );

    let fetch_json = || {
        let app = app.clone();
        let base = base.clone();
        async move {
            let response = app
                .oneshot(
                    request("GET", &format!("{base}?format=json"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let value: serde_json::Value =
                serde_json::from_str(&body_text(response).await).unwrap();
            value
        }
    };
    let fetch_wireguard_status = || {
        let app = app.clone();
        let base = base.clone();
        async move {
            app.oneshot(
                request("GET", &format!("{base}?format=wireguard"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };
    let set_group_enabled = |enabled: bool| {
        let app = app.clone();
        let token = token.clone();
        let access_group_id = access_group_id.clone();
        let inbound_id = inbound_id.clone();
        let outbound_id = outbound_id.clone();
        async move {
            action(
                &app,
                &token,
                "access_groups.import",
                json!({
                    "access_group_id": access_group_id,
                    "name": "Test template",
                    "description": "A test",
                    "inbound_ids": [inbound_id],
                    "outbound_ids": [outbound_id],
                    "enabled": enabled
                }),
            )
            .await
        }
    };

    let (status, _) = set_group_enabled(false).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        fetch_json().await["profiles"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(fetch_wireguard_status().await, StatusCode::NOT_FOUND);
    let (status, _) = set_group_enabled(true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetch_json().await["profiles"].as_array().unwrap().len(), 1);

    let (status, _) = action(
        &app,
        &token,
        "outbounds.set_enabled",
        json!({ "outbound_id": outbound_id, "enabled": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        fetch_json().await["profiles"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(fetch_wireguard_status().await, StatusCode::NOT_FOUND);
    let (status, _) = action(
        &app,
        &token,
        "outbounds.set_enabled",
        json!({ "outbound_id": outbound_id, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetch_json().await["profiles"].as_array().unwrap().len(), 1);

    let (status, _) = action(
        &app,
        &token,
        "nodes.revoke",
        json!({ "node_id": NODE_ID, "revoked": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        fetch_json().await["profiles"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(fetch_wireguard_status().await, StatusCode::NOT_FOUND);
    let (status, _) = action(
        &app,
        &token,
        "nodes.revoke",
        json!({ "node_id": NODE_ID, "revoked": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetch_json().await["profiles"].as_array().unwrap().len(), 1);

    let set_user_enabled = |enabled: bool| {
        let app = app.clone();
        let token = token.clone();
        let inbound_id = inbound_id.clone();
        async move {
            import_inbound(
                &app,
                &token,
                json!({
                    "inbound_id": inbound_id,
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
                            "public_key": "gWhOGhX2MA7Lryn2UzEQvh6bqOL+KyD9gGG80JhkcnU=",
                            "private_key": "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=",
                            "allowed_ips": "10.66.0.2/32"
                        },
                        "enabled": enabled
                    }],
                    "enabled": true
                }),
            )
            .await
        }
    };
    let _ = set_user_enabled(false).await;
    assert!(
        fetch_json().await["profiles"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(fetch_wireguard_status().await, StatusCode::NOT_FOUND);
    let _ = set_user_enabled(true).await;
    assert_eq!(fetch_json().await["profiles"].as_array().unwrap().len(), 1);

    // A direct activate_quota top-up stacks on the subscription quota list and
    // unblocks the exhausted subscription.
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
            "bytes": 107374182400u64,
            "priority": 10,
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
    let card = &topped;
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
        Some("no-store")
    );
    let html = body_text(response).await;
    assert!(html.contains("<div id=\"root\">"), "{html}");
    assert!(html.contains("/app.js"), "{html}");

    // No User-Agent and no explicit format falls back to the complete link
    // list when nothing needs an Xray-only config.
    let response = app
        .clone()
        .oneshot(request("GET", &base).body(Body::empty()).unwrap())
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
    let payload = body_text(response).await;
    let links = String::from_utf8(BASE64.decode(payload.trim()).unwrap()).unwrap();
    assert!(links.starts_with("wireguard://"), "{links}");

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

#[sqlx::test(migrations = "./migrations")]
async fn opaque_subscription_tokens_allow_url_safe_aliases(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let _ = create_empty_subscription(&app, &token, 1).await;
    let alias = "legacy-plan/user?token=1%2Ftwo&x=3";
    sqlx::query("UPDATE subscriptions SET subscription_token = $1 WHERE id = 1")
        .bind(alias)
        .execute(&pool)
        .await
        .unwrap();

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let expected_path = sheed::subscription_token::path(alias);
    assert!(
        value["subscription_url"]
            .as_str()
            .unwrap()
            .ends_with(&expected_path),
        "{value}"
    );

    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{expected_path}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(view["subscription_id"], 1);
    assert_eq!(view["subscription_url"], expected_path);

    let raw = app
        .clone()
        .oneshot(
            request("GET", "/sub/legacy-plan/user?token=1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(raw.status(), StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "./migrations")]
async fn subscription_query_params_and_backslash_tokens_fail_cleanly(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let _ = create_empty_subscription(&app, &token, 1).await;
    sqlx::query("UPDATE subscriptions SET subscription_token = 'a\\b' WHERE id = 1")
        .execute(&pool)
        .await
        .unwrap();

    // A backslash token is rejected even when percent-decoded by the path route.
    let response = app
        .clone()
        .oneshot(
            request("GET", "/sub/a%5Cb?format=json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    sqlx::query("UPDATE subscriptions SET subscription_token = 'valid-token' WHERE id = 1")
        .execute(&pool)
        .await
        .unwrap();
    for query in ["format=", "inbound=&format=json", "node=%20&format=json"] {
        let response = app
            .clone()
            .oneshot(
                request("GET", &format!("/sub/valid-token?{query}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn subscription_page_and_admin_modal_expose_honest_observations(pool: sqlx::PgPool) {
    let (app, token) = subscription_app(&pool, &"55".repeat(32), "vpn.test").await;
    let inbound_id = import_inbound_id(&app, &token, standard_wireguard_inbound()).await;
    let outbound_id = import_outbound_id(
        &app,
        &token,
        json!({
            "name": "lab-direct",
            "protocol": "direct",
            "settings": {},
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    let (_, granted) = import_and_apply_template(
        &app,
        &token,
        json!({
            "name": "Evidence template",
            "description": "",
            "quota_bytes": 10737418240u64,
            "validity_seconds": 2592000,
            "burnable": false,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
        1,
    )
    .await;
    set_default_route(&app, &token, 1, &outbound_id).await;
    let base = subscription_path(granted["subscription_url"].as_str().unwrap());

    let store = sheed::store::PgStore::from_pool(pool.clone());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    store
        .apply_reports(
            &[sheed::store::ReportUpdate {
                subscription_id: 1,
                bytes: 1024,
            }],
            now + 1,
        )
        .await
        .unwrap();
    let batch = sheed::control::AccessObservationBatch {
        node_id: sheed::id::parse(NODE_ID).unwrap(),
        batch_id: 1,
        rows: vec![sheed::control::AccessObservationRow {
            subscription_id: 1,
            protocol: "wireguard".into(),
            ip: sheed::control::CompactIp::from_ip("2001:db8::44".parse().unwrap()),
            started_at: now.saturating_sub(10),
            ended_at: now,
            bytes: 777,
        }],
    };
    let input = sheed::store::NodeIngestInput {
        node_id: NODE_ID.to_owned(),
        boot_id: String::new(),
        first_seq: 0,
        last_seq: 0,
        kind: "observations".into(),
        payload: serde_json::to_vec(&batch).unwrap(),
        records: batch.rows.len(),
        received_at: now + 1,
    };
    store.enqueue_node_ingest(input, 10).await.unwrap();
    store.process_node_ingest(10, now + 2).await.unwrap();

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
    let observations = &view["observations"];
    assert_eq!(observations["retention_days"], 30);
    let usage = observations["quota_usage_windows"].as_array().unwrap();
    assert_eq!(usage.len(), 1);
    assert_eq!(usage[0]["bytes"], 1024);
    assert!(usage[0]["started_at"].is_u64());
    assert!(usage[0]["ended_at"].is_u64());
    let ips = observations["ip_access_windows"].as_array().unwrap();
    assert_eq!(ips.len(), 1);
    assert_eq!(ips[0]["protocol"], "wireguard");
    assert_eq!(ips[0]["ip"], "2001:db8::44");
    assert_eq!(ips[0]["version"], 6);
    assert_eq!(ips[0]["bytes"], 777);
    assert!(ips[0].get("node_id").is_none());

    let (status, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(
        detail["observations"]["quota_usage_windows"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        detail["observations"]["ip_access_windows"][0]["ip"],
        "2001:db8::44"
    );
    assert_eq!(
        detail["observations"]["ip_access_windows"][0]["node_id"],
        NODE_ID
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn panel_and_subscription_base_paths_are_independent(pool: sqlx::PgPool) {
    let owner_token = seed_owner(&pool).await;

    // A custom panel public_url path must not prefix subscription URLs, and a
    // custom subscription base path is served directly.
    let api = state(pool.clone())
        .with_public_url(Some(
            PublicUrl::parse("https://panel.example/panel/").unwrap(),
        ))
        .with_subscription_base_path("links/")
        .unwrap();
    let app = router(api);
    let _ = create_empty_subscription(&app, &owner_token, 1).await;
    let (status, rotated) = action(
        &app,
        &owner_token,
        "subscriptions.rotate_token",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let url = rotated["subscription_url"].as_str().unwrap();
    assert!(url.starts_with("https://panel.example/links/"), "{url}");
    assert!(!url.contains("/panel/links"), "{url}");
    let path = url.strip_prefix("https://panel.example").unwrap();
    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{path}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(view["subscription_url"], path);

    // The default sub base path stays at the origin even when the panel has a
    // base path.
    let default_api = state(pool.clone()).with_public_url(Some(
        PublicUrl::parse("https://panel.example/panel").unwrap(),
    ));
    let default_app = router(default_api);
    let _ = create_empty_subscription(&default_app, &owner_token, 2).await;
    let (status, rotated) = action(
        &default_app,
        &owner_token,
        "subscriptions.rotate_token",
        json!({ "subscription_id": 2 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let url = rotated["subscription_url"].as_str().unwrap();
    assert!(url.starts_with("https://panel.example/sub/"), "{url}");
    assert!(!url.contains("/panel/sub"), "{url}");

    // The legacy /sub path remains an alias when a custom base path is set.
    let legacy_path = format!("/sub/{}?format=json", path.strip_prefix("/links/").unwrap());
    let response = app
        .clone()
        .oneshot(
            request("GET", legacy_path.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}
