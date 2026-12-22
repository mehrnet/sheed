//! Subscription URL format selection tests.

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use common::*;

use axum::body::Body;
use axum::http::{StatusCode, header};
use serde_json::json;
use sheed::panel::api::router;
use tower::ServiceExt;

#[sqlx::test(migrations = "./migrations")]
async fn subscription_url_serves_a_page_and_json(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let _ = create_empty_subscription(&app, &token, 1).await;

    let _ = provision_node(&app, &token, NODE_ID, "44".repeat(32)).await;
    let (status, _) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "vpn.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let inbound = import_inbound(
        &app,
        &token,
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
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let outbound = import_outbound(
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
    let outbound_id = outbound["outbound_id"].as_str().unwrap().to_owned();

    let template = import_template_ok(
        &app,
        &token,
        json!({
            "name": "Test template",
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
    let template_id = template["template_id"].as_str().unwrap().to_owned();
    let access_group_id = template["access_group_id"].as_str().unwrap().to_owned();

    let (status, granted) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": template_id }),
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
                            "public_key": "client-public",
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
        Some("no-cache")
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
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;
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
