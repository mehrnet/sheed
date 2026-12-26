//! Inbound, outbound, provisioning template, and profile API tests.

mod common;
use common::*;

use axum::body::Body;
use axum::http::{StatusCode, header};
use serde_json::json;
use sheed::panel::api::router;
use tower::ServiceExt;

#[sqlx::test(migrations = "./migrations")]
async fn inbounds_are_imported_assigned_and_deleted(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;

    let _ = create_empty_subscription(&app, &token, 1).await;

    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;

    let value = import_inbound(
        &app,
        &token,
        json!({
            "name": "wg-main",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": "uuKBsUS35DUq8UjvUr3wfI95WuMUOiOw1JojLMG94+I=",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "public_key": "jyQ/ZmS3QfKwCNHdEa6HZzzqZmtX0Io52qkfsGF7fEU=",
                    "allowed_ips": "10.66.0.2/32"
                },
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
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
    assert_eq!(
        value["users"][0]["credentials"]["public_key"],
        "jyQ/ZmS3QfKwCNHdEa6HZzzqZmtX0Io52qkfsGF7fEU="
    );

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

#[sqlx::test(migrations = "./migrations")]
async fn outbounds_packages_and_routes_are_validated(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;

    let _ = create_empty_subscription(&app, &token, 1).await;

    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;

    let value = import_inbound(
        &app,
        &token,
        json!({
            "name": "wg-main",
            "protocol": "wireguard",
            "settings": {"interface": {"private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM=", "address": "10.66.0.1/24"}},
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"public_key": "L/wdBjh++Lt6NDErbGw/aRVQaEUIw85+44iTdaGNb6A=", "allowed_ips": "10.66.0.2/32"}
            }]
        }),
    )
    .await;
    let inbound_id = value["inbound_id"].as_str().unwrap().to_owned();

    let value = import_outbound(
        &app,
        &token,
        json!({
            "name": "direct",
            "protocol": "direct",
            "settings": {},
            "node_ids": [NODE_ID]
        }),
    )
    .await;
    let direct_id = value["outbound_id"].as_str().unwrap().to_owned();

    let value = import_outbound(&app, &token, json!({
            "name": "wg-eu",
            "protocol": "wireguard",
            "settings": {"device": "wg0", "gateway": "10.0.0.1", "interface": {"private_key": "owg2h+4RGRL32vLQv7NkfHpOyQoFmEy966xCAwNqlzU="}},
            "node_ids": [NODE_ID]
        })).await;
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
    assert_eq!(
        value["settings"]["interface"]["private_key"],
        "owg2h+4RGRL32vLQv7NkfHpOyQoFmEy966xCAwNqlzU="
    );

    let value = import_template_ok(
        &app,
        &token,
        json!({
            "name": "tier-a",
            "description": "WG and direct",
            "inbound_ids": [inbound_id],
            "outbound_ids": [direct_id]
        }),
    )
    .await;
    let template_id = value["template_id"].as_str().unwrap().to_owned();
    let access_group_id = value["access_group_id"].as_str().unwrap().to_owned();

    let (status, value) = import_template(
        &app,
        &token,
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
        "subscriptions.apply_template",
        json!({"subscription_id": 1, "template_id": template_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["access_group_id"], access_group_id);
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.access",
        json!({"subscription_id": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert!(value["fwmark"].as_u64().unwrap() >= 1000);
    assert_eq!(value["access_group_id"], access_group_id);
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

    let (status, group) = action(
        &app,
        &token,
        "access_groups.import",
        json!({
            "name": "tunnel access",
            "inbound_ids": [inbound_id],
            "outbound_ids": [tunnel_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let group_id = group["access_group_id"].as_str().unwrap().to_owned();
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.set_access_group",
        json!({
            "subscription_id": 1,
            "access_group_id": group_id,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["access_group_id"], group_id);
    assert_eq!(value["outbound_ids"], json!([tunnel_id]));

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
    assert_eq!(value["access_group_id"], group_id);
}

#[sqlx::test(migrations = "./migrations")]
async fn openvpn_inbounds_are_validated(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;

    let _ = create_empty_subscription(&app, &token, 1).await;

    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;

    let value = import_inbound(
        &app,
        &token,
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

#[sqlx::test(migrations = "./migrations")]
async fn l2tp_inbounds_are_validated(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;

    let _ = create_empty_subscription(&app, &token, 1).await;

    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;

    let value = import_inbound(
        &app,
        &token,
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

#[sqlx::test(migrations = "./migrations")]
async fn l2tp_ipsec_and_ikev2_inbounds_are_validated(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;

    let _ = create_empty_subscription(&app, &token, 1).await;

    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;

    let _ = import_inbound(
        &app,
        &token,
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

    let _ = import_inbound(
        &app,
        &token,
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

#[sqlx::test(migrations = "./migrations")]
async fn live_metrics_endpoint_returns_node_snapshot(pool: sqlx::PgPool) {
    let token = seed_owner(&pool).await;
    let state = state(pool);
    state.live.publish(
        sheed::control::NodeMetrics {
            node_id: sheed::id::Id::from(7u128),
            epoch: 1,
            boot_id: "boot-1".into(),
            seq: 1,
            sampled_at: 1_800_000_000,
            health: sheed::control::NodeHealth {
                load1_centi: 10,
                mem_used_bytes: 20,
                mem_total_bytes: 30,
                process_rss_bytes: 40,
                uptime_secs: 50,
            },
            cores: vec![],
            routes: vec![sheed::control::RouteMetrics {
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

#[sqlx::test(migrations = "./migrations")]
async fn inbound_and_outbound_imports_validate_nodes_and_users(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let _ = create_empty_subscription(&app, &token, 1).await;
    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;

    let settings = json!({
        "interface": {
            "private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM=",
            "address": "10.66.0.1/24"
        }
    });
    let (status, missing_node) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "wg-missing-node",
            "protocol": "wireguard",
            "settings": &settings,
            "node_ids": [MISSING_NODE_ID],
            "users": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{missing_node}");

    let user = json!({
        "subscription_id": 1,
        "credentials": {
            "public_key": "jyQ/ZmS3QfKwCNHdEa6HZzzqZmtX0Io52qkfsGF7fEU=",
            "allowed_ips": "10.66.0.2/32"
        },
        "enabled": true
    });
    let (status, duplicate) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "wg-duplicate-user",
            "protocol": "wireguard",
            "settings": &settings,
            "node_ids": [NODE_ID],
            "users": [user.clone(), user]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{duplicate}");

    let (status, unknown_user) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "wg-unknown-user",
            "protocol": "wireguard",
            "settings": &settings,
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 999,
                "credentials": {
                    "public_key": "8igCEWThU0iZN8FZjIuBQ/K6sXSWAAnChEz1DBcDtJM=",
                    "allowed_ips": "10.66.0.3/32"
                }
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{unknown_user}");

    let (status, missing_outbound_node) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "direct-missing-node",
            "protocol": "direct",
            "settings": {},
            "node_ids": [MISSING_NODE_ID]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{missing_outbound_node}");
}

#[sqlx::test(migrations = "./migrations")]
async fn templates_issue_and_serve_a_subscription_url(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({ "name": "grantee" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let subscription_id = created["subscription_id"].as_u64().unwrap();

    let (template, granted) = import_and_apply_template(
        &app,
        &token,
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
        subscription_id,
    )
    .await;
    assert_eq!(granted["access_group_id"], template["access_group_id"]);
    assert!(granted["quota_id"].is_u64());
    let url = granted["subscription_url"].as_str().unwrap().to_owned();
    assert!(url.contains("/sub/"), "{url}");

    let path = subscription_path(&url);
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
    let served = body(response).await;
    assert_eq!(served["subscription_id"], subscription_id);
    assert_eq!(served["access_group_name"], "VIP");
    assert!(served.get("packages").is_none());

    let (status, rotated) = action(
        &app,
        &token,
        "subscriptions.rotate_token",
        json!({ "subscription_id": subscription_id }),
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
        .oneshot(
            request("GET", &format!("{rotated_path}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = app
        .clone()
        .oneshot(request("GET", &path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let tampered = format!("{rotated_path}wrong");
    let response = app
        .oneshot(request("GET", &tampered).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "./migrations")]
async fn granting_a_template_provisions_inbound_credentials(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;

    let _ = create_empty_subscription(&app, &token, 1).await;

    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;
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
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let granted = import_and_apply_free_access(&app, &token, "WG access", &inbound_id, 1).await;
    let detail = inbound_detail(&app, &token, &inbound_id).await;
    let users = detail["users"].as_array().unwrap();
    assert_eq!(users.len(), 1, "{detail}");
    assert_eq!(users[0]["subscription_id"], 1);
    assert_eq!(users[0]["credentials"]["allowed_ips"], "10.77.0.2/32");
    assert!(users[0]["credentials"]["private_key"].as_str().is_some());

    let url = granted["subscription_url"].as_str().unwrap();
    let config = fetch_profile_body(
        &app,
        url,
        "wireguard",
        "application/x-wireguard-profile",
        ".conf",
    )
    .await;
    assert!(config.contains("Address = 10.77.0.2/32"), "{config}");
    assert!(config.contains("Endpoint = vpn.test:51820"), "{config}");
    assert!(config.contains("PrivateKey = "), "{config}");

    let decoded = decode_base64_subscription(&app, url).await;
    assert!(decoded.starts_with("wireguard://"), "{decoded}");
    assert!(decoded.contains("@vpn.test:51820?"), "{decoded}");
    assert!(decoded.contains("address=10.77.0.2%2F32"), "{decoded}");
    assert!(decoded.contains("&mtu=1280"), "{decoded}");
    assert!(decoded.contains("#"), "{decoded}");

    let (status, empty_group) = action(
        &app,
        &token,
        "access_groups.import",
        json!({
            "name": "empty access",
            "inbound_ids": [],
            "outbound_ids": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{empty_group}");
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.set_access_group",
        json!({
            "subscription_id": 1,
            "access_group_id": empty_group["access_group_id"],
        }),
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

#[sqlx::test(migrations = "./migrations")]
async fn assignment_actions_reject_revoked_and_missing_nodes(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let _ = create_empty_subscription(&app, &token, 1).await;
    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;
    let (status, _) = action(
        &app,
        &token,
        "nodes.revoke",
        json!({ "node_id": NODE_ID, "revoked": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.assign",
        json!({ "subscription_id": 1, "node_id": NODE_ID }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.batch_assign",
        json!({ "subscriptions": [1], "node_id": NODE_ID }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.set_assignments",
        json!({ "subscription_id": 1, "node_ids": [NODE_ID] }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.assign",
        json!({ "subscription_id": 1, "node_id": MISSING_NODE_ID }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.batch_assign",
        json!({ "subscriptions": [1], "node_id": MISSING_NODE_ID }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.set_assignments",
        json!({ "subscription_id": 1, "node_ids": [MISSING_NODE_ID] }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
}

#[sqlx::test(migrations = "./migrations")]
async fn assignments_reject_nodes_whose_capabilities_lack_the_protocol(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let _ = create_empty_subscription(&app, &token, 1).await;
    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;
    let _ = provision_node(&app, &token, SECOND_NODE_ID, "22".repeat(32)).await;

    let store = sheed::store::PgStore::from_pool(pool.clone());
    let reported = sheed::control::NodeCapabilities {
        protocol_version: sheed::control::PROTOCOL_VERSION,
        os: "linux".into(),
        arch: "x86_64".into(),
        kernel_release: "6.8".into(),
        features: Vec::new(),
        cores: vec![sheed::control::CoreCapability {
            core: "wireguard".into(),
            available: false,
            version: None,
        }],
    };
    store
        .record_node_capabilities(sheed::id::parse(NODE_ID).unwrap(), &reported, 1)
        .await
        .unwrap();

    let wireguard = json!({
        "name": "wg-main",
        "protocol": "wireguard",
        "settings": {
            "interface": {
                "private_key": "uuKBsUS35DUq8UjvUr3wfI95WuMUOiOw1JojLMG94+I=",
                "address": "10.66.0.1/24",
                "listen_port": 51820
            }
        },
        "node_ids": [NODE_ID],
        "users": [{
            "subscription_id": 1,
            "credentials": {
                "public_key": "jyQ/ZmS3QfKwCNHdEa6HZzzqZmtX0Io52qkfsGF7fEU=",
                "allowed_ips": "10.66.0.2/32"
            },
            "enabled": true
        }],
        "enabled": true
    });
    let (status, error) = action(&app, &token, "inbounds.import", wireguard.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("does not support")),
        "{error}"
    );

    let mut supported = wireguard.clone();
    supported["node_ids"] = json!([SECOND_NODE_ID]);
    let value = import_inbound(&app, &token, supported).await;
    let inbound_id = value["inbound_id"].as_str().unwrap().to_owned();
    let (status, error) = action(
        &app,
        &token,
        "inbounds.assign",
        json!({ "inbound_id": inbound_id, "node_ids": [NODE_ID] }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");

    let (status, error) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "wg-egress",
            "protocol": "wireguard",
            "settings": {
                "device": "wg0",
                "private_key": "uuKBsUS35DUq8UjvUr3wfI95WuMUOiOw1JojLMG94+I=",
                "address": "10.30.0.2/32"
            },
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
}
