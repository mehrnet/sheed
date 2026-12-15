//! Package creation auto-assigns the nodes that serve its inbounds.

mod common;

use common::*;

use axum::http::StatusCode;
use serde_json::json;
use sheed::panel::api::router;

async fn import_wireguard(app: &axum::Router, token: &str, name: &str, node: &str) -> String {
    let (status, inbound) = action(
        app,
        token,
        "inbounds.import",
        json!({
            "name": name,
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": SERVER_KEY,
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            },
            "node_ids": [node],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "public_key": "client-public",
                    "private_key": CLIENT_KEY,
                    "allowed_ips": "10.66.0.2/32"
                },
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inbound}");
    inbound["inbound_id"].as_str().unwrap().to_owned()
}

async fn create_template(app: &axum::Router, token: &str, name: &str, inbound: &str) -> String {
    let (status, package) = common::import_template(
        app,
        token,
        json!({
            "name": name,
            "description": "",
            "quota_gb": 10,
            "duration_h": 720,
            "device_limit": 0,
            "burnable": false,
            "inbound_ids": [inbound],
            "outbound_ids": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{package}");
    package["template_id"].as_str().unwrap().to_owned()
}

async fn assignments(app: &axum::Router, token: &str) -> Vec<String> {
    let (status, value) = action(
        app,
        token,
        "subscriptions.get",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| node.as_str().unwrap().to_owned())
        .collect()
}

#[sqlx::test(migrations = "./migrations")]
async fn template_application_auto_assigns_serving_nodes_and_enforces_one_group(
    pool: sqlx::PgPool,
) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let _ = create_empty_subscription(&app, &token, 1).await;

    for (index, node) in [NODE_ID, SECOND_NODE_ID].into_iter().enumerate() {
        let _ = provision_node_with(
            &app,
            &token,
            node,
            format!("node-secret-{index}"),
            format!("{index}4").repeat(32),
        )
        .await;
        let (status, _) = action(
            &app,
            &token,
            "nodes.set_address",
            json!({ "node_id": node, "address": format!("vpn-{index}.test") }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let inbound_one = import_wireguard(&app, &token, "wg-one", NODE_ID).await;
    let template_one = create_template(&app, &token, "One", &inbound_one).await;
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": template_one }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(assignments(&app, &token).await, vec![NODE_ID]);

    let inbound_two = import_wireguard(&app, &token, "wg-two", SECOND_NODE_ID).await;
    let template_two = create_template(&app, &token, "Two", &inbound_two).await;
    let (status, rejected) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": template_two }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{rejected}");

    let assigned = assignments(&app, &token).await;
    assert_eq!(assigned, vec![NODE_ID]);
}
