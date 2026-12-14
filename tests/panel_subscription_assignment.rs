//! Package creation auto-assigns the nodes that serve its inbounds.

mod common;

use common::*;

use axum::http::StatusCode;
use serde_json::json;
use sheed::panel::api::router;

const NODE_ONE: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const NODE_TWO: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
const SERVER_KEY: &str = "c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M=";
const CLIENT_KEY: &str = "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=";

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

    let (status, _) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    for (index, node) in [NODE_ONE, NODE_TWO].into_iter().enumerate() {
        let (status, _) = action(
            &app,
            &token,
            "nodes.provision",
            json!({
                "node_id": node,
                "token": format!("node-secret-{index}"),
                "cert_fingerprint": format!("{index}4").repeat(32)
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = action(
            &app,
            &token,
            "nodes.set_address",
            json!({ "node_id": node, "address": format!("vpn-{index}.test") }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let inbound_one = import_wireguard(&app, &token, "wg-one", NODE_ONE).await;
    let template_one = create_template(&app, &token, "One", &inbound_one).await;
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": template_one }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(assignments(&app, &token).await, vec![NODE_ONE]);

    let inbound_two = import_wireguard(&app, &token, "wg-two", NODE_TWO).await;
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
    assert_eq!(assigned, vec![NODE_ONE]);
}
