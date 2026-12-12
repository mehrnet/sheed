//! Subscription device telemetry and limit tests.

mod common;

use common::*;

use axum::body::Body;
use axum::http::StatusCode;
use serde_json::json;
use sheed_master::api::router;
use tower::ServiceExt;

const NODE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const SERVER_KEY: &str = "c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M=";
const CLIENT_KEY: &str = "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=";

fn device_request(path: &str, hwid: &str) -> axum::http::Request<Body> {
    request("GET", path)
        .header("x-hwid", hwid)
        .header("x-device-os", "Android")
        .header("x-ver-os", "15")
        .header("x-device-model", "Pixel 9")
        .header("user-agent", "Bamdad/1.9.3 (Android)")
        .body(Body::empty())
        .unwrap()
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn subscription_requests_record_devices_and_enforce_the_limit(pool: sqlx::PgPool) {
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
                    "private_key": SERVER_KEY,
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            },
            "node_ids": [NODE_ID],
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
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, outbound) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "direct",
            "protocol": "direct",
            "settings": {},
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
            "name": "One device",
            "description": "",
            "quota_gb": 10,
            "duration_h": 720,
            "device_limit": 1,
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
        .clone()
        .oneshot(device_request(&base, "device-1"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.devices",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let devices = value["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["hwid"], "device-1");
    assert_eq!(devices[0]["device_os"], "Android");
    assert_eq!(devices[0]["ver_os"], "15");
    assert_eq!(devices[0]["device_model"], "Pixel 9");
    assert_eq!(devices[0]["user_agent"], "Bamdad/1.9.3 (Android)");

    // A repeated request updates the existing row instead of adding another.
    let response = app
        .clone()
        .oneshot(device_request(&base, "device-1"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.devices",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["devices"].as_array().unwrap().len(), 1);

    let (status, _) = action(
        &app,
        &token,
        "subscription.settings.update",
        json!({ "settings": { "enforce_device_limit": true } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let response = app
        .clone()
        .oneshot(device_request(&base, "device-2"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.devices",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["devices"].as_array().unwrap().len(), 1);

    let (status, _) = action(
        &app,
        &token,
        "subscription.settings.update",
        json!({ "settings": { "enforce_device_limit": false } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response = app
        .clone()
        .oneshot(device_request(&base, "device-2"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.devices",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["devices"].as_array().unwrap().len(), 2);
    assert!(
        value["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|device| device["hwid"] == "device-2")
    );
}
