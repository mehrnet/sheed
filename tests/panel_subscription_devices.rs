//! Subscription device telemetry and limit tests.

mod common;

use common::*;

use axum::body::Body;
use axum::http::StatusCode;
use serde_json::json;
use tower::ServiceExt;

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

#[sqlx::test(migrations = "./migrations")]
async fn subscription_requests_record_devices_and_enforce_the_limit(pool: sqlx::PgPool) {
    let (app, token) = subscription_app(&pool, &"44".repeat(32), "vpn.test").await;
    let inbound_id = import_inbound_id(&app, &token, standard_wireguard_inbound()).await;
    let outbound_id = import_outbound_id(
        &app,
        &token,
        json!({
            "name": "direct",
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
        1,
    )
    .await;
    set_default_route(&app, &token, 1, &outbound_id).await;
    let base = subscription_path(granted["subscription_url"].as_str().unwrap());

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
    let response = app
        .clone()
        .oneshot(request("GET", &base).body(Body::empty()).unwrap())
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

#[sqlx::test(migrations = "./migrations")]
async fn device_admission_serializes_concurrent_new_devices(pool: sqlx::PgPool) {
    let (app, token) = subscription_app(&pool, &"44".repeat(32), "vpn.test").await;
    let inbound_id = import_inbound_id(&app, &token, standard_wireguard_inbound()).await;
    let outbound_id = import_outbound_id(
        &app,
        &token,
        json!({
            "name": "direct",
            "protocol": "direct",
            "settings": {},
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    let _ = import_and_apply_template(
        &app,
        &token,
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
        1,
    )
    .await;
    set_default_route(&app, &token, 1, &outbound_id).await;

    let store = sheed::store::PgStore::from_pool(pool.clone());
    let device = |hwid: &str| sheed::store::SubscriptionDeviceInput {
        hwid: hwid.into(),
        device_os: "Android".into(),
        ver_os: "15".into(),
        device_model: "Pixel 9".into(),
        user_agent: "test".into(),
    };
    let first = store.admit_subscription_device(1, 1, 0, device("device-a"), 100);
    let second = store.admit_subscription_device(1, 1, 0, device("device-b"), 101);
    let (first, second) = tokio::join!(first, second);
    let admitted = [first.unwrap(), second.unwrap()];
    assert_eq!(admitted.into_iter().filter(|value| *value).count(), 1);
    assert_eq!(
        store
            .count_recent_subscription_devices(1, 0, None)
            .await
            .unwrap(),
        1
    );
}
