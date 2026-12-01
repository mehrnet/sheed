//! Negative-quota reporting tests.

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::json;
use sheed_billing::GB;
use sheed_master::api::router;
use sheed_store::{PgStore, ReportUpdate};

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn subscriptions_get_reports_negative_quota(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.activate_quota",
        json!({ "subscription_id": 1, "gb": 1, "duration_h": 720 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let quota_id = value["quota_id"].as_u64().unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let store = PgStore::from_pool(pool.clone());
    store
        .apply_reports(
            &[ReportUpdate {
                subscription_id: 1,
                bytes: 2 * GB,
            }],
            now + 1,
        )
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
    let quota = value["snapshot"]["quotas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|quota| quota["id"].as_u64() == Some(quota_id))
        .unwrap();
    assert_eq!(quota["overage_bytes"].as_u64(), Some(GB));
    assert_eq!(quota["net_remaining_bytes"].as_i64(), Some(-(GB as i64)));
    assert_eq!(value["summary"]["overage_bytes"].as_u64(), Some(GB));
    assert_eq!(
        value["summary"]["net_remaining_bytes"].as_i64(),
        Some(-(GB as i64))
    );

    let (status, value) = action(&app, &token, "subscriptions.list", json!({ "limit": 10 })).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let listed = value["subscriptions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["subscription_id"].as_u64() == Some(1))
        .unwrap();
    assert_eq!(listed["overage_bytes"].as_u64(), Some(GB));
    assert_eq!(listed["net_remaining_bytes"].as_i64(), Some(-(GB as i64)));
}
