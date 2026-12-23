//! Voucher product mapping and token-bearing top-up tests.

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::{Value, json};
use sheed::billing::Quota;
use sheed::muv::{MasterKey, VoucherPayload, created_ts_at, issue};
use sheed::panel::api::router;

fn voucher_token(
    key: &MasterKey,
    provider_id: u16,
    product_id: u16,
    order_id: u32,
    gb: u32,
) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let quota = Quota {
        gb,
        schedule: None,
        duration_h: 720,
        device_limit: 0,
        priority: 0,
        burnable: false,
    };
    let payload = VoucherPayload {
        contract_id: sheed::billing::CONTRACT_ID,
        created_ts: created_ts_at(now).unwrap(),
        expiry_hr: 24,
        provider_id,
        product_id,
        order_id,
        order_opts: quota.encode().unwrap(),
    };
    issue(key, &payload).unwrap()
}

async fn create_group(app: &axum::Router, token: &str, name: &str) -> String {
    let (status, value) = action(
        app,
        token,
        "access_groups.import",
        json!({
            "name": name,
            "description": "",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value["access_group_id"].as_str().unwrap().to_owned()
}

async fn map_product(
    app: &axum::Router,
    token: &str,
    provider_id: u16,
    product_id: u16,
    access_group_id: &str,
) -> Value {
    let (status, value) = action(
        app,
        token,
        "vouchers.products.set",
        json!({
            "provider_id": provider_id,
            "product_id": product_id,
            "access_group_id": access_group_id,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value
}

#[sqlx::test(migrations = "./migrations")]
async fn voucher_products_map_groups_and_topups_use_the_subscription_token(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;
    let key = key();
    let eco = create_group(&app, &token, "Eco").await;
    let pro = create_group(&app, &token, "Pro").await;

    map_product(&app, &token, 0, 1, &eco).await;
    map_product(&app, &token, 0, 2, &pro).await;
    let (status, listed) = action(&app, &token, "vouchers.products.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["products"].as_array().unwrap().len(), 2);

    let (status, denied) = action(
        &app,
        &token,
        "access_groups.delete",
        json!({ "access_group_id": eco }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{denied}");

    let _ = create_empty_subscription(&app, &token, 1).await;
    let (status, assigned) = action(
        &app,
        &token,
        "subscriptions.set_access_group",
        json!({ "subscription_id": 1, "access_group_id": eco }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{assigned}");
    // Simulate a legacy URL token containing `/sub/{package}/{token}`.
    let legacy_token = "legacy-package/legacy-user-token-123456789";
    sqlx::query("UPDATE subscriptions SET subscription_token = $1 WHERE id = 1")
        .bind(legacy_token)
        .execute(&pool)
        .await
        .unwrap();

    let bootstrap = voucher_token(&key, 0, 1, 1, 10);
    let (status, redeemed) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": bootstrap }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{redeemed}");
    assert_eq!(redeemed["outcome"], "bootstrapped");
    assert_eq!(redeemed["access_group_id"], eco);
    assert!(
        redeemed["subscription_url"]
            .as_str()
            .unwrap()
            .contains("/sub/")
    );
    let bootstrapped_id = redeemed["subscription_id"].as_u64().unwrap();
    assert_ne!(
        bootstrapped_id, 1,
        "bootstrap must allocate a new id, not collide with an imported subscription"
    );

    let top_up = voucher_token(&key, 0, 1, 2, 5);
    let (status, preview) = preview(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": top_up, "subscription_token": legacy_token }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["details"]["top_up"], true);
    assert_eq!(preview["details"]["subscription_id"], 1);
    assert_eq!(preview["details"]["access_group_id"], eco);
    assert_eq!(preview["details"]["quota"]["gb"], 5);

    let (status, before) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{before}");
    assert_eq!(before["summary"]["quotas"], 0);

    let (status, topped) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": top_up, "subscription_token": legacy_token }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{topped}");
    assert_eq!(topped["outcome"], "topped_up");
    assert_eq!(topped["subscription_id"], 1);
    assert!(
        topped["subscription_url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/sub/{legacy_token}"))
    );
    assert_eq!(topped["summary"]["quotas"], 1);
    let (status, bootstrapped) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": bootstrapped_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{bootstrapped}");
    assert_eq!(bootstrapped["access_group_id"], eco);
    assert_eq!(bootstrapped["summary"]["quotas"], 1);

    let mismatched = voucher_token(&key, 0, 2, 3, 100);
    let (status, preview_error) = common::preview(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": mismatched, "subscription_token": legacy_token }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{preview_error}");
    let (status, mismatch) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": mismatched, "subscription_token": legacy_token }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{mismatch}");
    let (_, unchanged) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(unchanged["summary"]["quotas"], 1);

    // A Pro voucher can bootstrap its own Pro subscription instead.
    let pro_voucher = voucher_token(&key, 0, 2, 4, 25);
    let (status, pro_redeemed) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": pro_voucher }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pro_redeemed}");
    assert_eq!(pro_redeemed["access_group_id"], pro);

    let unmapped = voucher_token(&key, 0, 99, 5, 1);
    let (status, rejected) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": unmapped }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");

    let (status, deleted) = action(
        &app,
        &token,
        "vouchers.products.delete",
        json!({ "provider_id": 0, "product_id": 2 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["deleted"], true);
}

#[sqlx::test(migrations = "./migrations")]
async fn disabled_access_groups_are_rejected_by_vouchers(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;
    let key = key();
    let group = create_group(&app, &token, "Eco").await;
    map_product(&app, &token, 0, 1, &group).await;

    let (status, _) = action(
        &app,
        &token,
        "access_groups.import",
        json!({
            "access_group_id": group,
            "name": "Eco",
            "description": "",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, mapped) = action(
        &app,
        &token,
        "vouchers.products.set",
        json!({
            "provider_id": 0,
            "product_id": 2,
            "access_group_id": group
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{mapped}");

    let voucher = voucher_token(&key, 0, 1, 11, 10);
    let (status, preview_error) = preview(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": voucher.clone() }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{preview_error}");
    let (status, redeem_error) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": voucher.clone() }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{redeem_error}");

    let (status, _) = action(
        &app,
        &token,
        "access_groups.import",
        json!({
            "access_group_id": group,
            "name": "Eco",
            "description": "",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, redeemed) =
        action(&app, &token, "vouchers.redeem", json!({ "token": voucher })).await;
    assert_eq!(status, StatusCode::OK, "{redeemed}");
    assert_eq!(redeemed["access_group_id"], group);
}
