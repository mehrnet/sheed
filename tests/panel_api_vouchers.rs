//! Voucher product mapping and token-bearing top-up tests.

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::{Value, json};
use sheed::billing::LegacyQuotaV1;
use sheed::muv::{MasterKey, VoucherPayload, created_ts_at, issue};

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
    let quota = LegacyQuotaV1 {
        gb,
        schedule: None,
        duration_h: 720,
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
    let (app, token) = owner_app(&pool).await;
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
    assert_eq!(preview["details"]["quota"]["bytes"], 5368709120u64);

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
    let (app, token) = owner_app(&pool).await;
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

fn product_plan_voucher(
    key: &MasterKey,
    provider_id: u16,
    product_id: u16,
    order_id: u32,
) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = VoucherPayload {
        contract_id: sheed::billing::PRODUCT_PLAN_CONTRACT_ID,
        created_ts: created_ts_at(now).unwrap(),
        expiry_hr: 24,
        provider_id,
        product_id,
        order_id,
        order_opts: [0u8; 16],
    };
    issue(key, &payload).unwrap()
}

#[sqlx::test(migrations = "./migrations")]
async fn product_plan_vouchers_resolve_quota_from_the_catalog(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let key = key();
    let group = create_group(&app, &token, "Plan group").await;
    let (status, mapped) = action(
        &app,
        &token,
        "vouchers.products.set",
        json!({
            "provider_id": 0,
            "product_id": 7,
            "access_group_id": group,
            "quota_bytes": 123_456_789u64,
            "validity_seconds": 3600,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mapped}");
    assert_eq!(mapped["quota_bytes"], 123_456_789u64);
    assert_eq!(mapped["validity_seconds"], 3600);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let voucher = product_plan_voucher(&key, 0, 7, 1);
    let (status, preview) =
        preview(&app, &token, "vouchers.redeem", json!({ "token": voucher })).await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["details"]["quota"]["bytes"], 123_456_789u64);
    let preview_expiry = preview["details"]["quota"]["expires_at"].as_u64().unwrap();
    assert!(preview_expiry >= now + 3600);
    assert!(preview_expiry <= now + 3600 + 30);

    let (status, redeemed) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": product_plan_voucher(&key, 0, 7, 2) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{redeemed}");
    let subscription_id = redeemed["subscription_id"].as_u64().unwrap();
    let (status, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": subscription_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let quota = &detail["snapshot"]["quotas"][0];
    assert_eq!(quota["terms"]["bytes"], 123_456_789u64);
    assert_eq!(quota["remaining_bytes"], 123_456_789u64);
    assert_eq!(quota["used_bytes"], 0);
    let expiry = quota["terms"]["expires_at"].as_u64().unwrap();
    assert!(expiry >= now + 3600);
    assert!(expiry <= now + 3600 + 30);
}

#[sqlx::test(migrations = "./migrations")]
async fn product_plan_supports_unlimited_and_never_expires(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let key = key();
    let group = create_group(&app, &token, "Unlimited group").await;
    let (status, mapped) = action(
        &app,
        &token,
        "vouchers.products.set",
        json!({
            "provider_id": 0,
            "product_id": 8,
            "access_group_id": group,
            "quota_bytes": 0,
            "validity_seconds": 0,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mapped}");
    assert_eq!(mapped["quota_bytes"], 0);
    assert!(mapped["validity_seconds"].is_null());

    let (status, redeemed) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": product_plan_voucher(&key, 0, 8, 3) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{redeemed}");
    let subscription_id = redeemed["subscription_id"].as_u64().unwrap();
    let (status, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": subscription_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let quota = &detail["snapshot"]["quotas"][0];
    assert!(quota["terms"]["bytes"].is_null());
    assert!(quota["remaining_bytes"].is_null());
    assert!(quota["terms"]["expires_at"].is_null());
    assert_eq!(
        detail["summary"]["remaining_bytes"],
        serde_json::Value::Null
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn product_plan_voucher_requires_a_configured_plan(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let key = key();
    let group = create_group(&app, &token, "Legacy-only group").await;
    let (status, mapped) = action(
        &app,
        &token,
        "vouchers.products.set",
        json!({
            "provider_id": 0,
            "product_id": 9,
            "access_group_id": group,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mapped}");
    assert!(mapped["quota_bytes"].is_null());

    let voucher = product_plan_voucher(&key, 0, 9, 4);
    let (status, preview_error) = preview(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": voucher.clone() }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{preview_error}");
    let (status, redeem_error) =
        action(&app, &token, "vouchers.redeem", json!({ "token": voucher })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{redeem_error}");
    assert!(
        redeem_error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("no quota plan")
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn fixed_billing_rejects_voucher_topups_until_switched_back(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let key = key();
    let group = create_group(&app, &token, "Fixed voucher group").await;
    map_product(&app, &token, 0, 1, &group).await;
    let _ = create_empty_subscription_input(
        &app,
        &token,
        json!({ "subscription_id": 1, "billing_mode": "fixed" }),
    )
    .await;
    let (status, assigned) = action(
        &app,
        &token,
        "subscriptions.set_access_group",
        json!({ "subscription_id": 1, "access_group_id": group }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{assigned}");
    let (status, updated) = action(
        &app,
        &token,
        "subscriptions.update_quota",
        json!({ "subscription_id": 1, "bytes": 1000 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");

    let subscription_token: String =
        sqlx::query_scalar("SELECT subscription_token FROM subscriptions WHERE id = 1")
            .fetch_one(&pool)
            .await
            .unwrap()
            .unwrap();
    let top_up = voucher_token(&key, 0, 1, 10, 5);
    let (status, preview_error) = preview(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": top_up, "subscription_token": subscription_token }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{preview_error}");
    let (status, redeem_error) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": top_up, "subscription_token": subscription_token }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{redeem_error}");
    assert!(
        redeem_error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("fixed billing")
    );
    let recorded: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM redemptions WHERE provider_id = 0 AND order_id = 10")
            .fetch_optional(&pool)
            .await
            .unwrap();
    assert!(recorded.is_none());
    let (_, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(detail["summary"]["quotas"], 1);
    assert_eq!(detail["summary"]["remaining_bytes"], 1000);

    let (status, switched) = action(
        &app,
        &token,
        "subscriptions.set_billing_mode",
        json!({ "subscription_id": 1, "billing_mode": "stacked" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{switched}");
    let (status, topped) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": top_up, "subscription_token": subscription_token }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{topped}");
    assert_eq!(topped["outcome"], "topped_up");
    assert_eq!(topped["summary"]["quotas"], 2);
}
