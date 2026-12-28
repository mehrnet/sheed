//! Fixed billing mode API tests.

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::json;

#[sqlx::test(migrations = "./migrations")]
async fn fixed_billing_create_update_and_read(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({ "name": "fixed-user", "billing_mode": "fixed" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let id = created["subscription_id"].as_u64().unwrap();
    assert_eq!(created["billing_mode"], "fixed");
    assert!(created["quota_id"].is_null());

    let (status, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["billing_mode"], "fixed");
    assert_eq!(detail["summary"]["billing_mode"], "fixed");
    assert_eq!(detail["summary"]["quotas"], 0);

    let (status, list) = action(&app, &token, "subscriptions.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["subscriptions"][0]["billing_mode"], "fixed");

    let (status, channels) = action(
        &app,
        &token,
        "subscriptions.channels",
        json!({ "subscription_id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{channels}");
    assert_eq!(channels["channels"][0]["billing_mode"], "fixed");

    let expiry = 1_900_000_000u64;
    let (status, updated) = action(
        &app,
        &token,
        "subscriptions.update_quota",
        json!({ "subscription_id": id, "bytes": 1000, "expires_at": expiry }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["quota_id"], 0);
    assert_eq!(updated["billing_mode"], "fixed");
    assert_eq!(updated["summary"]["billing_mode"], "fixed");
    assert_eq!(updated["summary"]["quotas"], 1);
    assert_eq!(updated["summary"]["remaining_bytes"], 1000);

    let (status, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let quota = &detail["snapshot"]["quotas"][0];
    assert_eq!(quota["id"], 0);
    assert_eq!(quota["terms"]["bytes"], 1000);
    assert_eq!(quota["terms"]["expires_at"], expiry);
    assert_eq!(quota["remaining_bytes"], 1000);
    assert_eq!(quota["used_bytes"], 0);

    let (status, unlimited) = action(
        &app,
        &token,
        "subscriptions.update_quota",
        json!({ "subscription_id": id, "bytes": 0 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unlimited}");
    assert_eq!(
        unlimited["summary"]["remaining_bytes"],
        serde_json::Value::Null
    );
    let (status, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert!(detail["snapshot"]["quotas"][0]["terms"]["bytes"].is_null());
    assert_eq!(
        detail["snapshot"]["quotas"][0]["terms"]["expires_at"],
        expiry
    );

    let (status, _) = action(
        &app,
        &token,
        "subscriptions.update_quota",
        json!({ "subscription_id": id, "expires_at": 0 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": id }),
    )
    .await;
    assert!(detail["snapshot"]["quotas"][0]["terms"]["bytes"].is_null());
    assert!(detail["snapshot"]["quotas"][0]["terms"]["expires_at"].is_null());

    let (status, missing_change) = action(
        &app,
        &token,
        "subscriptions.update_quota",
        json!({ "subscription_id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{missing_change}");

    let (status, rejected) = action(
        &app,
        &token,
        "subscriptions.activate_quota",
        json!({ "subscription_id": id, "bytes": 100 }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{rejected}");
    assert!(
        rejected["error"]["message"]
            .as_str()
            .unwrap()
            .contains("fixed billing")
    );

    let _ = create_empty_subscription_input(&app, &token, json!({ "subscription_id": 10 })).await;
    let (status, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": 10 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["billing_mode"], "stacked");
    let (status, wrong_mode) = action(
        &app,
        &token,
        "subscriptions.update_quota",
        json!({ "subscription_id": 10, "bytes": 100 }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{wrong_mode}");
    let (status, switched) = action(
        &app,
        &token,
        "subscriptions.set_billing_mode",
        json!({ "subscription_id": 10, "billing_mode": "fixed" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{switched}");
    assert_eq!(switched["billing_mode"], "fixed");
    let (status, created_quota) = action(
        &app,
        &token,
        "subscriptions.update_quota",
        json!({ "subscription_id": 10, "bytes": 200 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created_quota}");
    assert_eq!(created_quota["quota_id"], 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn fixed_billing_mode_switching_templates_and_burns(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;

    let _ = create_empty_subscription_input(&app, &token, json!({ "subscription_id": 1 })).await;
    let (status, starter) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({ "name": "single-stacked", "bytes": 1000 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{starter}");
    let single_id = starter["subscription_id"].as_u64().unwrap();
    assert_eq!(starter["billing_mode"], "stacked");

    let (status, multi) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({ "name": "multi-stacked", "bytes": 1000 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{multi}");
    let multi_id = multi["subscription_id"].as_u64().unwrap();
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.activate_quota",
        json!({ "subscription_id": multi_id, "bytes": 2000 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, rejected) = action(
        &app,
        &token,
        "subscriptions.set_billing_mode",
        json!({ "subscription_id": multi_id, "billing_mode": "fixed" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{rejected}");
    assert!(
        rejected["error"]["message"]
            .as_str()
            .unwrap()
            .contains("quota #0")
    );

    let (status, fixed_single) = action(
        &app,
        &token,
        "subscriptions.set_billing_mode",
        json!({ "subscription_id": single_id, "billing_mode": "fixed" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fixed_single}");
    assert_eq!(fixed_single["billing_mode"], "fixed");
    let (status, blocked) = action(
        &app,
        &token,
        "subscriptions.activate_quota",
        json!({ "subscription_id": single_id, "bytes": 500 }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{blocked}");
    let (status, stacked_again) = action(
        &app,
        &token,
        "subscriptions.set_billing_mode",
        json!({ "subscription_id": single_id, "billing_mode": "stacked" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{stacked_again}");
    assert_eq!(stacked_again["billing_mode"], "stacked");
    let (status, added) = action(
        &app,
        &token,
        "subscriptions.activate_quota",
        json!({ "subscription_id": single_id, "bytes": 500 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(added["quota_id"], 1);

    let (status, burned_source) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({ "billing_mode": "fixed", "bytes": 100, "burnable": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{burned_source}");
    let burned_id = burned_source["subscription_id"].as_u64().unwrap();
    let (status, burned) = action(
        &app,
        &token,
        "subscriptions.burn_quota",
        json!({ "subscription_id": burned_id, "quota_id": 0 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{burned}");
    let (status, refused) = action(
        &app,
        &token,
        "subscriptions.update_quota",
        json!({ "subscription_id": burned_id, "bytes": 200 }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .contains("burned")
    );

    let template = import_template_ok(
        &app,
        &token,
        json!({
            "name": "Fixed template",
            "quota_bytes": 5000,
            "validity_seconds": 3600,
            "burnable": false,
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true,
        }),
    )
    .await;
    let template_id = template["template_id"].as_str().unwrap().to_owned();

    let (status, templated) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({ "billing_mode": "fixed", "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{templated}");
    assert_eq!(templated["billing_mode"], "fixed");
    assert_eq!(templated["quota_id"], 0);
    let templated_id = templated["subscription_id"].as_u64().unwrap();
    let (status, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": templated_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["summary"]["quotas"], 1);
    assert_eq!(detail["snapshot"]["quotas"][0]["id"], 0);
    assert_eq!(detail["snapshot"]["quotas"][0]["terms"]["bytes"], 5000);
    let (status, stack_rejected) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": templated_id, "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stack_rejected}");
    let (_, unchanged) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": templated_id }),
    )
    .await;
    assert_eq!(unchanged["summary"]["quotas"], 1);

    let _ = create_empty_subscription_input(
        &app,
        &token,
        json!({ "subscription_id": 50, "billing_mode": "fixed" }),
    )
    .await;
    let (status, applied) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 50, "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["quota_id"], 0);

    let (status, batch) = action(
        &app,
        &token,
        "subscriptions.batch_create",
        json!({
            "users": [
                { "name": "batch-fixed", "billing_mode": "fixed" },
                { "name": "batch-stacked" }
            ]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{batch}");
    assert_eq!(batch["subscriptions"][0]["billing_mode"], "fixed");
    assert_eq!(batch["subscriptions"][1]["billing_mode"], "stacked");
    let batch_fixed = batch["subscriptions"][0]["subscription_id"]
        .as_u64()
        .unwrap();
    let batch_stacked = batch["subscriptions"][1]["subscription_id"]
        .as_u64()
        .unwrap();
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.update_quota",
        json!({ "subscription_id": batch_fixed, "bytes": 100 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, batch_rejected) = action(
        &app,
        &token,
        "subscriptions.batch_apply_template",
        json!({
            "subscriptions": [batch_stacked, batch_fixed],
            "template_id": template_id
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{batch_rejected}");
    let (_, stacked_unchanged) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": batch_stacked }),
    )
    .await;
    assert!(stacked_unchanged["access_group_id"].is_null());
    assert_eq!(stacked_unchanged["summary"]["quotas"], 0);

    let (status, invalid_batch) = action(
        &app,
        &token,
        "subscriptions.batch_create",
        json!({ "users": [{ "name": "bad", "billing_mode": "other" }] }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid_batch}");
    let (_, list) = action(&app, &token, "subscriptions.list", json!({ "limit": 1000 })).await;
    assert!(
        list["subscriptions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["name"] != "bad")
    );
}
