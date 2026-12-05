//! Atomic batch subscription action tests.

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::{Value, json};
use sheed_master::api::router;
use sheed_store::PgStore;

const NODE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

struct Fixture {
    template_id: String,
    inbound_id: String,
}

async fn fixture(app: &axum::Router, token: &str) -> Fixture {
    let (status, value) = action(
        app,
        token,
        "nodes.provision",
        json!({
            "node_id": NODE_ID,
            "token": "node-secret",
            "cert_fingerprint": "11".repeat(32),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

    let (status, outbound) = action(
        app,
        token,
        "outbounds.import",
        json!({
            "name": "batch-direct",
            "protocol": "direct",
            "settings": {
                "display_name": "Germany",
                "country": "DE",
                "country_name": "Germany"
            },
            "node_ids": [NODE_ID],
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{outbound}");
    let outbound_id = outbound["outbound_id"].as_str().unwrap().to_owned();

    let (status, inbound) = action(
        app,
        token,
        "inbounds.import",
        json!({
            "name": "batch-ss",
            "protocol": "shadowsocks",
            "settings": {
                "method": "2022-blake3-aes-128-gcm",
                "port": 8388,
                "listen": "0.0.0.0",
                "mtu": 1400
            },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inbound}");
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, template) = action(
        app,
        token,
        "user_templates.import",
        json!({
            "name": "Batch package",
            "description": "batch test",
            "quota_gb": 10,
            "duration_h": 24,
            "device_limit": 2,
            "burnable": false,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id],
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    Fixture {
        template_id: template["template_id"].as_str().unwrap().to_owned(),
        inbound_id,
    }
}

fn ids(value: &Value) -> Vec<u64> {
    value["subscriptions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["subscription_id"].as_u64().unwrap())
        .collect()
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn batch_create_add_revoke_delete_and_atomicity(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let fixture = fixture(&app, &token).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.batch_create",
        json!({
            "users": [
                {"name": "bulk-a", "balance_centi": 100},
                {"name": "bulk-b", "balance_centi": 0},
                {"name": "bulk-c"}
            ]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["created"], 3);
    let subscription_ids = ids(&created);
    assert_eq!(subscription_ids.len(), 3);
    for id in &subscription_ids {
        assert_eq!(
            store.subscription_manager(*id).await.unwrap(),
            Some(Some(1))
        );
    }

    let (status, added) = action(
        &app,
        &token,
        "subscriptions.batch_add_package",
        json!({
            "subscriptions": subscription_ids,
            "template_id": fixture.template_id,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(added["applied"], 3);
    let packages = added["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 3);
    for package in packages {
        assert!(
            package["subscription_url"]
                .as_str()
                .unwrap()
                .contains("/sub/")
        );
    }
    assert_eq!(
        store
            .inbound_user_credentials(&fixture.inbound_id)
            .await
            .unwrap()
            .len(),
        3
    );
    for id in &subscription_ids {
        let (status, access) = action(
            &app,
            &token,
            "subscriptions.access",
            json!({"subscription_id": id}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{access}");
        assert_eq!(access["packages"].as_array().unwrap().len(), 1);
        assert_eq!(access["inbound_ids"], json!([fixture.inbound_id]));
    }

    let (status, assigned) = action(
        &app,
        &token,
        "subscriptions.batch_assign",
        json!({"subscriptions": subscription_ids, "node_id": NODE_ID}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{assigned}");
    let node_id = sheed_id::parse(NODE_ID).unwrap();
    assert_eq!(
        store.assignments_for(node_id).await.unwrap().len(),
        subscription_ids.len()
    );

    let (status, revoked) = action(
        &app,
        &token,
        "subscriptions.batch_revoke_package",
        json!({
            "subscriptions": [subscription_ids[0], subscription_ids[1]],
            "template_id": fixture.template_id,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["revoked"], 2);
    for package in revoked["packages"].as_array().unwrap() {
        let id = package["package_id"].as_str().unwrap();
        assert!(store.package(id).await.unwrap().unwrap().revoked);
    }
    assert_eq!(
        store
            .inbound_user_credentials(&fixture.inbound_id)
            .await
            .unwrap()
            .len(),
        1
    );

    let (status, deleted) = action(
        &app,
        &token,
        "subscriptions.batch_delete",
        json!({"subscriptions": [subscription_ids[0], subscription_ids[1]]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["deleted"], 2);
    assert_eq!(
        store.assignments_for(node_id).await.unwrap(),
        vec![subscription_ids[2]]
    );
    for id in &subscription_ids[..2] {
        let (status, _) = action(
            &app,
            &token,
            "subscriptions.get",
            json!({"subscription_id": id}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({"subscription_id": subscription_ids[2]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, before) = action(&app, &token, "subscriptions.list", json!({})).await;
    let before_total = before["total"].as_u64().unwrap();
    let (status, rejected) = action(
        &app,
        &token,
        "subscriptions.batch_create",
        json!({"users": [{"name": "ok"}, {"name": 7}]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    let (_, after) = action(&app, &token, "subscriptions.list", json!({})).await;
    assert_eq!(after["total"].as_u64().unwrap(), before_total);

    let (status, missing) = action(
        &app,
        &token,
        "subscriptions.batch_delete",
        json!({"subscriptions": [subscription_ids[2], 999_999]}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({"subscription_id": subscription_ids[2]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn batch_package_actions_enforce_own_scope_and_missing_template(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let fixture = fixture(&app, &owner_token).await;

    let (status, admin) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "batch-own",
            "password": "batch-own-password",
            "permissions": [],
            "own_permissions": ["subscriptions.read", "subscriptions.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    let admin_id = admin["admin"]["admin_id"].as_u64().unwrap();
    let admin_token = store
        .create_api_key(
            admin_id,
            "batch-own-key",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;

    let (status, owner_created) = action(
        &app,
        &owner_token,
        "subscriptions.batch_create",
        json!({"users": [{"name": "owner-user"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_created}");
    let owner_id = ids(&owner_created)[0];

    let (status, admin_created) = action(
        &app,
        &admin_token,
        "subscriptions.batch_create",
        json!({"users": [{"name": "admin-user"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin_created}");
    let admin_user_id = ids(&admin_created)[0];
    assert_eq!(
        store.subscription_manager(admin_user_id).await.unwrap(),
        Some(Some(admin_id))
    );

    let (status, own_added) = action(
        &app,
        &admin_token,
        "subscriptions.batch_add_package",
        json!({
            "subscriptions": [admin_user_id],
            "template_id": fixture.template_id,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{own_added}");

    let (status, foreign_added) = action(
        &app,
        &admin_token,
        "subscriptions.batch_add_package",
        json!({
            "subscriptions": [owner_id],
            "template_id": fixture.template_id,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{foreign_added}");
    let (_, access) = action(
        &app,
        &owner_token,
        "subscriptions.access",
        json!({"subscription_id": owner_id}),
    )
    .await;
    assert!(access["packages"].as_array().unwrap().is_empty());

    let (status, foreign_delete) = action(
        &app,
        &admin_token,
        "subscriptions.batch_delete",
        json!({"subscriptions": [owner_id]}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{foreign_delete}");
    let (status, _) = action(
        &app,
        &owner_token,
        "subscriptions.get",
        json!({"subscription_id": owner_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, missing_template) = action(
        &app,
        &owner_token,
        "subscriptions.batch_add_package",
        json!({
            "subscriptions": [owner_id],
            "template_id": "missing-template",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing_template}");
    let (_, access) = action(
        &app,
        &owner_token,
        "subscriptions.access",
        json!({"subscription_id": owner_id}),
    )
    .await;
    assert!(access["packages"].as_array().unwrap().is_empty());

    let (status, missing_revoke) = action(
        &app,
        &owner_token,
        "subscriptions.batch_revoke_package",
        json!({
            "subscriptions": [owner_id],
            "template_id": "missing-template",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing_revoke}");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn batch_delete_refuses_voucher_redemption_history(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.batch_create",
        json!({"users": [{"name": "voucher-user"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let subscription_id = ids(&created)[0];

    sqlx::query(
        "INSERT INTO redemptions
            (provider_id, order_id, subscription_id, token, redeemed_at)
         VALUES (0, 1, $1, $2, 1)",
    )
    .bind(i64::try_from(subscription_id).unwrap())
    .bind(vec![0u8; 64])
    .execute(&pool)
    .await
    .unwrap();

    let (status, denied) = action(
        &app,
        &token,
        "subscriptions.batch_delete",
        json!({"subscriptions": [subscription_id]}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{denied}");
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({"subscription_id": subscription_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}
