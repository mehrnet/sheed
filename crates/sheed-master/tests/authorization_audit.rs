//! Authorization-change and denial audit tests.

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::json;
use sheed_master::api::router;
use sheed_store::PgStore;

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn authorization_changes_and_denials_are_journaled(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());

    let (status, admin) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "audit-admin",
            "password": "audit-admin-password",
            "permissions": [],
            "own_permissions": ["subscriptions.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    let admin_id = admin["admin"]["admin_id"].as_u64().unwrap();

    let (status, updated) = action(
        &app,
        &owner_token,
        "panel.admins.update",
        json!({
            "admin_id": admin_id,
            "permissions": [],
            "own_permissions": ["subscriptions.read", "subscriptions.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");

    let (status, key) = action(
        &app,
        &owner_token,
        "api_keys.create",
        json!({
            "admin_id": admin_id,
            "name": "audit-key",
            "inherit_permissions": false,
            "permissions": ["subscriptions.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{key}");
    let key_id = key["key"]["key_id"].as_u64().unwrap();

    let (status, revoked) = action(
        &app,
        &owner_token,
        "api_keys.update",
        json!({ "key_id": key_id, "revoked": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");

    let (status, deleted) = action(
        &app,
        &owner_token,
        "api_keys.delete",
        json!({ "key_id": key_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");

    // An own-scoped admin must not learn that an unowned row exists. The
    // hidden 404 is journaled as an explicit authorization denial.
    let admin_token = store
        .create_api_key(
            admin_id,
            "audit-session",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;
    store
        .insert_subscription_named(
            &sheed_billing::Subscription::new(7),
            Some("unowned-audit"),
            1,
            1_800_000_000,
        )
        .await
        .unwrap();
    let (status, denied) = action(
        &app,
        &admin_token,
        "subscriptions.get",
        json!({ "subscription_id": 7 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");

    let (status, journal) = action(
        &app,
        &owner_token,
        "journal.list",
        json!({ "source": "security", "limit": 100 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{journal}");
    let entries = journal["entries"].as_array().unwrap();
    let find = |message: &str| {
        entries
            .iter()
            .find(|entry| entry["message"] == message)
            .unwrap_or_else(|| panic!("missing journal entry `{message}`"))
    };
    let created = find("Panel admin created");
    assert_eq!(created["context"]["permissions"], json!([]));
    assert_eq!(
        created["context"]["own_permissions"],
        json!(["subscriptions.read"])
    );
    let changed = find("Panel admin scopes changed");
    assert_eq!(changed["context"]["permissions"], json!([]));
    assert_eq!(
        changed["context"]["own_permissions"],
        json!(["subscriptions.read", "subscriptions.write"])
    );
    let key_created = find("API key created");
    assert_eq!(key_created["context"]["admin_id"], json!(admin_id));
    assert_eq!(
        key_created["context"]["permissions"],
        json!(["subscriptions.read"])
    );
    let key_revoked = find("API key revoked");
    assert_eq!(key_revoked["context"]["revoked"], json!(true));
    let key_deleted = find("API key deleted");
    assert_eq!(key_deleted["context"]["key_id"], json!(key_id));
    let denial = find("Data scope denied");
    assert_eq!(denial["context"]["action"], json!("subscriptions.get"));
}
