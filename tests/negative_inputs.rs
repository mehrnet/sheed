//! Negative-input table: clean 4xx responses must leave no partial rows.

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::json;
use sheed::billing::Subscription;
use sheed::store::PgStore;

async fn template_count(store: &PgStore) -> usize {
    store.list_provisioning_templates().await.unwrap().len()
}

#[sqlx::test(migrations = "./migrations")]
async fn invalid_inputs_return_clean_errors_and_leave_no_partial_writes(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let _ = create_empty_subscription(&app, &token, 1).await;
    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;
    let (status, _) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "vpn.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Unknown and revoked nodes on assignment actions.
    let (status, missing_node) = action(
        &app,
        &token,
        "subscriptions.assign",
        json!({ "subscription_id": 1, "node_id": MISSING_NODE_ID }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing_node}");
    assert!(store.nodes_for(1).await.unwrap().is_empty());

    let (status, _) = action(
        &app,
        &token,
        "nodes.revoke",
        json!({ "node_id": NODE_ID, "revoked": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, revoked) = action(
        &app,
        &token,
        "subscriptions.assign",
        json!({ "subscription_id": 1, "node_id": NODE_ID }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{revoked}");
    assert!(store.nodes_for(1).await.unwrap().is_empty());
    let (status, _) = action(
        &app,
        &token,
        "nodes.revoke",
        json!({ "node_id": NODE_ID, "revoked": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Invalid inbound imports: unknown node, duplicate users, unknown user.
    let inbound_before = store.list_inbounds().await.unwrap().len();
    let wireguard = json!({
        "name": "bad-inbound",
        "protocol": "wireguard",
        "settings": {
            "interface": {
                "private_key": SERVER_KEY,
                "address": "10.66.0.1/24",
                "listen_port": 51820
            }
        },
        "users": [],
        "enabled": true
    });
    let mut payload = wireguard.clone();
    payload["node_ids"] = json!([MISSING_NODE_ID]);
    let (status, value) = action(&app, &token, "inbounds.import", payload).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(store.list_inbounds().await.unwrap().len(), inbound_before);

    let user = json!({
        "subscription_id": 1,
        "credentials": {
            "public_key": "6aiKIUZzUMkebMVh01v5vLwv2FJE26jowfoVziFNk7E=",
            "allowed_ips": "10.66.0.2/32"
        },
        "enabled": true
    });
    let mut payload = wireguard.clone();
    payload["node_ids"] = json!([NODE_ID]);
    payload["users"] = json!([user.clone(), user]);
    let (status, value) = action(&app, &token, "inbounds.import", payload).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(store.list_inbounds().await.unwrap().len(), inbound_before);

    let mut payload = wireguard;
    payload["node_ids"] = json!([NODE_ID]);
    payload["users"] = json!([{
        "subscription_id": 999,
        "credentials": {
            "public_key": "8igCEWThU0iZN8FZjIuBQ/K6sXSWAAnChEz1DBcDtJM=",
            "allowed_ips": "10.66.0.3/32"
        },
        "enabled": true
    }]);
    let (status, value) = action(&app, &token, "inbounds.import", payload).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(store.list_inbounds().await.unwrap().len(), inbound_before);

    // Invalid outbound import.
    let outbound_before = store.list_outbounds().await.unwrap().len();
    let (status, value) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "bad-outbound",
            "protocol": "direct",
            "settings": {},
            "node_ids": [MISSING_NODE_ID],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(store.list_outbounds().await.unwrap().len(), outbound_before);

    // Template import/apply failures leave no rows or access changes.
    let templates_before = template_count(&store).await;
    let (status, value) = action(
        &app,
        &token,
        "provisioning_templates.import",
        json!({
            "access_group_id": "missing-group",
            "name": "bad-template",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
    assert_eq!(template_count(&store).await, templates_before);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": "missing-template" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
    let access = store.subscription_access(1).await.unwrap();
    assert!(access.access_group_id.is_none());
    assert!(access.routes.is_empty());
    assert!(
        store
            .load_subscription(1)
            .await
            .unwrap()
            .unwrap()
            .subscription
            .quotas()
            .is_empty()
    );

    let subscriptions_before = store.count_subscriptions().await.unwrap();
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({ "name": "bad-create", "template_id": "missing-template" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
    assert_eq!(
        store.count_subscriptions().await.unwrap(),
        subscriptions_before
    );

    // Known inbound/outbound imports leave clean validation failures.
    let (status, value) = action(
        &app,
        &token,
        "access_groups.import",
        json!({
            "name": "unknown refs",
            "inbound_ids": [MISSING_NODE_ID],
            "outbound_ids": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert!(store.list_access_groups().await.unwrap().is_empty());

    // Disabled group/template failures leave subscription access untouched.
    let (status, group) = action(
        &app,
        &token,
        "access_groups.import",
        json!({
            "name": "disabled-group",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let disabled_group = group["access_group_id"].as_str().unwrap().to_owned();
    let (status, template) = action(
        &app,
        &token,
        "provisioning_templates.import",
        json!({
            "access_group_id": disabled_group,
            "name": "disabled-template",
            "description": "",
            "quota_gb": 1,
            "duration_h": 1,
            "device_limit": 0,
            "burnable": false,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    let template_id = template["template_id"].as_str().unwrap().to_owned();
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    let (status, value) = action(
        &app,
        &token,
        "subscriptions.set_access_group",
        json!({ "subscription_id": 1, "access_group_id": disabled_group }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    let access = store.subscription_access(1).await.unwrap();
    assert!(access.access_group_id.is_none());
    assert!(access.routes.is_empty());
    assert!(
        store
            .load_subscription(1)
            .await
            .unwrap()
            .unwrap()
            .subscription
            .quotas()
            .is_empty()
    );

    // Wrong-owner mutation is hidden as not found and changes nothing.
    let (status, admin) = action(
        &app,
        &token,
        "panel.admins.create",
        json!({
            "username": "negative-own",
            "password": "negative-own-password",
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
            "negative-key",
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
        .insert_subscription_named(&Subscription::new(2), Some("foreign"), 1, 1_800_000_000)
        .await
        .unwrap();
    store.set_subscription_manager(2, 1).await.unwrap();
    let before = store.load_subscription(2).await.unwrap().unwrap();
    let (status, value) = action(
        &app,
        &admin_token,
        "subscriptions.set_devices",
        json!({ "subscription_id": 2, "devices": 9 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
    let after = store.load_subscription(2).await.unwrap().unwrap();
    assert_eq!(
        before.subscription.active_devices(),
        after.subscription.active_devices()
    );
    assert_eq!(after.subscription.active_devices(), 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn inbound_ids_reject_path_and_query_delimiters(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;
    for inbound_id in ["../escape", "a/b", "a?b", "a&b=c", "a b", "a\nb"] {
        let (status, value) = action(
            &app,
            &token,
            "inbounds.import",
            json!({
                "inbound_id": inbound_id,
                "name": "bad-id",
                "protocol": "wireguard",
                "settings": {
                    "interface": {
                        "private_key": SERVER_KEY,
                        "address": "10.66.0.1/24",
                        "listen_port": 51820
                    }
                },
                "node_ids": [NODE_ID],
                "users": [],
                "enabled": true
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{inbound_id}: {value}");
    }
}
