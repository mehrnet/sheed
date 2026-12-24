//! External identifier validation at API and store boundaries.

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::json;
use sheed::billing::Subscription;
use sheed::store::{
    AccessGroupInput, OutboundInput, PgStore, ProvisioningTemplateInput, StoreError,
};

#[sqlx::test(migrations = "./migrations")]
async fn api_and_store_reject_invalid_storage_identifiers(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;

    let (status, outbound) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "outbound_id": "../evil",
            "name": "direct",
            "protocol": "direct",
            "settings": {},
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{outbound}");
    assert!(store.list_outbounds().await.unwrap().is_empty());

    let (status, group) = action(
        &app,
        &token,
        "access_groups.import",
        json!({
            "access_group_id": "../group",
            "name": "bad",
            "description": "",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{group}");
    assert!(store.list_access_groups().await.unwrap().is_empty());

    let (status, good_group) = action(
        &app,
        &token,
        "access_groups.import",
        json!({
            "name": "good",
            "description": "",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{good_group}");
    let group_id = good_group["access_group_id"].as_str().unwrap();

    let (status, template) = action(
        &app,
        &token,
        "provisioning_templates.import",
        json!({
            "template_id": "../template",
            "access_group_id": group_id,
            "name": "bad",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{template}");
    assert!(
        store
            .list_provisioning_templates()
            .await
            .unwrap()
            .is_empty()
    );

    let (status, template) = action(
        &app,
        &token,
        "subscription.templates.update",
        json!({ "template_id": "../template", "name": "bad" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{template}");

    let (status, settings) = action(
        &app,
        &token,
        "subscription.settings.update",
        json!({ "default_template_id": "../template" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{settings}");

    // Store-level callers get the same boundary protection.
    let error = store
        .upsert_outbound(
            OutboundInput {
                id: Some("../evil".into()),
                name: "bad".into(),
                protocol: "direct".into(),
                settings: json!({}),
                enabled: true,
                nodes: vec![NODE_ID.into()],
            },
            1,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::Conflict(_)), "{error:?}");

    let error = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: Some("../evil".into()),
                name: "bad".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: Vec::new(),
                outbound_ids: Vec::new(),
            },
            1,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::Conflict(_)), "{error:?}");

    let error = store
        .upsert_provisioning_template(
            ProvisioningTemplateInput {
                template_id: Some("../evil".into()),
                access_group_id: group_id.to_owned(),
                name: "bad".into(),
                description: String::new(),
                enabled: true,
                quota_gb: 0,
                duration_h: 0,
                device_limit: 0,
                burnable: false,
            },
            1,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::Conflict(_)), "{error:?}");

    store
        .insert_subscription_named(&Subscription::new(5), None, 1, 1)
        .await
        .unwrap();
    let error = store
        .set_subscription_route(5, None, "../evil", 1)
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::Conflict(_)), "{error:?}");
}
