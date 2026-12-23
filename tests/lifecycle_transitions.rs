//! DB-backed lifecycle transition tests.

mod common;

use std::collections::BTreeSet;

use axum::http::StatusCode;
use common::*;
use serde_json::{Value, json};
use sheed::billing::Subscription;
use sheed::control::{Hello, MasterConfig, Message, PROTOCOL_VERSION};
use sheed::panel::api::router;
use sheed::panel::{MasterService, ServiceEvent};
use sheed::store::PgStore;
use tower::ServiceExt;

async fn node_policy(store: &PgStore, node_id: &str) -> Option<sheed::control::NodePolicy> {
    let mut service = MasterService::with_store(
        store.clone(),
        key(),
        MasterConfig {
            require_node_auth: false,
            ..MasterConfig::default()
        },
    );
    let conn = service.connect();
    let out = service
        .handle(
            conn,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id: sheed::id::parse(node_id).unwrap(),
                epoch: 1,
                software_version: "test".into(),
                auth_token: "token".into(),
            }),
            1_800_000_000,
        )
        .await
        .unwrap();
    out.into_iter().find_map(|(_, message)| match message {
        Message::Policy(policy) => Some(*policy),
        _ => None,
    })
}

async fn public_profiles(app: &axum::Router, subscription_url: &str) -> Vec<Value> {
    let path = subscription_url
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default()
        .trim_start_matches('/');
    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("/{path}?format=json"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: Value = serde_json::from_str(&body_text(response).await).unwrap();
    value["profiles"].as_array().cloned().unwrap_or_default()
}

fn profile_urls(profiles: &[Value]) -> Vec<String> {
    profiles
        .iter()
        .flat_map(|profile| profile["endpoints"].as_array().cloned().unwrap_or_default())
        .flat_map(|endpoint| endpoint["options"].as_array().cloned().unwrap_or_default())
        .filter_map(|option| option["url"].as_str().map(str::to_owned))
        .collect()
}

async fn create_template(
    app: &axum::Router,
    token: &str,
    name: &str,
    inbound: &str,
    outbound: &str,
) -> (String, String) {
    let template = import_template_ok(
        app,
        token,
        json!({
            "name": name,
            "description": "",
            "quota_gb": 10,
            "duration_h": 720,
            "device_limit": 0,
            "burnable": false,
            "inbound_ids": [inbound],
            "outbound_ids": [outbound],
            "enabled": true
        }),
    )
    .await;
    (
        template["template_id"].as_str().unwrap().to_owned(),
        template["access_group_id"].as_str().unwrap().to_owned(),
    )
}

async fn import_wireguard(
    app: &axum::Router,
    token: &str,
    name: &str,
    address: &str,
    listen_port: u16,
) -> String {
    let inbound = import_inbound(
        app,
        token,
        json!({
            "name": name,
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": SERVER_KEY,
                    "address": address,
                    "listen_port": listen_port
                }
            },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    inbound["inbound_id"].as_str().unwrap().to_owned()
}

async fn import_direct(app: &axum::Router, token: &str, name: &str) -> String {
    let outbound = import_outbound(
        app,
        token,
        json!({
            "name": name,
            "protocol": "direct",
            "settings": {
                "display_name": name,
                "country": "DE",
                "country_name": "Germany"
            },
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    outbound["outbound_id"].as_str().unwrap().to_owned()
}

async fn assert_projection(
    app: &axum::Router,
    store: &PgStore,
    url: &str,
    inbound_id: &str,
    outbound_id: &str,
    other_inbound: &str,
) {
    let users: BTreeSet<u64> = store
        .inbound_user_subscription_ids(inbound_id)
        .await
        .unwrap();
    assert!(users.contains(&1));
    assert!(
        store
            .inbound_user_subscription_ids(other_inbound)
            .await
            .unwrap()
            .is_empty()
    );
    let access = store.subscription_access(1).await.unwrap();
    assert_eq!(access.outbound_ids, vec![outbound_id.to_owned()]);
    assert!(!access.routes.is_empty());
    assert!(
        access
            .routes
            .iter()
            .all(|route| route.outbound_id == outbound_id)
    );
    let node = sheed::id::parse(NODE_ID).unwrap();
    assert!(store.nodes_for(1).await.unwrap().contains(&node));
    assert!(
        store
            .routes_for_node(node)
            .await
            .unwrap()
            .iter()
            .all(|route| route.outbound_id == outbound_id)
    );

    let profiles = public_profiles(app, url).await;
    let urls = profile_urls(&profiles);
    assert!(
        urls.iter()
            .any(|profile| profile.contains(&format!("inbound={inbound_id}"))),
        "{urls:?}"
    );
    assert!(
        urls.iter()
            .all(|profile| !profile.contains(&format!("inbound={other_inbound}"))),
        "{urls:?}"
    );

    let policy = node_policy(store, NODE_ID).await.expect("node policy");
    let routes: Vec<_> = policy
        .routes
        .iter()
        .filter(|route| route.subscription_id == 1)
        .collect();
    assert!(!routes.is_empty());
    assert!(routes.iter().all(|route| route.outbound_id == outbound_id));
    let inbound = policy
        .inbounds
        .iter()
        .find(|candidate| candidate.id == inbound_id)
        .unwrap();
    assert_eq!(inbound.users.len(), 1);
    assert!(inbound.users[0].enabled);
    let other = policy
        .inbounds
        .iter()
        .find(|candidate| candidate.id == other_inbound)
        .unwrap();
    assert!(other.users.is_empty());
}

#[sqlx::test(migrations = "./migrations")]
async fn access_group_grant_revoke_regrant_reconciles_every_projection(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;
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

    let outbound_one = import_direct(&app, &token, "one").await;
    let outbound_two = import_direct(&app, &token, "two").await;
    let inbound_one = import_wireguard(&app, &token, "wg-one", "10.66.0.1/24", 51820).await;
    let inbound_two = import_wireguard(&app, &token, "wg-two", "10.77.0.1/24", 51821).await;
    let (template_one, _) = create_template(&app, &token, "One", &inbound_one, &outbound_one).await;
    let (template_two, group_two) =
        create_template(&app, &token, "Two", &inbound_two, &outbound_two).await;

    let (status, granted) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": template_one }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    let url = granted["subscription_url"].as_str().unwrap().to_owned();
    assert_projection(
        &app,
        &store,
        &url,
        &inbound_one,
        &outbound_one,
        &inbound_two,
    )
    .await;

    // Revoke the first group by replacing it with the second.
    let (status, switched) = action(
        &app,
        &token,
        "subscriptions.set_access_group",
        json!({ "subscription_id": 1, "access_group_id": group_two }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{switched}");
    assert_projection(
        &app,
        &store,
        &url,
        &inbound_two,
        &outbound_two,
        &inbound_one,
    )
    .await;

    // Regrant the first group; no stale rows from the second remain.
    let first_group = granted["access_group_id"].as_str().unwrap().to_owned();
    let (status, restored) = action(
        &app,
        &token,
        "subscriptions.set_access_group",
        json!({ "subscription_id": 1, "access_group_id": first_group }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    assert_projection(
        &app,
        &store,
        &url,
        &inbound_one,
        &outbound_one,
        &inbound_two,
    )
    .await;

    // Re-applying the same template stacks quota without duplicating rows.
    let (status, reapplied) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": template_one }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reapplied}");
    assert_eq!(
        store
            .inbound_user_subscription_ids(&inbound_one)
            .await
            .unwrap(),
        BTreeSet::from([1])
    );
    assert_eq!(store.subscription_access(1).await.unwrap().routes.len(), 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn node_revocation_and_credential_rotation_refresh_sessions_and_policy(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;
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
    let outbound = import_direct(&app, &token, "direct").await;
    let inbound = import_wireguard(&app, &token, "wg", "10.66.0.1/24", 51820).await;
    let (template, _) = create_template(&app, &token, "WG", &inbound, &outbound).await;
    let (status, granted) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": template }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    let url = granted["subscription_url"].as_str().unwrap().to_owned();

    let mut service = MasterService::with_store(
        store.clone(),
        key(),
        MasterConfig {
            require_node_auth: false,
            ..MasterConfig::default()
        },
    );
    let node_id = sheed::id::parse(NODE_ID).unwrap();
    let conn = service.connect();
    let out = service
        .handle(
            conn,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id,
                epoch: 1,
                software_version: "test".into(),
                auth_token: "old-node-token".into(),
            }),
            1_800_000_000,
        )
        .await
        .unwrap();
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::Policy(_)))
    );
    assert_eq!(service.connection_for(node_id), Some(conn));

    let (status, _) = action(
        &app,
        &token,
        "nodes.revoke",
        json!({ "node_id": NODE_ID, "revoked": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let event =
        ServiceEvent::from_notification(sheed::store::NODE_SESSION_CHANNEL, &node_id.to_string())
            .expect("session invalidation notification");
    let out = service.handle_event(event, 1_800_000_001).await.unwrap();
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::Error(_))),
        "revocation must invalidate the live session"
    );
    assert_eq!(service.connection_for(node_id), None);
    assert!(public_profiles(&app, &url).await.is_empty());

    let (status, _) = action(
        &app,
        &token,
        "nodes.revoke",
        json!({ "node_id": NODE_ID, "revoked": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!public_profiles(&app, &url).await.is_empty());
    let conn = service.connect();
    let out = service
        .handle(
            conn,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id,
                epoch: 2,
                software_version: "test".into(),
                auth_token: "old-node-token".into(),
            }),
            1_800_000_002,
        )
        .await
        .unwrap();
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::Policy(_)))
    );

    // Rotate node credentials: the old live session is invalidated, a fresh
    // session gets policy, and public projections stay intact.
    let (status, rotated) = action(
        &app,
        &token,
        "nodes.provision",
        json!({
            "node_id": NODE_ID,
            "token": "new-node-token",
            "cert_fingerprint": "22".repeat(32)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let event =
        ServiceEvent::from_notification(sheed::store::NODE_SESSION_CHANNEL, &node_id.to_string())
            .expect("credential rotation notification");
    let out = service.handle_event(event, 1_800_000_003).await.unwrap();
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::Error(_))),
        "credential rotation must invalidate the old session"
    );
    assert_eq!(service.connection_for(node_id), None);
    assert!(!public_profiles(&app, &url).await.is_empty());
    let conn = service.connect();
    let out = service
        .handle(
            conn,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id,
                epoch: 3,
                software_version: "test".into(),
                auth_token: "new-node-token".into(),
            }),
            1_800_000_004,
        )
        .await
        .unwrap();
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::Policy(_)))
    );
    assert_eq!(service.connection_for(node_id), Some(conn));
}

#[sqlx::test(migrations = "./migrations")]
async fn create_subscription_template_failure_leaves_no_partial_rows(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());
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
    let group_id = group["access_group_id"].as_str().unwrap().to_owned();
    let (status, template) = action(
        &app,
        &token,
        "provisioning_templates.import",
        json!({
            "access_group_id": group_id,
            "name": "disabled-template",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    let template_id = template["template_id"].as_str().unwrap().to_owned();

    let (status, rejected) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({ "name": "atomic-check", "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    assert_eq!(store.count_subscriptions().await.unwrap(), 0);

    let (status, missing) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({ "name": "missing-template", "template_id": "missing-template" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    assert_eq!(store.count_subscriptions().await.unwrap(), 0);

    // Existing subscription apply failures leave its access state untouched.
    let _ = create_empty_subscription(&app, &token, 1).await;
    let (status, rejected) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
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

    // A batch template failure is transactional across every selected row.
    let owned = Subscription::new(2);
    store
        .insert_subscription_named(&owned, Some("owned"), 1, 1_800_000_000)
        .await
        .unwrap();
    let (status, batch_rejected) = action(
        &app,
        &token,
        "subscriptions.batch_apply_template",
        json!({ "subscriptions": [1, 2], "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{batch_rejected}");
    for id in [1, 2] {
        let access = store.subscription_access(id).await.unwrap();
        assert!(access.access_group_id.is_none());
        assert!(
            store
                .load_subscription(id)
                .await
                .unwrap()
                .unwrap()
                .subscription
                .quotas()
                .is_empty()
        );
    }
}
