//! Repeatable-read snapshots prevent mixed multi-query request states.

mod common;
use common::*;

use axum::http::StatusCode;
use serde_json::json;
use sheed::billing::Subscription;
use sheed::id::Id;
use sheed::store::{AccessGroupInput, InboundInput, OutboundInput, PgStore};

const T0: u64 = 1_800_000_000;

#[sqlx::test(migrations = "./migrations")]
async fn read_snapshot_keeps_name_catalog_and_entitlements_consistent(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool.clone());
    let node = Id::from(9u128);
    store
        .upsert_node(node, "node-token", [5u8; 32], T0)
        .await
        .unwrap();
    store
        .insert_subscription_named(&Subscription::new(1), Some("Before"), 1, T0)
        .await
        .unwrap();
    store
        .upsert_inbound(
            InboundInput {
                id: Some("in-1".into()),
                name: "first".into(),
                protocol: "wireguard".into(),
                settings: json!({"interface": {"private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM="}}),
                enabled: true,
                nodes: vec![node.to_string()],
                users: Vec::new(),
            },
            T0,
        )
        .await
        .unwrap();
    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "Original".into(),
                description: "original".into(),
                enabled: true,
                inbound_ids: vec!["in-1".into()],
                outbound_ids: Vec::new(),
            },
            T0,
        )
        .await
        .unwrap();
    store
        .set_subscription_access_group(1, &group.access_group_id, Some("token-one"), T0)
        .await
        .unwrap();

    let mut snapshot = store.read_snapshot().await.unwrap();
    assert_eq!(
        snapshot.subscription_name(1).await.unwrap().as_deref(),
        Some("Before")
    );
    let inbounds = snapshot.list_inbounds().await.unwrap();
    assert_eq!(inbounds.len(), 1);
    assert!(inbounds[0].enabled);
    let entitlements = snapshot.subscription_entitlements().await.unwrap();
    assert_eq!(
        entitlements[&1].access_group_name.as_deref(),
        Some("Original")
    );
    assert_eq!(entitlements[&1].enabled_inbound_ids, vec!["in-1"]);
    let catalog_inbounds = snapshot.list_inbounds().await.unwrap();
    assert_eq!(catalog_inbounds.len(), 1);

    // Concurrent committed edits between reads must not leak into the pinned
    // snapshot, so a request cannot combine values from two revisions.
    sqlx::query("UPDATE subscriptions SET name = 'After' WHERE id = 1")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE access_groups SET name = 'Renamed' WHERE access_group_id = $1")
        .bind(&group.access_group_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE inbounds SET enabled = FALSE WHERE id = 'in-1'")
        .execute(&pool)
        .await
        .unwrap();

    assert_eq!(
        snapshot.subscription_name(1).await.unwrap().as_deref(),
        Some("Before")
    );
    let entitlements_after_update = snapshot.subscription_entitlements().await.unwrap();
    assert_eq!(
        entitlements_after_update[&1].access_group_name.as_deref(),
        Some("Original")
    );
    assert_eq!(
        entitlements_after_update[&1].enabled_inbound_ids,
        vec!["in-1"]
    );
    let inbounds_after_update = snapshot.list_inbounds().await.unwrap();
    assert!(inbounds_after_update[0].enabled);
    snapshot.finish().await.unwrap();

    // A new request sees the new committed state with the same consistency.
    let mut fresh = store.read_snapshot().await.unwrap();
    assert_eq!(
        fresh.subscription_name(1).await.unwrap().as_deref(),
        Some("After")
    );
    let entitlements = fresh.subscription_entitlements().await.unwrap();
    assert_eq!(
        entitlements[&1].access_group_name.as_deref(),
        Some("Renamed")
    );
    assert!(entitlements[&1].enabled_inbound_ids.is_empty());
    let inbounds = fresh.list_inbounds().await.unwrap();
    assert!(!inbounds[0].enabled);
    fresh.finish().await.unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn snapshot_helpers_cover_remaining_multi_query_reads(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool.clone());
    let node = Id::from(11u128);
    store
        .upsert_node(node, "token", [8u8; 32], T0)
        .await
        .unwrap();
    store
        .insert_subscription_named(&Subscription::new(1), Some("Before"), 1, T0)
        .await
        .unwrap();
    let inbound = store
        .upsert_inbound(
            InboundInput {
                id: Some("in-1".into()),
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: json!({"interface": {"private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM="}}),
                enabled: true,
                nodes: vec![node.to_string()],
                users: vec![sheed::store::InboundUserInput {
                    subscription_id: 1,
                    credentials: json!({"public_key": "L/wdBjh++Lt6NDErbGw/aRVQaEUIw85+44iTdaGNb6A="}),
                    enabled: true,
                }],
            },
            T0,
        )
        .await
        .unwrap();
    let outbound = store
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: json!({}),
                enabled: true,
                nodes: vec![node.to_string()],
            },
            T0,
        )
        .await
        .unwrap();
    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "Plan".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![inbound.id.clone()],
                outbound_ids: vec![outbound.id.clone()],
            },
            T0,
        )
        .await
        .unwrap();
    store
        .set_subscription_access_group(1, &group.access_group_id, Some("tok-1"), T0)
        .await
        .unwrap();
    store
        .set_subscription_route(1, None, &outbound.id, T0)
        .await
        .unwrap();

    let mut snapshot = store.read_snapshot().await.unwrap();
    let summaries = snapshot.list_subscription_summaries(10).await.unwrap();
    assert_eq!(summaries[0].name.as_deref(), Some("Before"));
    let channels = snapshot.channel_summaries_for_user(1).await.unwrap();
    assert_eq!(channels.len(), 1);
    let routes = snapshot.inbound_route_outbounds().await.unwrap();
    assert_eq!(routes.len(), 1);
    let targets = snapshot.assignment_targets(&[1]).await.unwrap();
    assert_eq!(targets.get(&1), Some(&vec![node]));

    sqlx::query("UPDATE subscriptions SET name = 'After' WHERE id = 1")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE inbounds SET enabled = FALSE WHERE id = 'in-1'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        snapshot.subscription_name(1).await.unwrap().as_deref(),
        Some("Before")
    );
    let inbounds = snapshot.list_inbounds().await.unwrap();
    assert!(inbounds[0].enabled);
    let channels_after = snapshot.channel_summaries_for_user(1).await.unwrap();
    assert_eq!(channels_after[0].name.as_deref(), Some("Before"));
    snapshot.finish().await.unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn subscription_get_cannot_mix_name_and_access_group_revisions(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let _ = create_empty_subscription(&app, &token, 1).await;
    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;
    let inbound_one = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "wg-one",
            "protocol": "wireguard",
            "settings": {"interface": {
                "private_key": SERVER_KEY,
                "address": "10.66.0.1/24",
                "listen_port": 51820
            }},
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    let inbound_two = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "awg-two",
            "protocol": "amneziawg",
            "settings": {"interface": {
                "private_key": SERVER_KEY,
                "address": "10.67.0.1/24",
                "listen_port": 51821
            }},
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    let outbound_one = import_outbound_id(
        &app,
        &token,
        json!({
            "name": "direct-one",
            "protocol": "direct",
            "settings": {},
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    let outbound_two = import_outbound_id(
        &app,
        &token,
        json!({
            "name": "direct-two",
            "protocol": "direct",
            "settings": {},
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    let group_one = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "One".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![inbound_one.clone()],
                outbound_ids: vec![outbound_one],
            },
            T0,
        )
        .await
        .unwrap()
        .access_group_id;
    let group_two = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "Two".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![inbound_two.clone()],
                outbound_ids: vec![outbound_two],
            },
            T0,
        )
        .await
        .unwrap()
        .access_group_id;
    sqlx::query("UPDATE subscriptions SET name = 'One', access_group_id = $1 WHERE id = 1")
        .bind(&group_one)
        .execute(&pool)
        .await
        .unwrap();

    let updater_pool = pool.clone();
    let updater_group_one = group_one.clone();
    let updater_group_two = group_two.clone();
    let updater = tokio::spawn(async move {
        for iteration in 0..40u64 {
            let (name, group) = if iteration % 2 == 0 {
                ("Two", &updater_group_two)
            } else {
                ("One", &updater_group_one)
            };
            sqlx::query("UPDATE subscriptions SET name = $1, access_group_id = $2 WHERE id = 1")
                .bind(name)
                .bind(group)
                .execute(&updater_pool)
                .await
                .unwrap();
            tokio::task::yield_now().await;
        }
    });

    for _ in 0..40 {
        let (status, value) = action(
            &app,
            &token,
            "subscriptions.get",
            json!({ "subscription_id": 1 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let name = value["name"].as_str().unwrap_or_default();
        let group = value["access_group_id"].as_str().unwrap_or_default();
        let inbounds = value["inbound_ids"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item.as_str())
            .collect::<Vec<_>>();
        match name {
            "One" => {
                assert_eq!(group, group_one, "{value}");
                assert_eq!(inbounds, vec![inbound_one.as_str()], "{value}");
            }
            "Two" => {
                assert_eq!(group, group_two, "{value}");
                assert_eq!(inbounds, vec![inbound_two.as_str()], "{value}");
            }
            other => panic!("unexpected subscription name {other:?}: {value}"),
        }
    }
    updater.await.unwrap();
}
