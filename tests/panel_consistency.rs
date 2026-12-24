//! Repeatable-read snapshots prevent mixed multi-query request states.

use serde_json::json;
use sheed::billing::Subscription;
use sheed::id::Id;
use sheed::store::{AccessGroupInput, InboundInput, PgStore};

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
                settings: json!({"interface": {"private_key": "key"}}),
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
