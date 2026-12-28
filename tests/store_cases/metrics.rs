use super::*;

#[sqlx::test]
async fn node_metrics_are_deduplicated_and_rolled_up(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool.clone());
    let row = |minute: u64, metric: &str, value: u64| MetricRollupRow {
        node_id: nid(7),
        boot_id: "boot-1".into(),
        minute,
        scope: "route".into(),
        key: "1000000".into(),
        metric: metric.into(),
        value,
    };
    let rows = vec![
        row(100, "rx_bytes", 10),
        row(100, "tx_bytes", 20),
        row(101, "rx_bytes", 30),
    ];
    store.insert_node_metrics(&rows, 1_000).await.unwrap();
    let mut replay = rows.clone();
    replay[0].value = 11;
    store.insert_node_metrics(&replay, 1_001).await.unwrap();

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM node_metrics_1m")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 3);
    let value: i64 = sqlx::query_scalar(
        "SELECT value FROM node_metrics_1m WHERE minute = 100 AND metric = 'rx_bytes'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(value, 11);

    store.rollup_node_metrics_5m(0, 200, 2_000).await.unwrap();
    let rolled: (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), MAX(value) FROM node_metrics_5m WHERE metric = 'rx_bytes'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rolled, (1, 30));

    store.rollup_node_metrics_1h(0, 200, 2_000).await.unwrap();
    let hourly: i64 =
        sqlx::query_scalar("SELECT value FROM node_metrics_1h WHERE metric = 'rx_bytes'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(hourly, 30);
    assert_eq!(
        store.latest_node_metrics_5m_bucket().await.unwrap(),
        Some(100)
    );
    assert_eq!(
        store.latest_node_metrics_1h_bucket().await.unwrap(),
        Some(60)
    );
}

#[sqlx::test]
async fn subscription_routes_use_the_subscription_access_group(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool.clone());
    store
        .upsert_node(nid(5), "token", [5u8; 32], NOW)
        .await
        .unwrap();
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    store.save_assignment(nid(5), 1).await.unwrap();

    let direct = store
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![nid(5).to_string()],
            },
            NOW,
        )
        .await
        .unwrap();
    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "vip access".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![],
                outbound_ids: vec![direct.id.clone()],
            },
            NOW,
        )
        .await
        .unwrap();
    let template = store
        .upsert_provisioning_template(
            ProvisioningTemplateInput {
                template_id: None,
                access_group_id: group.access_group_id,
                name: "vip".into(),
                description: String::new(),
                enabled: true,
                quota_bytes: Some(1_073_741_824),
                validity_seconds: Some(720 * 3600),
                burnable: false,
            },
            NOW,
        )
        .await
        .unwrap();
    store
        .apply_provisioning_template(1, &template.template_id, "vip-token", NOW)
        .await
        .unwrap();
    store
        .set_subscription_route(1, None, &direct.id, NOW)
        .await
        .unwrap();

    let routes = store.routes_for_node(nid(5)).await.unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].outbound_id, direct.id);
    assert_eq!(routes[0].subscription_id, 1);
    assert!(routes[0].outbound_enabled);
}

#[sqlx::test]
async fn revoking_a_grant_only_removes_provisioned_users(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    store
        .insert_subscription(&Subscription::new(2), 1, NOW)
        .await
        .unwrap();
    let inbound = store
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({"interface": {"address": "10.88.0.1/24"}}),
                enabled: true,
                nodes: vec![],
                users: vec![InboundUserInput {
                    subscription_id: 1,
                    credentials: serde_json::json!({
                        "public_key": "operator-key",
                        "allowed_ips": "10.88.0.2/32",
                    }),
                    enabled: true,
                }],
            },
            NOW,
        )
        .await
        .unwrap();

    let inserted = store
        .ensure_inbound_user(
            &inbound.id,
            2,
            &serde_json::json!({
                "public_key": "panel-key",
                "private_key": "FMZgsomRL+NuTKyo6zchBvGantnTet/QPFBGSPqkteQ=",
                "allowed_ips": "10.88.0.3/32",
            }),
            "grant-1",
            NOW,
        )
        .await
        .unwrap();
    assert!(inserted);
    assert_eq!(
        store
            .inbound_user_credentials(&inbound.id)
            .await
            .unwrap()
            .len(),
        2
    );

    // Admin-added rows survive; only grant-provisioned rows are removed.
    assert!(
        !store
            .delete_inbound_user(&inbound.id, 1, NOW)
            .await
            .unwrap()
    );
    assert!(
        store
            .delete_inbound_user(&inbound.id, 2, NOW)
            .await
            .unwrap()
    );
    let remaining = store.inbound_user_credentials(&inbound.id).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["public_key"], "operator-key");
}

#[sqlx::test]
async fn clearing_a_route_restores_the_default(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    let direct = store
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![],
            },
            NOW,
        )
        .await
        .unwrap();
    let inbound = store
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![],
                users: vec![],
            },
            NOW,
        )
        .await
        .unwrap();
    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "routes".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: std::slice::from_ref(&inbound.id).to_vec(),
                outbound_ids: std::slice::from_ref(&direct.id).to_vec(),
            },
            NOW,
        )
        .await
        .unwrap();
    store
        .set_subscription_access_group(1, &group.access_group_id, Some("token"), NOW)
        .await
        .unwrap();
    let access = store
        .set_subscription_route(1, None, &direct.id, NOW)
        .await
        .unwrap();
    assert_eq!(access.routes.len(), 1);
    let access = store
        .set_subscription_route(1, Some(&inbound.id), &direct.id, NOW)
        .await
        .unwrap();
    assert_eq!(access.routes.len(), 2);

    let access = store
        .delete_subscription_route(1, Some(&inbound.id), NOW)
        .await
        .unwrap();
    assert_eq!(access.routes.len(), 1);
    assert!(access.routes.iter().all(|route| route.inbound_id.is_none()));

    let access = store.delete_subscription_route(1, None, NOW).await.unwrap();
    assert!(access.routes.is_empty());
}

#[sqlx::test]
async fn inbound_outbound_health_lists_routed_outbounds(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    let inbound = store
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![],
                users: vec![InboundUserInput {
                    subscription_id: 1,
                    credentials: serde_json::json!({"allowed_ips": "10.66.0.2/32"}),
                    enabled: true,
                }],
            },
            NOW,
        )
        .await
        .unwrap();
    let outbound = store
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![],
            },
            NOW,
        )
        .await
        .unwrap();
    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "direct".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![],
                outbound_ids: std::slice::from_ref(&outbound.id).to_vec(),
            },
            NOW,
        )
        .await
        .unwrap();
    store
        .set_subscription_access_group(1, &group.access_group_id, Some("token"), NOW)
        .await
        .unwrap();
    store
        .set_subscription_route(1, None, &outbound.id, NOW)
        .await
        .unwrap();

    let health = store.inbound_route_outbounds().await.unwrap();
    assert_eq!(
        health,
        vec![(inbound.id.clone(), outbound.id.clone(), true)]
    );

    store
        .set_outbound_enabled(&outbound.id, false, NOW)
        .await
        .unwrap();
    let health = store.inbound_route_outbounds().await.unwrap();
    assert_eq!(health, vec![(inbound.id, outbound.id, false)]);
}

#[sqlx::test]
async fn first_listener_group_keeps_the_inbound_port(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let node = nid(5);
    store
        .upsert_node(node, "token", [5u8; 32], NOW)
        .await
        .unwrap();
    let outbound = store
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node.to_string()],
            },
            NOW,
        )
        .await
        .unwrap();
    let inbound = store
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "ovpn".into(),
                protocol: "openvpn".into(),
                settings: serde_json::json!({
                    "port": 443,
                    "server": "10.8.0.0 255.255.255.0",
                }),
                enabled: true,
                nodes: vec![node.to_string()],
                users: Vec::new(),
            },
            NOW,
        )
        .await
        .unwrap();

    let groups = store
        .ensure_listener_groups(
            node,
            &[ListenerGroupInput {
                inbound_id: inbound.id.clone(),
                outbound_id: outbound.id.clone(),
                base_port: 443,
                base_address: Some("10.8.0.0/24".into()),
            }],
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].port, 443);
    assert_eq!(groups[0].address, "10.8.0.0/24");

    // Additional groups for the same inbound stay in the unprivileged range
    // and get a distinct subnet.
    let second = store
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "second".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node.to_string()],
            },
            NOW,
        )
        .await
        .unwrap();
    let groups = store
        .ensure_listener_groups(
            node,
            &[
                ListenerGroupInput {
                    inbound_id: inbound.id.clone(),
                    outbound_id: outbound.id.clone(),
                    base_port: 443,
                    base_address: Some("10.8.0.0/24".into()),
                },
                ListenerGroupInput {
                    inbound_id: inbound.id.clone(),
                    outbound_id: second.id.clone(),
                    base_port: 443,
                    base_address: Some("10.8.0.0/24".into()),
                },
            ],
            NOW,
        )
        .await
        .unwrap();
    let second_group = groups
        .iter()
        .find(|group| group.outbound_id == second.id)
        .unwrap();
    assert_eq!(second_group.port, 1024);
    assert_ne!(second_group.address, "10.8.0.0/24");
}

#[sqlx::test]
async fn node_ingest_queue_deduplicates_backpressures_and_drains(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let payload = serde_json::to_vec(&vec![JournalAppend::new(
        "node",
        "info",
        "queued diagnostic",
        NOW,
    )])
    .unwrap();
    let input = NodeIngestInput {
        node_id: "node-1".into(),
        boot_id: "spool-1".into(),
        first_seq: 1,
        last_seq: 1,
        kind: "log".into(),
        payload,
        records: 1,
        received_at: NOW,
    };
    assert!(store.enqueue_node_ingest(input.clone(), 10).await.unwrap());
    assert!(!store.enqueue_node_ingest(input.clone(), 10).await.unwrap());
    assert_eq!(store.node_ingest_backlog().await.unwrap(), 1);

    let error = store
        .enqueue_node_ingest(
            NodeIngestInput {
                first_seq: 2,
                last_seq: 2,
                ..input.clone()
            },
            1,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::Backpressure(_)));

    assert_eq!(
        store
            .process_node_ingest(10, NOW + 1)
            .await
            .unwrap()
            .batches,
        1
    );
    assert_eq!(store.node_ingest_backlog().await.unwrap(), 0);
    assert_eq!(
        store
            .process_node_ingest(10, NOW + 2)
            .await
            .unwrap()
            .batches,
        0
    );
    let (entries, _) = store
        .list_journal(Some("node"), None, None, None, None, None, None, 10, None)
        .await
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].message, "queued diagnostic");
}

#[sqlx::test]
async fn node_ingest_queue_applies_bounded_backpressure(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let payload = serde_json::to_vec(&vec![JournalAppend::new(
        "node",
        "info",
        "flood diagnostic",
        NOW,
    )])
    .unwrap();
    for seq in 1..=5 {
        let input = NodeIngestInput {
            node_id: "node-flood".into(),
            boot_id: "spool-flood".into(),
            first_seq: seq,
            last_seq: seq,
            kind: "log".into(),
            payload: payload.clone(),
            records: 1,
            received_at: NOW,
        };
        assert!(store.enqueue_node_ingest(input, 5).await.unwrap());
    }
    let refused = NodeIngestInput {
        node_id: "node-flood".into(),
        boot_id: "spool-flood".into(),
        first_seq: 6,
        last_seq: 6,
        kind: "log".into(),
        payload: payload.clone(),
        records: 1,
        received_at: NOW,
    };
    assert!(matches!(
        store.enqueue_node_ingest(refused.clone(), 5).await,
        Err(StoreError::Backpressure(_))
    ));
    assert_eq!(
        store.process_node_ingest(1, NOW + 1).await.unwrap().batches,
        1
    );
    assert!(store.enqueue_node_ingest(refused, 5).await.unwrap());
}

#[sqlx::test]
async fn metrics_ingest_is_staged_then_applied(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let payload = serde_json::to_vec(&json!({
        "node_id": nid(7).to_string(),
        "boot_id": "metrics-boot",
        "samples": [
            {"minute": 100, "scope": "route", "key": "1", "metric": "rx_bytes", "value": 10},
            {"minute": 100, "scope": "route", "key": "1", "metric": "tx_bytes", "value": 20}
        ]
    }))
    .unwrap();
    let input = NodeIngestInput {
        node_id: nid(7).to_string(),
        boot_id: String::new(),
        first_seq: 0,
        last_seq: 0,
        kind: "metrics".into(),
        payload,
        records: 2,
        received_at: NOW,
    };
    assert!(store.enqueue_node_ingest(input, 10).await.unwrap());
    assert_eq!(store.node_ingest_backlog().await.unwrap(), 1);
    let processed = store.process_node_ingest(10, NOW + 1).await.unwrap();
    assert_eq!(processed.batches, 1);
    assert!(processed.metrics_nodes.contains(&nid(7)));
    assert_eq!(store.node_ingest_backlog().await.unwrap(), 0);
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM node_metrics_1m WHERE node_id = $1 AND boot_id = 'metrics-boot'",
    )
    .bind(nid(7).to_string())
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(count, 2);
}

#[sqlx::test]
async fn ingest_flood_drains_in_bounded_batches(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let payload = serde_json::to_vec(&vec![JournalAppend::new(
        "node",
        "info",
        "flood entry",
        NOW,
    )])
    .unwrap();
    sqlx::query(
        "INSERT INTO node_ingest
             (node_id, boot_id, first_seq, last_seq, kind, payload, records, received_at)
         SELECT 'node-' || (g % 100), 'flood-' || g, g, g, 'log', $1, 1, $2
         FROM generate_series(1, 10000) AS g",
    )
    .bind(&payload)
    .bind(NOW as i64)
    .execute(store.pool())
    .await
    .unwrap();
    assert_eq!(store.node_ingest_backlog().await.unwrap(), 10_000);

    let mut processed = 0usize;
    for _ in 0..2000 {
        let result = store.process_node_ingest(16, NOW + 1).await.unwrap();
        if result.batches == 0 {
            break;
        }
        processed += result.batches;
    }
    assert_eq!(processed, 10_000);
    assert_eq!(store.node_ingest_backlog().await.unwrap(), 0);
}

#[sqlx::test]
async fn concurrent_listener_group_allocation_is_serialized(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let node = nid(9);
    store
        .upsert_node(node, "token", [7u8; 32], NOW)
        .await
        .unwrap();
    let mut inbounds = Vec::new();
    let mut outbounds = Vec::new();
    for index in 0..2 {
        inbounds.push(
            store
                .upsert_inbound(
                    InboundInput {
                        id: None,
                        name: format!("wg-{index}"),
                        protocol: if index == 0 { "wireguard" } else { "amneziawg" }.into(),
                        settings: json!({
                            "interface": {
                                "private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM=",
                                "address": format!("10.{}.0.1/24", 70 + index),
                                "listen_port": 51820
                            }
                        }),
                        enabled: true,
                        nodes: vec![node.to_string()],
                        users: Vec::new(),
                    },
                    NOW,
                )
                .await
                .unwrap(),
        );
        outbounds.push(
            store
                .upsert_outbound(
                    OutboundInput {
                        id: None,
                        name: format!("direct-{index}"),
                        protocol: "direct".into(),
                        settings: json!({}),
                        enabled: true,
                        nodes: vec![node.to_string()],
                    },
                    NOW,
                )
                .await
                .unwrap(),
        );
    }
    let desired = vec![
        ListenerGroupInput {
            inbound_id: inbounds[0].id.clone(),
            outbound_id: outbounds[0].id.clone(),
            base_port: 443,
            base_address: Some("10.8.0.0/24".into()),
        },
        ListenerGroupInput {
            inbound_id: inbounds[1].id.clone(),
            outbound_id: outbounds[1].id.clone(),
            base_port: 443,
            base_address: Some("10.8.0.0/24".into()),
        },
    ];
    let first_store = store.clone();
    let second_store = store.clone();
    let (first_result, second_result) = tokio::join!(
        first_store.ensure_listener_groups(node, &desired, NOW),
        second_store.ensure_listener_groups(node, &desired, NOW),
    );
    assert!(first_result.is_ok(), "{first_result:?}");
    assert!(second_result.is_ok(), "{second_result:?}");
    let groups = store.listener_groups_for_node(node).await.unwrap();
    assert_eq!(groups.len(), 2, "{groups:?}");
    let ports: std::collections::BTreeSet<_> = groups.iter().map(|group| group.port).collect();
    let addresses: std::collections::BTreeSet<_> =
        groups.iter().map(|group| group.address.as_str()).collect();
    assert_eq!(ports.len(), 2, "{groups:?}");
    assert_eq!(addresses.len(), 2, "{groups:?}");
}

#[sqlx::test]
async fn node_capabilities_persist_and_listener_groups_avoid_reserved_ports(pool: sqlx::PgPool) {
    use sheed::control::{CoreCapability, NodeCapabilities, PROTOCOL_VERSION};

    let store = PgStore::from_pool(pool);
    let node = nid(9);
    store
        .upsert_node(node, "token", [7u8; 32], NOW)
        .await
        .unwrap();
    let capabilities = NodeCapabilities {
        protocol_version: PROTOCOL_VERSION,
        os: "linux".into(),
        arch: "x86_64".into(),
        kernel_release: "6.8".into(),
        features: vec![
            "reserved-port:51820".into(),
            "reserved-port-range:6100-6102".into(),
        ],
        cores: vec![
            CoreCapability {
                core: "wireguard".into(),
                available: true,
                version: Some("1.0".into()),
            },
            CoreCapability {
                core: "openvpn".into(),
                available: false,
                version: None,
            },
        ],
    };
    store
        .record_node_capabilities(node, &capabilities, NOW)
        .await
        .unwrap();
    let stored_at: Option<i64> =
        sqlx::query_scalar("SELECT capabilities_at FROM nodes WHERE id = $1")
            .bind(node.to_string())
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(stored_at, Some(NOW as i64));
    store
        .record_node_capabilities(node, &capabilities, NOW + 50)
        .await
        .unwrap();
    let stored_at_again: Option<i64> =
        sqlx::query_scalar("SELECT capabilities_at FROM nodes WHERE id = $1")
            .bind(node.to_string())
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(stored_at_again, stored_at);

    let nodes = store.list_nodes().await.unwrap();
    let summary = nodes.iter().find(|item| item.id == node).unwrap();
    assert!(summary.supports_protocol("wireguard"));
    assert!(!summary.supports_protocol("openvpn"));
    assert!(!summary.supports_protocol("hysteria2"));

    let inbound = store
        .upsert_inbound(
            InboundInput {
                id: Some("wg-reserved".into()),
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: json!({
                    "interface": {
                        "private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM=",
                        "address": "10.66.0.1/24",
                        "listen_port": 51820
                    }
                }),
                enabled: true,
                nodes: vec![node.to_string()],
                users: Vec::new(),
            },
            NOW,
        )
        .await
        .unwrap();
    let direct = store
        .upsert_outbound(
            OutboundInput {
                id: Some("direct".into()),
                name: "direct".into(),
                protocol: "direct".into(),
                settings: json!({}),
                enabled: true,
                nodes: vec![node.to_string()],
            },
            NOW,
        )
        .await
        .unwrap();
    let second = store
        .upsert_outbound(
            OutboundInput {
                id: Some("second".into()),
                name: "second".into(),
                protocol: "direct".into(),
                settings: json!({}),
                enabled: true,
                nodes: vec![node.to_string()],
            },
            NOW,
        )
        .await
        .unwrap();
    let desired = vec![
        ListenerGroupInput {
            inbound_id: inbound.id.clone(),
            outbound_id: direct.id.clone(),
            base_port: 6100,
            base_address: Some("10.66.0.1/24".into()),
        },
        ListenerGroupInput {
            inbound_id: inbound.id.clone(),
            outbound_id: second.id.clone(),
            base_port: 6100,
            base_address: Some("10.66.0.1/24".into()),
        },
    ];
    let first = store
        .ensure_listener_groups(node, &desired, NOW + 1)
        .await
        .unwrap();
    let primary = first
        .iter()
        .find(|group| group.outbound_id == direct.id)
        .unwrap();
    let secondary = first
        .iter()
        .find(|group| group.outbound_id == second.id)
        .unwrap();
    assert_eq!(
        primary.port, 6103,
        "reserved range 6100-6102 must be skipped"
    );
    assert_eq!(secondary.port, 6104);
    assert_eq!(primary.address, "10.66.0.1/24");
    assert_eq!(secondary.address, "10.66.1.1/24");

    // Updating the primary template port/subnet updates the existing primary
    // row while keeping the other group stable.
    let updated_desired = vec![
        ListenerGroupInput {
            inbound_id: inbound.id.clone(),
            outbound_id: direct.id.clone(),
            base_port: 52000,
            base_address: Some("10.68.0.1/24".into()),
        },
        desired[1].clone(),
    ];
    let second_pass = store
        .ensure_listener_groups(node, &updated_desired, NOW + 2)
        .await
        .unwrap();
    let primary = second_pass
        .iter()
        .find(|group| group.outbound_id == direct.id)
        .unwrap();
    let secondary = second_pass
        .iter()
        .find(|group| group.outbound_id == second.id)
        .unwrap();
    assert_eq!(primary.port, 52000);
    assert_eq!(primary.address, "10.68.0.1/24");
    assert_eq!(secondary.port, 6104);
    assert_eq!(secondary.address, "10.66.1.1/24");
}
