use super::*;

#[sqlx::test(migrations = "./migrations")]
async fn heartbeat_refreshes_node_liveness(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service
        .store()
        .upsert_node(node_a(), "token", [5u8; 32], T0)
        .await
        .unwrap();
    let conn = service.connect();
    service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    service
        .handle(
            conn,
            Message::Heartbeat(Heartbeat {
                epoch: EPOCH_A,
                nonce: 1,
            }),
            T0 + 30,
        )
        .await
        .unwrap();
    let node = service
        .store()
        .list_nodes()
        .await
        .unwrap()
        .into_iter()
        .find(|node| node.id == node_a())
        .unwrap();
    assert_eq!(node.last_seen_at, Some(T0 + 30));
    assert!(
        service
            .store()
            .offline_nodes(T0 + 29)
            .await
            .unwrap()
            .is_empty()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn hello_and_node_sync_send_node_policy(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service.activate(SUB, quota(1, 1, 0), T0).await.unwrap();
    service
        .store()
        .upsert_node(node_a(), "token", [5u8; 32], T0)
        .await
        .unwrap();
    let inbound = service
        .store()
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "wg-main".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({"interface": {"private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM="}}),
                enabled: true,
                nodes: vec![node_a().to_string()],
                users: vec![InboundUserInput {
                    subscription_id: SUB,
                    credentials: serde_json::json!({"public_key": "L/wdBjh++Lt6NDErbGw/aRVQaEUIw85+44iTdaGNb6A="}),
                    enabled: true,
                }],
            },
            T0,
        )
        .await
        .unwrap();
    let outbound = service
        .store()
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node_a().to_string()],
            },
            T0,
        )
        .await
        .unwrap();
    let group = service
        .store()
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "wg-main access".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![inbound.id.clone()],
                outbound_ids: vec![outbound.id.clone()],
            },
            T0,
        )
        .await
        .unwrap();
    service
        .store()
        .set_subscription_access_group(SUB, &group.access_group_id, None, T0)
        .await
        .unwrap();
    service.assign(node_a(), SUB, T0).await.unwrap();
    service
        .store()
        .set_subscription_route(SUB, None, &outbound.id, T0)
        .await
        .unwrap();

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    let set = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("desired policy");
    assert_eq!(set.generation, inbound.generation);
    assert_eq!(set.inbounds.len(), 1);
    assert_eq!(set.inbounds[0].name, "wg-main");
    assert_eq!(set.inbounds[0].users.len(), 1);
    assert_eq!(set.outbounds.len(), 1);
    assert_eq!(set.outbounds[0].name, "direct");
    assert_eq!(set.routes.len(), 1);
    assert_eq!(set.routes[0].subscription_id, SUB);
    assert_eq!(set.routes[0].outbound_id, outbound.id);
    assert!(set.routes[0].fwmark >= 1000);
    assert!(!set.routes[0].blackhole);

    service
        .store()
        .set_inbound_enabled(&inbound.id, false, T0 + 1)
        .await
        .unwrap();
    let out = service
        .handle_event(ServiceEvent::NodeSync(node_a()), T0 + 1)
        .await
        .unwrap();
    let set = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("updated desired policy");
    assert!(!set.inbounds[0].enabled);
    assert_eq!(set.inbounds[0].users.len(), 1);

    service.store().delete_inbound(&inbound.id).await.unwrap();
    service.store().delete_outbound(&outbound.id).await.unwrap();
    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_B), T0 + 2)
        .await
        .unwrap();
    let set = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("empty desired policy");
    assert!(set.inbounds.is_empty());
    assert!(set.outbounds.is_empty());
    assert_eq!(set.routes.len(), 1);
    assert_eq!(set.routes[0].subscription_id, SUB);
    assert!(set.routes[0].blackhole);
    assert!(set.routes[0].fwmark >= 1000);
    assert!(set.generation > 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn node_policy_filters_inbound_users_outside_access_group(pool: sqlx::PgPool) {
    let mut service = make_service(pool, key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service.activate(SUB, quota(1, 1, 0), T0).await.unwrap();
    service
        .store()
        .upsert_node(node_a(), "token", [5u8; 32], T0)
        .await
        .unwrap();

    let mut inbound_ids = Vec::new();
    for (index, name) in ["allowed", "blocked"].into_iter().enumerate() {
        let inbound = service
            .store()
            .upsert_inbound(
                InboundInput {
                    id: None,
                    name: name.into(),
                    protocol: if index == 0 { "wireguard" } else { "amneziawg" }.into(),
                    settings: serde_json::json!({"interface": {"private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM="}}),
                    enabled: true,
                    nodes: vec![node_a().to_string()],
                    users: vec![InboundUserInput {
                        subscription_id: SUB,
                        credentials: serde_json::json!({"public_key": format!("{name}-peer")}),
                        enabled: true,
                    }],
                },
                T0,
            )
            .await
            .unwrap();
        inbound_ids.push(inbound.id);
    }
    let outbound = service
        .store()
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node_a().to_string()],
            },
            T0,
        )
        .await
        .unwrap();
    let group = service
        .store()
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "allowed-only".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![inbound_ids[0].clone()],
                outbound_ids: vec![outbound.id.clone()],
            },
            T0,
        )
        .await
        .unwrap();
    service
        .store()
        .set_subscription_access_group(SUB, &group.access_group_id, None, T0)
        .await
        .unwrap();
    service
        .store()
        .set_subscription_route(SUB, None, &outbound.id, T0)
        .await
        .unwrap();

    // Stored operator credentials are preserved, but only the Access Group's
    // inbound is projected into node policy.
    let stored = service.store().inbounds_for_node(node_a()).await.unwrap();
    assert_eq!(
        stored
            .iter()
            .map(|inbound| inbound.users.len())
            .sum::<usize>(),
        2
    );

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("desired policy");
    let users = |inbound_id: &str| {
        policy
            .inbounds
            .iter()
            .find(|inbound| inbound.id == inbound_id)
            .expect("inbound in policy")
            .users
            .clone()
    };
    assert_eq!(users(&inbound_ids[0]).len(), 1);
    assert_eq!(users(&inbound_ids[0])[0].subscription_id, SUB);
    assert!(users(&inbound_ids[1]).is_empty());
    let sub_routes: Vec<_> = policy
        .routes
        .iter()
        .filter(|route| route.subscription_id == SUB)
        .collect();
    assert_eq!(sub_routes.len(), 1);
    assert_eq!(
        sub_routes[0].inbound_id.as_deref(),
        Some(inbound_ids[0].as_str())
    );

    service
        .store()
        .set_access_group_access(
            &group.access_group_id,
            &inbound_ids,
            std::slice::from_ref(&outbound.id),
            T0 + 1,
        )
        .await
        .unwrap();
    let out = service
        .handle_event(ServiceEvent::NodeSync(node_a()), T0 + 1)
        .await
        .unwrap();
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("updated desired policy");
    for inbound_id in &inbound_ids {
        let users = policy
            .inbounds
            .iter()
            .find(|inbound| &inbound.id == inbound_id)
            .expect("inbound in policy")
            .users
            .clone();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].subscription_id, SUB);
    }
    let sub_routes: Vec<_> = policy
        .routes
        .iter()
        .filter(|route| route.subscription_id == SUB)
        .collect();
    assert_eq!(sub_routes.len(), 2);
    for inbound_id in &inbound_ids {
        assert!(
            sub_routes
                .iter()
                .any(|route| route.inbound_id.as_deref() == Some(inbound_id.as_str()))
        );
    }

    service
        .store()
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: Some(group.access_group_id.clone()),
                name: "allowed-only".into(),
                description: String::new(),
                enabled: false,
                inbound_ids: inbound_ids.clone(),
                outbound_ids: vec![outbound.id.clone()],
            },
            T0 + 2,
        )
        .await
        .unwrap();
    let out = service
        .handle_event(ServiceEvent::NodeSync(node_a()), T0 + 2)
        .await
        .unwrap();
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("policy for disabled access group");
    for inbound_id in &inbound_ids {
        let users = policy
            .inbounds
            .iter()
            .find(|inbound| &inbound.id == inbound_id)
            .expect("inbound in policy")
            .users
            .clone();
        assert!(users.is_empty(), "{users:?}");
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn exhausted_subscriptions_are_blackholed(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service
        .store()
        .upsert_node(node_a(), "token", [5u8; 32], T0)
        .await
        .unwrap();
    let outbound = service
        .store()
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node_a().to_string()],
            },
            T0,
        )
        .await
        .unwrap();
    service.assign(node_a(), SUB, T0).await.unwrap();
    service
        .store()
        .set_subscription_route(SUB, None, &outbound.id, T0)
        .await
        .unwrap();

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref()),
            _ => None,
        })
        .expect("desired policy");
    let route = policy
        .routes
        .iter()
        .find(|route| route.subscription_id == SUB)
        .expect("subscription route");
    assert!(route.blackhole);
    assert_eq!(route.outbound_id, outbound.id);
}

#[sqlx::test(migrations = "./migrations")]
async fn node_metrics_are_retained_in_memory(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    let conn = service.connect();
    service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    service
        .handle(
            conn,
            Message::NodeMetrics(Box::new(NodeMetrics {
                node_id: node_a(),
                epoch: EPOCH_A,
                boot_id: "boot-1".into(),
                seq: 1,
                sampled_at: T0,
                health: NodeHealth {
                    load1_centi: 10,
                    mem_used_bytes: 20,
                    mem_total_bytes: 30,
                    process_rss_bytes: 40,
                    uptime_secs: 50,
                },
                cores: vec![],
                routes: vec![RouteMetrics {
                    subscription_id: SUB,
                    fwmark: 1000,
                    rx_bytes: 10,
                    tx_bytes: 20,
                    rx_packets: 1,
                    tx_packets: 2,
                    drops: 0,
                }],
            })),
            T0 + 1,
        )
        .await
        .unwrap();
    let metrics = service.node_metrics(node_a()).expect("node metrics");
    assert_eq!(metrics.seq, 1);
    assert_eq!(metrics.routes[0].subscription_id, SUB);
}

#[sqlx::test(migrations = "./migrations")]
async fn node_state_is_retained_and_matches_the_sent_policy(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service
        .store()
        .upsert_node(node_a(), "token", [5u8; 32], T0)
        .await
        .unwrap();
    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("desired policy");
    service
        .handle(
            conn,
            Message::NodeState(Box::new(NodeStateReport {
                node_id: node_a(),
                epoch: EPOCH_A,
                sampled_at: T0,
                applied_policy_generation: policy.generation,
                applied_inbound_generation: 0,
                policy_checksum: sheed::control::policy_checksum(&policy),
                last_error: None,
                apply_ms: 0,
                blackholed_routes: 0,
                capabilities: NodeCapabilities {
                    protocol_version: PROTOCOL_VERSION,
                    os: "linux".into(),
                    arch: "x86_64".into(),
                    kernel_release: "6.8.0".into(),
                    features: vec!["nftables".into()],
                    cores: vec![],
                },
            })),
            T0 + 1,
        )
        .await
        .unwrap();
    let state = service.node_state(node_a()).expect("node state");
    assert_eq!(state.applied_policy_generation, policy.generation);
    let live = service.live_metrics().node(node_a()).expect("live node");
    assert_eq!(live.policy_matches, Some(true));
    assert_eq!(live.expected_policy_generation, Some(policy.generation));
    let stored = service
        .store()
        .list_nodes()
        .await
        .unwrap()
        .into_iter()
        .find(|node| node.id == node_a())
        .expect("node row");
    let capabilities = stored
        .capabilities
        .as_ref()
        .expect("capabilities persisted");
    assert_eq!(capabilities["features"][0], "nftables");
    assert!(!stored.supports_protocol("wireguard"));
}

#[sqlx::test(migrations = "./migrations")]
async fn metrics_batches_are_acknowledged_and_deduplicated(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    let conn = service.connect();
    service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    let batch = Message::MetricsBatch(Box::new(MetricsBatch {
        node_id: node_a(),
        boot_id: "boot-1".into(),
        samples: vec![
            MetricRollup {
                minute: 100,
                scope: "route".into(),
                key: "1000".into(),
                metric: "rx_bytes".into(),
                value: 10,
            },
            MetricRollup {
                minute: 101,
                scope: "route".into(),
                key: "1000".into(),
                metric: "rx_bytes".into(),
                value: 20,
            },
        ],
    }));
    let out = service.handle(conn, batch.clone(), T0 + 1).await.unwrap();
    let ack = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::MetricsAck(ack) => Some(*ack),
            _ => None,
        })
        .expect("metrics ack");
    assert_eq!(
        ack,
        MetricsAck {
            node_id: node_a(),
            through_minute: 101,
        }
    );

    service.handle(conn, batch, T0 + 2).await.unwrap();
    service.tick(T0 + 3).await.unwrap();
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM node_metrics_1m WHERE node_id = $1 AND boot_id = 'boot-1'",
    )
    .bind(node_a().to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 2);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_report_is_durable_across_service_restart(pool: sqlx::PgPool) {
    let key = key();
    let mut service = make_service(pool.clone(), key.clone());
    bootstrap(&mut service, quota(10, 720, 0)).await;

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    assert!(out.iter().any(|(_, message)| matches!(
        message,
        Message::Assign(Assign { subscription_id, .. }) if *subscription_id == SUB
    )));

    let out = service
        .handle(conn, report(EPOCH_A, 1, 100), T0 + 1)
        .await
        .unwrap();
    let snapshot = snapshot_for(&out, conn).unwrap();
    assert_eq!(snapshot.remaining_bytes, 10 * GB - 100);
    assert_eq!(snapshot.acked_report_seq, 1);
    let version = service
        .store()
        .load_subscription(SUB)
        .await
        .unwrap()
        .unwrap()
        .control_version;

    drop(service);
    let mut service = make_service(pool, key);
    let persisted = service
        .store()
        .load_subscription(SUB)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        persisted.subscription.estimated_remaining_bytes(),
        Some(10 * GB - 100)
    );
    assert_eq!(persisted.control_version, version);

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_B), T0 + 2)
        .await
        .unwrap();
    let snapshot = snapshot_for(&out, conn).unwrap();
    assert_eq!(snapshot.remaining_bytes, 10 * GB - 100);
    assert_eq!(snapshot.acked_report_seq, 0);
    assert_eq!(snapshot.version, u64::try_from(version).unwrap());
}

#[sqlx::test(migrations = "./migrations")]
async fn a_window_tick_is_durable(pool: sqlx::PgPool) {
    let key = key();
    let open = T0 + 14 * 3600 + 1800;
    {
        let mut service = make_service(pool.clone(), key.clone());
        service
            .store()
            .upsert_node(node_a(), "token", [5u8; 32], T0)
            .await
            .unwrap();
        service.insert_empty_subscription(SUB, T0).await.unwrap();
        service.activate(SUB, nightly(10, 720), T0).await.unwrap();
        service.assign(node_a(), SUB, T0).await.unwrap();
        let conn = service.connect();
        let out = service
            .handle(conn, hello(node_a(), EPOCH_A), T0)
            .await
            .unwrap();
        assert!(!snapshot_for(&out, conn).unwrap().enabled);

        let out = service.tick(open).await.unwrap();
        let snapshot = snapshot_for(&out, conn).unwrap();
        assert!(snapshot.enabled);
        assert_eq!(snapshot.remaining_bytes, 10 * GB);
    }

    let mut service = make_service(pool, key);
    let persisted = service
        .store()
        .load_subscription(SUB)
        .await
        .unwrap()
        .unwrap();
    assert!(persisted.subscription.active().is_some());
    assert_eq!(
        persisted.subscription.estimated_remaining_bytes(),
        Some(10 * GB)
    );

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_B), open + 1)
        .await
        .unwrap();
    let snapshot = snapshot_for(&out, conn).unwrap();
    assert!(snapshot.enabled);
    assert_eq!(snapshot.remaining_bytes, 10 * GB);
}

#[sqlx::test(migrations = "./migrations")]
async fn redemption_updates_store_and_broadcasts(pool: sqlx::PgPool) {
    let key = key();
    let mut service = make_service(pool, key.clone());
    service
        .store()
        .upsert_node(node_a(), "token", [5u8; 32], T0)
        .await
        .unwrap();
    let group = service
        .store()
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "voucher".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![],
                outbound_ids: vec![],
            },
            T0,
        )
        .await
        .unwrap();
    service
        .store()
        .set_voucher_product(0, 1, &group.access_group_id, None, None, T0)
        .await
        .unwrap();

    let first = token(&key, T0, 0, 1, &quota(10, 720, 0), 24);
    let (result, messages) = service
        .redeem(&first, RedeemTarget::Bootstrap, T0)
        .await
        .unwrap();
    assert_eq!(result.outcome, RedeemOutcome::Bootstrapped);
    assert!(messages.is_empty());

    service
        .assign(node_a(), result.subscription_id, T0)
        .await
        .unwrap();
    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    assert_eq!(snapshot_for(&out, conn).unwrap().remaining_bytes, 10 * GB);

    let second = token(&key, T0, 0, 2, &quota(5, 720, 1), 24);
    let (result, messages) = service
        .redeem(&second, RedeemTarget::TopUp(result.subscription_id), T0 + 1)
        .await
        .unwrap();
    assert_eq!(result.outcome, RedeemOutcome::ToppedUp);
    assert_eq!(result.subscription.quotas().len(), 2);
    let snapshot = snapshot_for(&messages, conn).unwrap();
    assert_eq!(snapshot.remaining_bytes, 10 * GB);
    assert_eq!(
        snapshot.version,
        u64::try_from(
            service
                .store()
                .load_subscription(result.subscription_id)
                .await
                .unwrap()
                .unwrap()
                .control_version
        )
        .unwrap()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn multi_entry_reports_apply_in_order_and_batch_policy(pool: sqlx::PgPool) {
    let mut service = make_service(pool, key());
    bootstrap(&mut service, quota(10, 720, 0)).await;
    service.insert_empty_subscription(43, T0).await.unwrap();
    service.activate(43, quota(5, 720, 0), T0).await.unwrap();
    service.assign(node_a(), 43, T0).await.unwrap();
    let conn = service.connect();
    service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();

    let out = service
        .handle(
            conn,
            Message::Report(Report {
                epoch: EPOCH_A,
                entries: vec![
                    ReportEntry {
                        subscription_id: SUB,
                        seq: 1,
                        bytes: 100,
                    },
                    ReportEntry {
                        subscription_id: SUB,
                        seq: 2,
                        bytes: 200,
                    },
                    ReportEntry {
                        subscription_id: 43,
                        seq: 1,
                        bytes: 300,
                    },
                ],
            }),
            T0 + 1,
        )
        .await
        .unwrap();
    assert!(
        out.iter()
            .all(|(_, message)| !matches!(message, Message::Resync(_) | Message::Error(_))),
        "{out:?}"
    );
    let first = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Snapshot(snapshot) if snapshot.subscription_id == SUB => Some(snapshot),
            _ => None,
        })
        .expect("snapshot for first subscription");
    assert_eq!(first.acked_report_seq, 2);
    assert_eq!(first.remaining_bytes, 10 * GB - 300);
    let second = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Snapshot(snapshot) if snapshot.subscription_id == 43 => Some(snapshot),
            _ => None,
        })
        .expect("snapshot for second subscription");
    assert_eq!(second.acked_report_seq, 1);
    assert_eq!(second.remaining_bytes, 5 * GB - 300);
    assert_eq!(
        out.iter()
            .filter(|(_, message)| matches!(message, Message::Policy(_)))
            .count(),
        1,
        "one policy per affected node"
    );

    let out = service
        .handle(
            conn,
            Message::Report(Report {
                epoch: EPOCH_A,
                entries: vec![ReportEntry {
                    subscription_id: SUB,
                    seq: 4,
                    bytes: 50,
                }],
            }),
            T0 + 2,
        )
        .await
        .unwrap();
    let resync = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Resync(resync) if resync.subscription_id == SUB => Some(resync),
            _ => None,
        })
        .expect("sequence gap resync");
    assert_eq!(resync.acked_report_seq, 2);
}

#[sqlx::test(migrations = "./migrations")]
async fn heartbeat_and_report_revalidate_rotated_or_revoked_credentials(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool.clone());
    let mut service = MasterService::with_store(store.clone(), key(), auth_config());
    let fingerprint = [5u8; 32];
    store
        .upsert_node(node_a(), "test-token", fingerprint, T0)
        .await
        .unwrap();
    let conn = service.connect_peer(PeerIdentity::Certificate(fingerprint));
    service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();

    // Rotate the node token without delivering the LISTEN/NOTIFY event.
    store
        .upsert_node(node_a(), "rotated-token", fingerprint, T0 + 1)
        .await
        .unwrap();
    let out = service
        .handle(
            conn,
            Message::Heartbeat(Heartbeat {
                epoch: EPOCH_A,
                nonce: 1,
            }),
            T0 + 2,
        )
        .await
        .unwrap();
    assert!(
        out.iter().any(|(target, message)| {
            *target == conn
                && matches!(message, Message::Error(error) if error.code == ErrorCode::Unauthorized)
        }),
        "{out:?}"
    );
    assert_eq!(service.session_count(), 0);

    let conn = service.connect_peer(PeerIdentity::Certificate(fingerprint));
    service
        .handle(
            conn,
            hello_token(node_a(), EPOCH_B, "rotated-token"),
            T0 + 3,
        )
        .await
        .unwrap();
    store.set_node_revoked(node_a(), true).await.unwrap();
    let out = service
        .handle(conn, report(EPOCH_B, 1, 10), T0 + 4)
        .await
        .unwrap();
    assert!(
        out.iter().any(|(target, message)| {
            *target == conn
                && matches!(message, Message::Error(error) if error.code == ErrorCode::Unauthorized)
        }),
        "{out:?}"
    );
    assert_eq!(service.session_count(), 0);
}
