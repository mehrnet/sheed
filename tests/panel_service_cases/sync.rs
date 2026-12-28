use super::*;

#[sqlx::test(migrations = "./migrations")]
async fn node_ingest_is_acknowledged_after_durable_queue(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    let conn = service.connect();
    let out = service
        .handle(
            conn,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id: node_a(),
                epoch: EPOCH_A,
                software_version: format!("test{LOG_INGEST_FEATURE}"),
                auth_token: "test-token".into(),
            }),
            T0,
        )
        .await
        .unwrap();
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::IngestReady))
    );

    let out = service
        .handle(
            conn,
            Message::NodeIngest(NodeIngestBatch {
                node_id: node_a(),
                boot_id: "spool-1".into(),
                first_seq: 1,
                last_seq: 1,
                entries: vec![NodeLogEntry {
                    level: "info".into(),
                    message: "durable node diagnostic".into(),
                    context: None,
                }],
            }),
            T0 + 1,
        )
        .await
        .unwrap();
    let ack = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::NodeLogAck(ack) => Some(ack),
            _ => None,
        })
        .expect("node ingest ack");
    assert!(ack.accepted);
    assert_eq!(ack.through_seq, 1);
    assert_eq!(service.store().node_ingest_backlog().await.unwrap(), 1);

    service.tick(T0 + 2).await.unwrap();
    assert_eq!(service.store().node_ingest_backlog().await.unwrap(), 0);
    let (entries, _) = service
        .store()
        .list_journal(Some("node"), None, None, None, None, None, None, 10, None)
        .await
        .unwrap();
    assert!(
        entries
            .iter()
            .any(|entry| entry.message == "durable node diagnostic")
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn leases_are_sent_only_to_negotiated_nodes(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service
        .store()
        .upsert_node(node_a(), "token-a", [5u8; 32], T0)
        .await
        .unwrap();
    service
        .store()
        .upsert_node(node_b(), "token-b", [6u8; 32], T0)
        .await
        .unwrap();
    bootstrap(&mut service, quota(1, 24, 0)).await;
    service.assign(node_b(), SUB, T0).await.unwrap();

    let capable = service.connect();
    let out = service
        .handle(
            capable,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id: node_a(),
                epoch: EPOCH_A,
                software_version: format!("test{LEASE_FEATURE}"),
                auth_token: "test-token".into(),
            }),
            T0,
        )
        .await
        .unwrap();
    let lease = out
        .iter()
        .find_map(|(connection, message)| match message {
            Message::Lease(lease) if *connection == capable => Some(lease.clone()),
            _ => None,
        })
        .expect("lease for a capable node");
    assert_eq!(lease.node_id, node_a());
    assert_eq!(lease.subscription_id, SUB);
    assert_eq!(lease.active_until, T0 + 24 * 3600);

    let legacy = service.connect();
    let out = service
        .handle(
            legacy,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id: node_b(),
                epoch: EPOCH_B,
                software_version: "test".into(),
                auth_token: "test-token".into(),
            }),
            T0 + 1,
        )
        .await
        .unwrap();
    assert!(
        out.iter()
            .all(|(_, message)| !matches!(message, Message::Lease(_)))
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn lease_tracks_the_active_schedule_window(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service
        .store()
        .upsert_node(node_a(), "token-a", [5u8; 32], T0)
        .await
        .unwrap();
    let quota = nightly(10, 720);
    let schedule = quota.schedule.unwrap();
    bootstrap(&mut service, quota).await;

    let mut open = T0;
    while !schedule.is_open(open) {
        open += 900;
    }
    service.tick(open).await.unwrap();
    let item = service
        .store()
        .load_subscription(SUB)
        .await
        .unwrap()
        .expect("subscription");
    let active = item.subscription.active().expect("active quota");
    let close = schedule.next_transition(open).expect("window closes again");
    assert_eq!(active.terms().schedule, Some(schedule));
    assert!(
        active
            .expires_at()
            .is_some_and(|expires_at| expires_at > close)
    );

    let conn = service.connect();
    let out = service
        .handle(
            conn,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id: node_a(),
                epoch: EPOCH_A,
                software_version: format!("test{LEASE_FEATURE}"),
                auth_token: "test-token".into(),
            }),
            open,
        )
        .await
        .unwrap();
    let lease = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Lease(lease) => Some(lease.clone()),
            _ => None,
        })
        .expect("lease");
    assert_eq!(lease.subscription_id, SUB);
    assert_eq!(lease.active_until, close);
}

#[sqlx::test(migrations = "./migrations")]
async fn replica_projection_syncs_snapshot_and_deltas(pool: sqlx::PgPool) {
    let mut config = config();
    config.public_url = "https://panel.example".into();
    let mut service = MasterService::with_store(PgStore::from_pool(pool.clone()), key(), config);
    service
        .store()
        .upsert_node(node_a(), "token-a", [5u8; 32], T0)
        .await
        .unwrap();
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    sqlx::query(
        "INSERT INTO subscription_templates
            (template_id, name, description, content, enabled, created_at, updated_at)
         VALUES ('t1', 'Default', '', '<h1>{{ name }}</h1>', TRUE, 1, 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO subscription_user_pages (user_id, template_id, settings, updated_at)
         VALUES ($1, 't1', '{\"title\":\"Replica\"}'::jsonb, 1)",
    )
    .bind(SUB as i64)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_groups
            (access_group_id, name, description, enabled, created_at, updated_at)
         VALUES ('ag1', 'Eco', 'Desc', TRUE, 1, 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE subscriptions
         SET subscription_token = 'token-secret', access_group_id = 'ag1', name = 'Main'
         WHERE id = $1",
    )
    .bind(SUB as i64)
    .execute(&pool)
    .await
    .unwrap();

    let conn = service.connect();
    let out = service
        .handle(
            conn,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id: node_a(),
                epoch: EPOCH_A,
                software_version: "test+replica1".into(),
                auth_token: "test-token".into(),
            }),
            T0,
        )
        .await
        .unwrap();
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::ReplicaReady))
    );

    let out = service
        .handle(
            conn,
            Message::ReplicaHello(sheed::replica::ReplicaHello {
                have_generation: 0,
                resume_generation: 0,
                resume_offset: 0,
            }),
            T0 + 1,
        )
        .await
        .unwrap();
    assert!(
        !out.iter()
            .any(|(_, message)| matches!(message, Message::ReplicaManifest(_))),
        "snapshot encoding must not block the actor"
    );
    let (manifest, out) = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let out = service.tick(T0 + 2).await.unwrap();
            if let Some(manifest) = out.iter().find_map(|(_, message)| match message {
                Message::ReplicaManifest(manifest) => Some(manifest.clone()),
                _ => None,
            }) {
                break (manifest, out);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("replica manifest");
    let mut payload = Vec::new();
    for (_, message) in &out {
        if let Message::ReplicaChunk(chunk) = message {
            payload.extend_from_slice(&chunk.data);
        }
    }
    while (payload.len() as u64) < manifest.total_bytes {
        let out = service
            .handle(
                conn,
                Message::ReplicaAck(sheed::replica::ReplicaAck {
                    generation: manifest.generation,
                    next_offset: payload.len() as u64,
                }),
                T0 + 2,
            )
            .await
            .unwrap();
        let mut progressed = false;
        for (_, message) in &out {
            if let Message::ReplicaChunk(chunk) = message {
                payload.extend_from_slice(&chunk.data);
                progressed = true;
            }
        }
        assert!(progressed, "replica sync stalled");
    }
    let out = service
        .handle(
            conn,
            Message::ReplicaAck(sheed::replica::ReplicaAck {
                generation: manifest.generation,
                next_offset: payload.len() as u64,
            }),
            T0 + 3,
        )
        .await
        .unwrap();
    let lease = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::ReplicaLease(lease) => Some(lease.clone()),
            _ => None,
        })
        .expect("replica lease");
    assert_eq!(lease.upstream_url, "https://panel.example");
    assert_eq!(lease.min_generation, manifest.generation);

    let mut subscriptions = Vec::new();
    let mut pages = Vec::new();
    sheed::replica::decode_snapshot(payload.as_slice(), |record| {
        match record {
            sheed::replica::SnapshotRecord::Subscription(subscription) => {
                subscriptions.push(subscription)
            }
            sheed::replica::SnapshotRecord::Page(page) => pages.push(page),
            sheed::replica::SnapshotRecord::Template(_)
            | sheed::replica::SnapshotRecord::Contract(_) => {}
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(subscriptions.len(), 1);
    assert_eq!(subscriptions[0].subscription_id, SUB);
    assert_eq!(
        subscriptions[0].token_hash,
        sheed::replica::token_hash("token-secret")
    );
    assert_eq!(subscriptions[0].access_group_name, "Eco");
    assert_eq!(pages.len(), 1);
    assert!(pages[0].settings.contains("Replica"));

    sqlx::query("UPDATE subscriptions SET name = 'Renamed' WHERE id = $1")
        .bind(SUB as i64)
        .execute(&pool)
        .await
        .unwrap();
    let changes: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind, key FROM replica_changes WHERE revision > $1 ORDER BY revision",
    )
    .bind(manifest.generation as i64)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        !changes.is_empty(),
        "replica changes after rename: {changes:?}"
    );
    let direct_update = service
        .store()
        .replica_update(manifest.generation)
        .await
        .unwrap();
    match &direct_update {
        sheed::store::ReplicaUpdate::Delta(delta) => {
            assert_eq!(delta.subscriptions.len(), 1, "direct delta: {changes:?}");
        }
        other => panic!("expected delta, got {other:?}"),
    }
    let out = service
        .handle(
            conn,
            Message::ReplicaHello(sheed::replica::ReplicaHello {
                have_generation: manifest.generation,
                resume_generation: 0,
                resume_offset: 0,
            }),
            T0 + 4,
        )
        .await
        .unwrap();
    let delta = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::ReplicaDelta(delta) => Some(delta.clone()),
            _ => None,
        })
        .expect("replica delta");
    assert_eq!(delta.subscriptions.len(), 1);
    assert_eq!(delta.subscriptions[0].name.as_deref(), Some("Renamed"));

    sqlx::query(
        "UPDATE subscriptions SET subscription_token = NULL, access_group_id = NULL WHERE id = $1",
    )
    .bind(SUB as i64)
    .execute(&pool)
    .await
    .unwrap();
    let out = service
        .handle(
            conn,
            Message::ReplicaHello(sheed::replica::ReplicaHello {
                have_generation: delta.generation,
                resume_generation: 0,
                resume_offset: 0,
            }),
            T0 + 5,
        )
        .await
        .unwrap();
    let delta = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::ReplicaDelta(delta) => Some(delta.clone()),
            _ => None,
        })
        .expect("replica delete delta");
    assert_eq!(delta.deletes, vec![SUB]);
}

#[sqlx::test(migrations = "./migrations")]
async fn node_policy_blackholes_routes_outside_access_group(pool: sqlx::PgPool) {
    let mut service = make_service(pool, key());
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
                name: "wg".into(),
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
    let allowed = service
        .store()
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "allowed".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node_a().to_string()],
            },
            T0,
        )
        .await
        .unwrap();
    let denied = service
        .store()
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "denied".into(),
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
                name: "allowed-outbound-only".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![inbound.id.clone()],
                outbound_ids: vec![allowed.id.clone()],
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
    // Bypass the action-layer route check to verify node policy does not trust
    // stale/disallowed route rows.
    service
        .store()
        .set_subscription_route(SUB, None, &denied.id, T0)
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
    let route = policy
        .routes
        .iter()
        .find(|route| route.subscription_id == SUB)
        .expect("subscription route");
    assert!(route.blackhole);
    assert_eq!(route.outbound_id, denied.id);
}

#[sqlx::test(migrations = "./migrations")]
async fn assignment_changes_emit_fresh_policy(pool: sqlx::PgPool) {
    let mut service = make_service(pool, key());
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
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({"interface": {"private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM=", "listen_port": 51820}}),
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
                name: "access".into(),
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
        .set_subscription_access_group(SUB, &group.access_group_id, Some("tok"), T0)
        .await
        .unwrap();
    service
        .store()
        .set_subscription_route(SUB, None, &outbound.id, T0)
        .await
        .unwrap();
    service
        .store()
        .remove_assignment(node_a(), SUB)
        .await
        .unwrap();

    let conn = service.connect();
    service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();

    let out = service.assign(node_a(), SUB, T0 + 1).await.unwrap();
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref()),
            _ => None,
        })
        .expect("policy after assignment");
    let route = policy
        .routes
        .iter()
        .find(|route| route.subscription_id == SUB)
        .expect("route after assignment");
    assert_eq!(route.outbound_id, outbound.id);
    assert!(
        policy
            .groups
            .iter()
            .any(|group| group.inbound_id == inbound.id && group.outbound_id == outbound.id)
    );

    let out = service
        .unassign(node_a(), SUB, sheed::control::UnassignReason::Revoked)
        .await
        .unwrap();
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::Unassign(_)))
    );
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref()),
            _ => None,
        })
        .expect("policy after unassignment");
    assert!(
        policy
            .routes
            .iter()
            .all(|route| route.subscription_id != SUB)
    );
    assert!(
        policy
            .groups
            .iter()
            .all(|group| group.inbound_id != inbound.id)
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn node_policy_only_sends_users_for_subscriptions_assigned_to_that_node(pool: sqlx::PgPool) {
    let mut service = make_service(pool, key());
    for subscription in [SUB, 43] {
        service
            .insert_empty_subscription(subscription, T0)
            .await
            .unwrap();
        service
            .activate(subscription, quota(1, 1, 0), T0)
            .await
            .unwrap();
    }
    for node in [node_a(), node_b()] {
        service
            .store()
            .upsert_node(node, "token", [5u8; 32], T0)
            .await
            .unwrap();
    }
    let inbound = service
        .store()
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "shared".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({"interface": {"private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM=", "listen_port": 51820}}),
                enabled: true,
                nodes: vec![node_a().to_string(), node_b().to_string()],
                users: vec![
                    InboundUserInput {
                        subscription_id: SUB,
                        credentials: serde_json::json!({"public_key": "vblMc9U8RAI6cVopcKEMTVT6lVC3D9nTTMSwot5d3L4="}),
                        enabled: true,
                    },
                    InboundUserInput {
                        subscription_id: 43,
                        credentials: serde_json::json!({"public_key": "AvldyrZ12Pf90jzf3AXmhPwg3UcI+jtJHfbpBlupvko="}),
                        enabled: true,
                    },
                ],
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
                nodes: vec![node_a().to_string(), node_b().to_string()],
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
                name: "shared".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![inbound.id.clone()],
                outbound_ids: vec![outbound.id.clone()],
            },
            T0,
        )
        .await
        .unwrap();
    for subscription in [SUB, 43] {
        service
            .store()
            .set_subscription_access_group(
                subscription,
                &group.access_group_id,
                Some(&format!("token-{subscription}")),
                T0,
            )
            .await
            .unwrap();
        service
            .store()
            .set_subscription_route(subscription, None, &outbound.id, T0)
            .await
            .unwrap();
    }
    // Access-group syncing auto-assigned both subscriptions to both nodes.
    service
        .store()
        .remove_assignment(node_b(), SUB)
        .await
        .unwrap();
    service
        .store()
        .remove_assignment(node_a(), 43)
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
        .expect("policy");
    let users = &policy
        .inbounds
        .iter()
        .find(|item| item.id == inbound.id)
        .expect("shared inbound")
        .users;
    assert_eq!(users.len(), 1, "{users:?}");
    assert_eq!(users[0].subscription_id, SUB);
    assert!(
        users[0]
            .credentials
            .contains("vblMc9U8RAI6cVopcKEMTVT6lVC3D9nTTMSwot5d3L4=")
    );
    assert!(
        !users[0]
            .credentials
            .contains("AvldyrZ12Pf90jzf3AXmhPwg3UcI+jtJHfbpBlupvko=")
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn replica_snapshot_encoding_keeps_heartbeats_and_policy_responsive(pool: sqlx::PgPool) {
    let mut config = config();
    config.public_url = "https://panel.example".into();
    let mut service = MasterService::with_store(PgStore::from_pool(pool.clone()), key(), config);
    service
        .store()
        .upsert_node(node_a(), "token-a", [5u8; 32], T0)
        .await
        .unwrap();
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service.activate(SUB, quota(10, 720, 0), T0).await.unwrap();
    sqlx::query(
        "INSERT INTO subscription_templates
            (template_id, name, description, content, enabled, created_at, updated_at)
         VALUES ('big', 'Big', '', $1, TRUE, 1, 1)",
    )
    .bind("x".repeat(256 * 1024))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO subscriptions
            (id, user_id, control_version, state, next_event_at, updated_at,
             name, subscription_token, access_group_id, fwmark)
         SELECT 1000 + g, 1000 + g, 1, '\\x03'::bytea, NULL, 1,
                'bulk-' || g, 'bulk-token-' || g, NULL,
                nextval('subscription_fwmark_seq')
         FROM generate_series(1, 2000) g",
    )
    .execute(&pool)
    .await
    .unwrap();

    let conn = service.connect();
    let out = service
        .handle(
            conn,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id: node_a(),
                epoch: EPOCH_A,
                software_version: "test+replica1".into(),
                auth_token: "test-token".into(),
            }),
            T0,
        )
        .await
        .unwrap();
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::ReplicaReady))
    );

    let out = service
        .handle(
            conn,
            Message::ReplicaHello(sheed::replica::ReplicaHello {
                have_generation: 0,
                resume_generation: 0,
                resume_offset: 0,
            }),
            T0 + 1,
        )
        .await
        .unwrap();
    assert!(
        out.is_empty(),
        "ReplicaHello must queue the encoding job and return immediately"
    );

    // The actor remains responsive while the snapshot builds/encodes.
    let heartbeat = service
        .handle(
            conn,
            Message::Heartbeat(Heartbeat {
                epoch: EPOCH_A,
                nonce: 9,
            }),
            T0 + 2,
        )
        .await
        .unwrap();
    assert!(
        heartbeat
            .iter()
            .any(|(_, message)| matches!(message, Message::HeartbeatAck(ack) if ack.nonce == 9)),
        "{heartbeat:?}"
    );
    let policy = service.assign(node_a(), SUB, T0 + 3).await.unwrap();
    assert!(
        policy
            .iter()
            .any(|(_, message)| matches!(message, Message::Policy(_))),
        "policy dispatch was blocked by snapshot encoding"
    );

    let mut transcript = heartbeat;
    transcript.extend(policy);
    let manifest = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(manifest) = transcript.iter().find_map(|(_, message)| match message {
                Message::ReplicaManifest(manifest) => Some(manifest.clone()),
                _ => None,
            }) {
                break manifest;
            }
            transcript.extend(service.tick(T0 + 4).await.unwrap());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("replica manifest never arrived");
    assert!(manifest.total_bytes > 0);
    let mut payload: Vec<u8> = transcript
        .iter()
        .filter_map(|(_, message)| match message {
            Message::ReplicaChunk(chunk) => Some(chunk.data.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    while (payload.len() as u64) < manifest.total_bytes {
        let out = service
            .handle(
                conn,
                Message::ReplicaAck(sheed::replica::ReplicaAck {
                    generation: manifest.generation,
                    next_offset: payload.len() as u64,
                }),
                T0 + 5,
            )
            .await
            .unwrap();
        let mut progressed = false;
        for (_, message) in out {
            if let Message::ReplicaChunk(chunk) = message {
                payload.extend_from_slice(&chunk.data);
                progressed = true;
            }
        }
        assert!(progressed, "replica snapshot stalled");
    }
    let mut subscriptions = 0usize;
    sheed::replica::decode_snapshot(payload.as_slice(), |record| {
        if matches!(record, sheed::replica::SnapshotRecord::Subscription(_)) {
            subscriptions += 1;
        }
        Ok(())
    })
    .unwrap();
    assert!(
        subscriptions >= 2000,
        "decoded {subscriptions} subscriptions"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn replica_v2_negotiates_panel_only_contract(pool: sqlx::PgPool) {
    let mut config = config();
    config.public_url = "https://panel.example".into();
    let store = PgStore::from_pool(pool.clone());
    let mut service = MasterService::with_store(store.clone(), key(), config);
    service
        .store()
        .upsert_node(node_a(), "token-a", [5u8; 32], T0)
        .await
        .unwrap();
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "Replica V2".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: Vec::new(),
                outbound_ids: Vec::new(),
            },
            T0,
        )
        .await
        .unwrap();
    store
        .set_subscription_access_group(SUB, &group.access_group_id, Some("token-v2"), T0)
        .await
        .unwrap();

    let conn = service.connect();
    let out = service
        .handle(
            conn,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id: node_a(),
                epoch: EPOCH_A,
                software_version: "test+replica1+replica2".into(),
                auth_token: "test-token".into(),
            }),
            T0,
        )
        .await
        .unwrap();
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::ReplicaReady))
    );
    let out = service
        .handle(
            conn,
            Message::ReplicaHello(sheed::replica::ReplicaHello {
                have_generation: 0,
                resume_generation: 0,
                resume_offset: 0,
            }),
            T0 + 1,
        )
        .await
        .unwrap();
    assert!(out.is_empty(), "snapshot encoding is asynchronous");
    let (manifest, out) = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let out = service.tick(T0 + 2).await.unwrap();
            if let Some(manifest) = out.iter().find_map(|(_, message)| match message {
                Message::ReplicaManifestV2(manifest) => Some(manifest.clone()),
                _ => None,
            }) {
                break (manifest, out);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("replica v2 manifest");
    assert_eq!(
        manifest.contract,
        sheed::replica::ReplicaContract::panel_only()
    );

    let mut payload = Vec::new();
    for (_, message) in &out {
        if let Message::ReplicaChunk(chunk) = message {
            payload.extend_from_slice(&chunk.data);
        }
    }
    while (payload.len() as u64) < manifest.total_bytes {
        let out = service
            .handle(
                conn,
                Message::ReplicaAck(sheed::replica::ReplicaAck {
                    generation: manifest.generation,
                    next_offset: payload.len() as u64,
                }),
                T0 + 2,
            )
            .await
            .unwrap();
        let mut progressed = false;
        for (_, message) in &out {
            if let Message::ReplicaChunk(chunk) = message {
                payload.extend_from_slice(&chunk.data);
                progressed = true;
            }
        }
        assert!(progressed, "replica v2 sync stalled");
    }
    let _ = service
        .handle(
            conn,
            Message::ReplicaAck(sheed::replica::ReplicaAck {
                generation: manifest.generation,
                next_offset: payload.len() as u64,
            }),
            T0 + 3,
        )
        .await
        .unwrap();

    let mut seen_contract = None;
    let mut subscriptions = Vec::new();
    sheed::replica::decode_snapshot_versioned(
        payload.as_slice(),
        |contract| {
            seen_contract = Some(contract);
            Ok(())
        },
        |record| {
            if let sheed::replica::SnapshotRecord::Subscription(subscription) = record {
                subscriptions.push(subscription);
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        seen_contract,
        Some(sheed::replica::ReplicaContract::panel_only())
    );
    assert_eq!(subscriptions.len(), 1);
    assert_eq!(subscriptions[0].subscription_id, SUB);
    assert_eq!(
        subscriptions[0].token_hash,
        sheed::replica::token_hash("token-v2")
    );

    sqlx::query("UPDATE subscriptions SET name = 'RenamedV2' WHERE id = $1")
        .bind(SUB as i64)
        .execute(&pool)
        .await
        .unwrap();
    let out = service
        .handle(
            conn,
            Message::ReplicaHello(sheed::replica::ReplicaHello {
                have_generation: manifest.generation,
                resume_generation: 0,
                resume_offset: 0,
            }),
            T0 + 4,
        )
        .await
        .unwrap();
    let delta = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::ReplicaDeltaV2(delta) => Some(delta.clone()),
            _ => None,
        })
        .expect("replica v2 delta");
    assert_eq!(
        delta.contract,
        sheed::replica::ReplicaContract::panel_only()
    );
    assert_eq!(delta.subscriptions.len(), 1);
    assert_eq!(delta.subscriptions[0].name.as_deref(), Some("RenamedV2"));
}

#[sqlx::test(migrations = "./migrations")]
async fn concurrent_policy_reconciliation_serializes_listener_groups(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool.clone());
    let mut first = MasterService::with_store(store.clone(), key(), config());
    let mut second = MasterService::with_store(store.clone(), key(), config());
    first.insert_empty_subscription(SUB, T0).await.unwrap();
    first.activate(SUB, quota(1, 24, 0), T0).await.unwrap();
    store
        .upsert_node(node_a(), "token", [5u8; 32], T0)
        .await
        .unwrap();
    let inbound = store
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "wg-main".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({
                    "interface": {
                        "private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM=",
                        "address": "10.66.0.1/24",
                        "listen_port": 51820
                    }
                }),
                enabled: true,
                nodes: vec![node_a().to_string()],
                users: vec![InboundUserInput {
                    subscription_id: SUB,
                    credentials: serde_json::json!({
                        "public_key": "L/wdBjh++Lt6NDErbGw/aRVQaEUIw85+44iTdaGNb6A=",
                        "allowed_ips": "10.66.0.2/32"
                    }),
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
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node_a().to_string()],
            },
            T0,
        )
        .await
        .unwrap();
    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "wg access".into(),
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
        .set_subscription_access_group(SUB, &group.access_group_id, None, T0)
        .await
        .unwrap();
    store
        .set_subscription_route(SUB, None, &outbound.id, T0)
        .await
        .unwrap();

    let first_conn = first.connect();
    first
        .handle(first_conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    let second_conn = second.connect();
    second
        .handle(second_conn, hello(node_a(), EPOCH_B), T0)
        .await
        .unwrap();
    let (first_out, second_out) = tokio::join!(
        first.handle_event(ServiceEvent::NodeSync(node_a()), T0 + 1),
        second.handle_event(ServiceEvent::NodeSync(node_a()), T0 + 1),
    );
    let first_out = first_out.unwrap();
    let second_out = second_out.unwrap();
    let policy = |out: &[(ConnectionId, Message)]| {
        out.iter()
            .find_map(|(_, message)| match message {
                Message::Policy(policy) => Some(policy.as_ref().clone()),
                _ => None,
            })
            .expect("policy")
    };
    let first_policy = policy(&first_out);
    let second_policy = policy(&second_out);
    assert_eq!(first_policy.groups.len(), 1, "{first_policy:?}");
    assert_eq!(second_policy.groups.len(), 1, "{second_policy:?}");
    assert_eq!(first_policy.groups[0].port, second_policy.groups[0].port);
    assert_eq!(
        first_policy.groups[0].address,
        second_policy.groups[0].address
    );
    let groups = store.listener_groups_for_node(node_a()).await.unwrap();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].inbound_id, inbound.id);
    assert_eq!(groups[0].outbound_id, outbound.id);
}

#[sqlx::test(migrations = "./migrations")]
async fn replica_revisions_are_commit_ordered_and_include_access_group_metadata(
    pool: sqlx::PgPool,
) {
    let store = PgStore::from_pool(pool.clone());
    store
        .insert_subscription_named(
            &sheed::billing::Subscription::new(1),
            Some("Initial"),
            1,
            T0,
        )
        .await
        .unwrap();
    store
        .insert_subscription_named(&sheed::billing::Subscription::new(2), Some("Other"), 1, T0)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO access_groups
            (access_group_id, name, description, enabled, created_at, updated_at)
         VALUES ('ag-replica', 'Original', 'Desc', TRUE, 1, 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE subscriptions
         SET subscription_token = 'replica-token', access_group_id = 'ag-replica'
         WHERE id = 1",
    )
    .execute(&pool)
    .await
    .unwrap();

    let before = store.replica_generation().await.unwrap();
    sqlx::query("UPDATE access_groups SET name = 'Renamed' WHERE access_group_id = 'ag-replica'")
        .execute(&pool)
        .await
        .unwrap();
    let after = store.replica_generation().await.unwrap();
    assert!(after > before, "{before} -> {after}");
    let refresh = store.replica_refresh(before).await.unwrap();
    assert!(
        matches!(refresh, sheed::store::ReplicaRefresh::Snapshot),
        "access group metadata changes must force a replica snapshot: {refresh:?}"
    );
    let projection = store.replica_projection().await.unwrap();
    assert_eq!(projection.subscriptions.len(), 1);
    assert_eq!(projection.subscriptions[0].access_group_name, "Renamed");

    // Hold the first change uncommitted while a second writer tries to update.
    // The second writer must wait for the first transaction's revision holder,
    // so a reader can never persist a revision that skips the first change.
    let mut first_tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE subscriptions SET name = 'First' WHERE id = 1")
        .execute(&mut *first_tx)
        .await
        .unwrap();
    let second_pool = pool.clone();
    let mut second_task = tokio::spawn(async move {
        let mut tx = second_pool.begin().await.unwrap();
        sqlx::query("UPDATE subscriptions SET name = 'Second' WHERE id = 2")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut second_task)
            .await
            .is_err(),
        "second revision writer must wait for the first transaction to commit"
    );
    first_tx.commit().await.unwrap();
    second_task.await.unwrap();

    let rows: Vec<(i64, String)> =
        sqlx::query_as("SELECT revision, key FROM replica_changes ORDER BY revision")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(
        rows.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "replica revisions must be strictly ordered: {rows:?}"
    );
    assert!(rows.iter().any(|(_, key)| key == "1"));
    assert!(store.replica_generation().await.unwrap() >= rows.last().unwrap().0 as u64);
}

#[sqlx::test(migrations = "./migrations")]
async fn hysteria2_non_direct_policy_route_is_blackholed_without_a_group(pool: sqlx::PgPool) {
    let mut service = make_service(pool, key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service.activate(SUB, quota(1, 24, 0), T0).await.unwrap();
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
                name: "hy2".into(),
                protocol: "hysteria2".into(),
                settings: serde_json::json!({"port": 443, "sni": "hy.example.test"}),
                enabled: true,
                nodes: vec![node_a().to_string()],
                users: vec![InboundUserInput {
                    subscription_id: SUB,
                    credentials: serde_json::json!({"username": "u1", "password": "p1"}),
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
                name: "wg-egress".into(),
                protocol: "wireguard".into(),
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
                name: "hy2 access".into(),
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
    service
        .store()
        .set_subscription_route(SUB, None, &outbound.id, T0)
        .await
        .unwrap();
    service.assign(node_a(), SUB, T0).await.unwrap();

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
        .expect("policy");
    let route = policy
        .routes
        .iter()
        .find(|route| route.subscription_id == SUB)
        .expect("route");
    assert!(route.blackhole, "{route:?}");
    assert_eq!(route.outbound_id, outbound.id);
    assert!(
        policy
            .groups
            .iter()
            .all(|group| group.inbound_id != inbound.id),
        "non-direct Hysteria2 route must not allocate a listener group: {:?}",
        policy.groups
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn capability_changes_filter_policy_and_trigger_immediate_replan(pool: sqlx::PgPool) {
    let mut service = make_service(pool, key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service.activate(SUB, quota(1, 24, 0), T0).await.unwrap();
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
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({
                    "interface": {
                        "private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM=",
                        "listen_port": 51820
                    }
                }),
                enabled: true,
                nodes: vec![node_a().to_string()],
                users: vec![InboundUserInput {
                    subscription_id: SUB,
                    credentials: serde_json::json!({
                        "public_key": "L/wdBjh++Lt6NDErbGw/aRVQaEUIw85+44iTdaGNb6A=",
                        "allowed_ips": "10.66.0.2/32"
                    }),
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
    let unsupported_outbound = service
        .store()
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "openvpn-egress".into(),
                protocol: "openvpn".into(),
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
                name: "access".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![inbound.id.clone()],
                outbound_ids: vec![outbound.id.clone(), unsupported_outbound.id.clone()],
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
    service.assign(node_a(), SUB, T0).await.unwrap();

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    let legacy_policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("legacy policy");
    assert_eq!(legacy_policy.inbounds.len(), 1);

    let state = |applied_generation: u64, checksum: u64, wireguard_available: bool| {
        Message::NodeState(Box::new(NodeStateReport {
            node_id: node_a(),
            epoch: EPOCH_A,
            sampled_at: T0,
            applied_policy_generation: applied_generation,
            applied_inbound_generation: 0,
            policy_checksum: checksum,
            last_error: None,
            apply_ms: 0,
            blackholed_routes: 0,
            capabilities: NodeCapabilities {
                protocol_version: PROTOCOL_VERSION,
                os: "linux".into(),
                arch: "x86_64".into(),
                kernel_release: "6.8".into(),
                features: Vec::new(),
                cores: vec![sheed::control::CoreCapability {
                    core: "wireguard".into(),
                    available: wireguard_available,
                    version: None,
                }],
            },
        }))
    };

    let out = service
        .handle(
            conn,
            state(
                legacy_policy.generation,
                sheed::control::policy_checksum(&legacy_policy),
                false,
            ),
            T0 + 1,
        )
        .await
        .unwrap();
    let filtered = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("capability change must emit a fresh policy immediately");
    assert!(filtered.inbounds.is_empty(), "{filtered:?}");
    assert!(
        filtered
            .groups
            .iter()
            .all(|group| group.inbound_id != inbound.id),
        "{filtered:?}"
    );

    let out = service
        .handle(
            conn,
            state(
                filtered.generation,
                sheed::control::policy_checksum(&filtered),
                true,
            ),
            T0 + 2,
        )
        .await
        .unwrap();
    let restored = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("capability restoration must emit a fresh policy immediately");
    assert_eq!(restored.inbounds.len(), 1, "{restored:?}");
    assert!(
        restored
            .groups
            .iter()
            .any(|group| group.inbound_id == inbound.id),
        "{restored:?}"
    );

    // A route to an outbound whose protocol this node cannot run must be
    // blackholed and omitted from the policy, while keeping the policy valid
    // for the node (non-blackhole routes may not reference unknown outbounds).
    service
        .store()
        .set_subscription_route(SUB, None, &unsupported_outbound.id, T0 + 3)
        .await
        .unwrap();
    let out = service
        .handle_event(ServiceEvent::NodeSync(node_a()), T0 + 3)
        .await
        .unwrap();
    let filtered_outbound = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("policy after outbound capability filter");
    assert!(
        filtered_outbound
            .outbounds
            .iter()
            .all(|outbound| outbound.id != unsupported_outbound.id),
        "{filtered_outbound:?}"
    );
    let route = filtered_outbound
        .routes
        .iter()
        .find(|route| route.subscription_id == SUB)
        .expect("filtered route");
    assert!(route.blackhole, "{route:?}");
    assert_eq!(route.outbound_id, unsupported_outbound.id);
    assert!(
        Message::Policy(Box::new(filtered_outbound.clone()))
            .validate()
            .is_ok(),
        "filtered policy must still validate"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn observation_batches_are_negotiated_and_acknowledged_after_queueing(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    let conn = service.connect();
    let out = service
        .handle(
            conn,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id: node_a(),
                epoch: EPOCH_A,
                software_version: format!("test{OBSERVATION_FEATURE}"),
                auth_token: "test-token".into(),
            }),
            T0,
        )
        .await
        .unwrap();
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::ObservationReady))
    );

    let batch = AccessObservationBatch {
        node_id: node_a(),
        batch_id: 7,
        rows: vec![AccessObservationRow {
            subscription_id: SUB,
            protocol: "socks".into(),
            ip: CompactIp::from_ip("198.51.100.7".parse().unwrap()),
            started_at: T0 + 1,
            ended_at: T0 + 5,
            bytes: 42,
        }],
    };
    let out = service
        .handle(conn, Message::AccessObservations(Box::new(batch)), T0 + 6)
        .await
        .unwrap();
    let ack = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::AccessObservationAck(ack) => Some(ack.clone()),
            _ => None,
        })
        .expect("observation ack");
    assert!(ack.accepted);
    assert_eq!(ack.batch_id, 7);
    assert_eq!(service.store().node_ingest_backlog().await.unwrap(), 1);

    service.tick(T0 + 7).await.unwrap();
    assert_eq!(service.store().node_ingest_backlog().await.unwrap(), 0);
    let summary = service
        .store()
        .subscription_observations(SUB, 0, 10, 10)
        .await
        .unwrap();
    assert_eq!(summary.ip_access_windows.len(), 1);
    assert_eq!(
        summary.ip_access_windows[0].ip,
        "198.51.100.7".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(summary.ip_access_windows[0].bytes, 42);
}

#[sqlx::test(migrations = "./migrations")]
async fn observation_ready_is_not_sent_to_legacy_nodes(pool: sqlx::PgPool) {
    let mut service = make_service(pool, key());
    let conn = service.connect();
    let out = service
        .handle(
            conn,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id: node_a(),
                epoch: EPOCH_A,
                software_version: "test".into(),
                auth_token: "test-token".into(),
            }),
            T0,
        )
        .await
        .unwrap();
    assert!(
        out.iter()
            .all(|(_, message)| !matches!(message, Message::ObservationReady))
    );
}
