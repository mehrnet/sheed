use super::*;

#[sqlx::test(migrations = "./migrations")]
async fn two_blue_green_services_converge_via_notifications(pool: sqlx::PgPool) {
    let key = key();
    let mut blue = make_service(pool.clone(), key.clone());
    let mut green = make_service(pool.clone(), key.clone());

    for node in [node_a(), node_b()] {
        blue.store()
            .upsert_node(node, "token", [5u8; 32], T0)
            .await
            .unwrap();
    }
    blue.insert_empty_subscription(SUB, T0).await.unwrap();
    blue.activate(SUB, quota(10, 720, 0), T0).await.unwrap();
    blue.assign(node_a(), SUB, T0).await.unwrap();
    blue.assign(node_b(), SUB, T0).await.unwrap();

    let mut listener = blue.store().listener().await.unwrap();
    let blue_conn = blue.connect();
    let green_conn = green.connect();
    let _ = blue
        .handle(blue_conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    let green_initial = green
        .handle(green_conn, hello(node_b(), EPOCH_B), T0)
        .await
        .unwrap();
    assert_eq!(
        snapshot_for(&green_initial, green_conn)
            .unwrap()
            .remaining_bytes,
        10 * GB
    );

    let _ = blue
        .handle(blue_conn, report(EPOCH_A, 1, 100), T0 + 1)
        .await
        .unwrap();

    let notification = tokio::time::timeout(Duration::from_secs(2), listener.recv())
        .await
        .expect("notification timed out")
        .unwrap();
    let event = ServiceEvent::from_notification(notification.channel(), notification.payload())
        .expect("known event");
    let out = green.handle_event(event, T0 + 1).await.unwrap();
    let snapshot = snapshot_for(&out, green_conn).unwrap();
    assert_eq!(snapshot.remaining_bytes, 10 * GB - 100);
    assert_eq!(snapshot.acked_report_seq, 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn assignments_survive_restart_and_unassign_persists(pool: sqlx::PgPool) {
    let key = key();
    {
        let mut service = make_service(pool.clone(), key.clone());
        bootstrap(&mut service, quota(10, 720, 0)).await;
        service
            .unassign(node_a(), SUB, sheed::control::UnassignReason::Revoked)
            .await
            .unwrap();
    }

    let mut service = make_service(pool.clone(), key.clone());
    assert!(
        service
            .store()
            .assignments_for(node_a())
            .await
            .unwrap()
            .is_empty()
    );

    service.assign(node_a(), SUB, T0 + 1).await.unwrap();
    drop(service);
    let service = make_service(pool, key);
    assert_eq!(
        service.store().assignments_for(node_a()).await.unwrap(),
        vec![SUB]
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn inserting_and_activating_persist(pool: sqlx::PgPool) {
    let key = key();
    {
        let mut service = make_service(pool.clone(), key.clone());
        service.insert_empty_subscription(9, T0).await.unwrap();
        service
            .activate(
                9,
                Quota {
                    gb: 10,
                    schedule: None,
                    duration_h: 720,
                    device_limit: 0,
                    priority: 0,
                    burnable: false,
                },
                T0,
            )
            .await
            .unwrap();
    }

    let service = make_service(pool, key);
    let persisted = service.store().load_subscription(9).await.unwrap().unwrap();
    assert_eq!(persisted.subscription.quotas().len(), 1);
    assert!(persisted.subscription.active().is_some());
}

#[sqlx::test(migrations = "./migrations")]
async fn a_reconnected_node_replaces_its_old_session(pool: sqlx::PgPool) {
    let mut service = make_service(pool, key());
    bootstrap(&mut service, quota(10, 720, 0)).await;
    let first = service.connect();
    let _ = service
        .handle(first, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    service
        .handle(
            first,
            Message::NodeMetrics(Box::new(NodeMetrics {
                node_id: node_a(),
                epoch: EPOCH_A,
                boot_id: "old-boot".into(),
                seq: 1,
                sampled_at: T0,
                health: NodeHealth::default(),
                cores: Vec::new(),
                routes: Vec::new(),
            })),
            T0,
        )
        .await
        .unwrap();
    assert!(service.node_metrics(node_a()).is_some());
    let second = service.connect();
    let out = service
        .handle(second, hello(node_a(), EPOCH_B), T0 + 1)
        .await
        .unwrap();
    assert!(
        service.node_metrics(node_a()).is_none(),
        "replacing a session must clear stale per-node live state"
    );
    assert!(
        out.iter()
            .any(|(target, message)| *target == first && matches!(message, Message::Error(_)))
    );
    assert_eq!(service.connection_for(node_a()), Some(second));
    service.disconnect(first);
    assert_eq!(service.connection_for(node_a()), Some(second));
}

#[sqlx::test(migrations = "./migrations")]
async fn revoking_a_node_invalidates_its_active_session(pool: sqlx::PgPool) {
    let mut service = make_service(pool, key());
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
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::Welcome(_)))
    );
    assert_eq!(service.connection_for(node_a()), Some(conn));
    service
        .handle(
            conn,
            Message::NodeMetrics(Box::new(NodeMetrics {
                node_id: node_a(),
                epoch: EPOCH_A,
                boot_id: "revoked-boot".into(),
                seq: 1,
                sampled_at: T0,
                health: NodeHealth::default(),
                cores: Vec::new(),
                routes: Vec::new(),
            })),
            T0,
        )
        .await
        .unwrap();
    assert!(service.node_metrics(node_a()).is_some());

    service
        .store()
        .set_node_revoked(node_a(), true)
        .await
        .unwrap();
    let event =
        ServiceEvent::from_notification(sheed::store::NODE_SESSION_CHANNEL, &node_a().to_string())
            .expect("node session invalidation event");
    let out = service.handle_event(event, T0 + 1).await.unwrap();
    assert!(out.iter().any(|(target, message)| {
        *target == conn
            && matches!(
                message,
                Message::Error(error) if error.code == ErrorCode::Unauthorized
            )
    }));
    assert_eq!(service.connection_for(node_a()), None);
    assert!(
        service.node_metrics(node_a()).is_none(),
        "session invalidation must clear stale per-node live state"
    );

    // Revoked nodes cannot reconnect even when node authentication is off.
    let next = service.connect();
    let out = service
        .handle(next, hello(node_a(), EPOCH_B), T0 + 2)
        .await
        .unwrap();
    assert!(out.iter().any(|(_, message)| matches!(
        message,
        Message::Error(error) if error.code == ErrorCode::Unauthorized
    )));
    assert_eq!(service.connection_for(node_a()), None);
}

#[sqlx::test(migrations = "./migrations")]
async fn stale_node_session_invalidation_keeps_a_reconnected_session(pool: sqlx::PgPool) {
    let mut service = make_service(pool, key());
    service
        .store()
        .upsert_node(node_a(), "old-secret", [5u8; 32], T0)
        .await
        .unwrap();
    let old = service.connect();
    service
        .handle(old, hello_token(node_a(), EPOCH_A, "old-secret"), T0)
        .await
        .unwrap();
    assert_eq!(service.connection_for(node_a()), Some(old));

    service
        .store()
        .upsert_node(node_a(), "new-secret", [6u8; 32], T0 + 1)
        .await
        .unwrap();
    let new = service.connect();
    let out = service
        .handle(new, hello_token(node_a(), EPOCH_B, "new-secret"), T0 + 2)
        .await
        .unwrap();
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::Welcome(_)))
    );
    assert_eq!(service.connection_for(node_a()), Some(new));

    let out = service
        .handle_event(ServiceEvent::NodeSessionInvalidated(node_a()), T0 + 3)
        .await
        .unwrap();
    assert!(out.is_empty());
    assert_eq!(service.connection_for(node_a()), Some(new));
}

#[sqlx::test(migrations = "./migrations")]
async fn revalidating_a_rotated_node_session_clears_live_state(pool: sqlx::PgPool) {
    let key = key();
    let store = PgStore::from_pool(pool);
    let fingerprint = [7u8; 32];
    store
        .upsert_node(node_a(), "old-secret", fingerprint, T0)
        .await
        .unwrap();
    let mut service = MasterService::with_store(store.clone(), key, auth_config());
    let conn = service.connect_peer(PeerIdentity::Certificate(fingerprint));
    let out = service
        .handle(conn, hello_token(node_a(), EPOCH_A, "old-secret"), T0)
        .await
        .unwrap();
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::Welcome(_)))
    );
    service
        .handle(
            conn,
            Message::NodeMetrics(Box::new(NodeMetrics {
                node_id: node_a(),
                epoch: EPOCH_A,
                boot_id: "rotated-boot".into(),
                seq: 1,
                sampled_at: T0,
                health: NodeHealth::default(),
                cores: Vec::new(),
                routes: Vec::new(),
            })),
            T0,
        )
        .await
        .unwrap();
    assert!(service.node_metrics(node_a()).is_some());

    store
        .upsert_node(node_a(), "new-secret", fingerprint, T0 + 1)
        .await
        .unwrap();
    let out = service
        .handle(
            conn,
            Message::NodeMetrics(Box::new(NodeMetrics {
                node_id: node_a(),
                epoch: EPOCH_A,
                boot_id: "rotated-boot".into(),
                seq: 2,
                sampled_at: T0 + 1,
                health: NodeHealth::default(),
                cores: Vec::new(),
                routes: Vec::new(),
            })),
            T0 + 1,
        )
        .await
        .unwrap();
    assert!(out.iter().any(|(target, message)| {
        *target == conn
            && matches!(
                message,
                Message::Error(error) if error.code == ErrorCode::Unauthorized
            )
    }));
    assert_eq!(service.connection_for(node_a()), None);
    assert!(
        service.node_metrics(node_a()).is_none(),
        "revalidation must clear stale per-node live state"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn node_authentication_binds_certificate_and_token(pool: sqlx::PgPool) {
    let key = key();
    let store = PgStore::from_pool(pool);
    let fingerprint = [7u8; 32];
    store
        .upsert_node(node_c(), "secret", fingerprint, T0)
        .await
        .unwrap();
    let mut service = MasterService::with_store(store.clone(), key, auth_config());

    let conn = service.connect_peer(PeerIdentity::Certificate(fingerprint));
    let out = service
        .handle(conn, hello_token(node_c(), EPOCH_A, "secret"), T0)
        .await
        .unwrap();
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::Welcome(_)))
    );

    let conn = service.connect_peer(PeerIdentity::Certificate(fingerprint));
    let out = service
        .handle(conn, hello_token(node_c(), EPOCH_B, "wrong"), T0 + 1)
        .await
        .unwrap();
    assert!(out.iter().any(|(_, message)| matches!(
        message,
        Message::Error(error) if error.code == ErrorCode::Unauthorized
    )));

    let conn = service.connect();
    let out = service
        .handle(conn, hello_token(node_c(), EPOCH_B, "secret"), T0 + 2)
        .await
        .unwrap();
    assert!(out.iter().any(|(_, message)| matches!(
        message,
        Message::Error(error) if error.code == ErrorCode::Unauthorized
    )));

    store.set_node_revoked(node_c(), true).await.unwrap();
    let conn = service.connect_peer(PeerIdentity::Certificate(fingerprint));
    let out = service
        .handle(conn, hello_token(node_c(), EPOCH_B, "secret"), T0 + 3)
        .await
        .unwrap();
    assert!(out.iter().any(|(_, message)| matches!(
        message,
        Message::Error(error) if error.code == ErrorCode::Unauthorized
    )));
}

#[sqlx::test(migrations = "./migrations")]
async fn assignments_carry_request_ids_to_control_messages_and_journal(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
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
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::Welcome(_)))
    );

    let store = service.store().clone();
    store
        .enqueue_job(
            "assignment.set",
            serde_json::json!({
                "subscription_id": SUB,
                "node_ids": [node_a().to_string()],
            }),
            Some("root"),
            Some("req-trace-1"),
            T0 + 1,
        )
        .await
        .unwrap();
    assert_eq!(store.process_jobs(T0 + 2).await.unwrap(), 1);

    let out = service
        .handle_event(ServiceEvent::AssignmentsChanged(node_a()), T0 + 3)
        .await
        .unwrap();
    let assign = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Assign(assign) => Some(assign),
            _ => None,
        })
        .expect("assign message");
    assert_eq!(assign.request_id.as_deref(), Some("req-trace-1"));
    let snapshot = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Snapshot(snapshot) => Some(snapshot),
            _ => None,
        })
        .expect("snapshot message");
    assert_eq!(snapshot.request_id.as_deref(), Some("req-trace-1"));

    let (entries, _) = store
        .list_journal(
            Some("system"),
            None,
            Some("Control dispatch"),
            None,
            Some("req-trace-1"),
            None,
            None,
            20,
            None,
        )
        .await
        .unwrap();
    assert!(entries.iter().any(|entry| {
        entry.message == "Control dispatch"
            && entry.request_id.as_deref() == Some("req-trace-1")
            && entry.source_id.as_deref() == Some(&node_a().to_string())
    }));
}

#[test]
fn subscription_notification_carries_request_id() {
    assert_eq!(
        ServiceEvent::from_notification("sheed_subscription", "42:5:req-credit-1"),
        Some(ServiceEvent::SubscriptionChanged {
            subscription_id: 42,
            request_id: Some("req-credit-1".into()),
        })
    );
    assert_eq!(
        ServiceEvent::from_notification("sheed_subscription", "42:5"),
        Some(ServiceEvent::SubscriptionChanged {
            subscription_id: 42,
            request_id: None,
        })
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn subscription_change_carries_request_id_to_snapshot_and_journal(pool: sqlx::PgPool) {
    let mut service = make_service(pool, key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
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
        .store()
        .save_assignment(node_a(), SUB)
        .await
        .unwrap();
    service
        .store()
        .record_request_context(
            &RequestContext {
                request_id: Some("req-credit-1".into()),
                actor: Some("root".into()),
                actor_ip: Some("203.0.113.9".into()),
                user_agent: Some("sheed-cli/0.1".into()),
                client_type: Some("cli".into()),
                client_version: Some("0.1.0".into()),
            },
            T0,
        )
        .await
        .unwrap();

    let out = service
        .handle_event(
            ServiceEvent::SubscriptionChanged {
                subscription_id: SUB,
                request_id: Some("req-credit-1".into()),
            },
            T0 + 1,
        )
        .await
        .unwrap();
    let snapshot = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Snapshot(snapshot) => Some(snapshot),
            _ => None,
        })
        .expect("snapshot message");
    assert_eq!(snapshot.request_id.as_deref(), Some("req-credit-1"));
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::Policy(_))),
        "subscription changes must refresh the node policy"
    );

    let (entries, _) = service
        .store()
        .list_journal(
            Some("system"),
            None,
            Some("Snapshot dispatch"),
            None,
            Some("req-credit-1"),
            None,
            None,
            20,
            None,
        )
        .await
        .unwrap();
    assert!(entries.iter().any(|entry| {
        entry.message == "Snapshot dispatch"
            && entry.request_id.as_deref() == Some("req-credit-1")
            && entry
                .context
                .as_ref()
                .and_then(|value| value.get("subscription_id"))
                == Some(&serde_json::json!(SUB))
    }));
}

#[sqlx::test(migrations = "./migrations")]
async fn missed_notifications_are_reconciled_from_durable_state(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service.activate(SUB, quota(10, 720, 0), T0).await.unwrap();
    service.insert_empty_subscription(43, T0).await.unwrap();
    service
        .store()
        .upsert_node(node_a(), "token", [5u8; 32], T0)
        .await
        .unwrap();
    service.assign(node_a(), SUB, T0).await.unwrap();

    let conn = service.connect();
    let initial = service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    let initial_version = snapshot_for(&initial, conn).unwrap().version;

    // Missed subscription change: activate directly through the store without
    // delivering ServiceEvent::SubscriptionChanged.
    service
        .store()
        .activate(SUB, quota(5, 720, 10), T0 + 1)
        .await
        .unwrap();
    let out = service.tick(T0 + 2).await.unwrap();
    let snapshot = snapshot_for(&out, conn).expect("reconciled snapshot");
    assert!(snapshot.version > initial_version, "{snapshot:?}");

    // Missed assignment notification: persist the row and rely on tick.
    service.store().save_assignment(node_a(), 43).await.unwrap();
    let out = service.tick(T0 + 3).await.unwrap();
    assert!(out.iter().any(|(target, message)| {
        *target == conn
            && matches!(message, Message::Assign(assign) if assign.subscription_id == 43)
    }));
    assert!(out.iter().any(|(target, message)| {
        *target == conn
            && matches!(
                message,
                Message::Snapshot(snapshot) if snapshot.subscription_id == 43
            )
    }));

    // Missed node sync after an inbound change is caught by policy checksum
    // reconciliation.
    let inbound = service
        .store()
        .upsert_inbound(
            InboundInput {
                id: Some("reconcile-inbound".into()),
                name: "reconcile".into(),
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
                users: vec![],
            },
            T0 + 4,
        )
        .await
        .unwrap();
    let out = service.tick(T0 + 5).await.unwrap();
    let policy = out
        .iter()
        .find_map(|(target, message)| match message {
            Message::Policy(policy) if *target == conn => Some(policy.as_ref()),
            _ => None,
        })
        .expect("reconciled policy");
    assert!(policy.inbounds.iter().any(|item| item.id == inbound.id));

    // Missed session invalidation is rechecked against durable credentials.
    service
        .store()
        .set_node_revoked(node_a(), true)
        .await
        .unwrap();
    let out = service.tick(T0 + 6).await.unwrap();
    assert!(out.iter().any(|(target, message)| {
        *target == conn
            && matches!(
                message,
                Message::Error(error) if error.code == ErrorCode::Unauthorized
            )
    }));
    assert_eq!(service.connection_for(node_a()), None);
}

#[sqlx::test(migrations = "./migrations")]
async fn policy_generations_increase_for_content_changes_and_stay_stable(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service
        .store()
        .upsert_node(node_a(), "token", [5u8; 32], T0)
        .await
        .unwrap();
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service.activate(SUB, quota(10, 720, 0), T0).await.unwrap();
    service.assign(node_a(), SUB, T0).await.unwrap();

    let conn = service.connect();
    let initial = service
        .handle(conn, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    let first = initial
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("initial policy");

    let unchanged = service
        .handle_event(ServiceEvent::NodeSync(node_a()), T0 + 1)
        .await
        .unwrap();
    let same = unchanged
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("replayed policy");
    assert_eq!(
        same.generation, first.generation,
        "unchanged policy content must reuse its generation"
    );

    let mut second_inbound = None;
    for (index, name) in ["policy-a", "policy-b"].into_iter().enumerate() {
        let inbound = service
            .store()
            .upsert_inbound(
                InboundInput {
                    id: Some(name.into()),
                    name: name.into(),
                    protocol: if index == 0 { "wireguard" } else { "amneziawg" }.into(),
                    settings: serde_json::json!({
                        "interface": {
                            "private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM=",
                            "address": format!("10.{}.0.1/24", 66 + index),
                            "listen_port": 51820
                        }
                    }),
                    enabled: true,
                    nodes: vec![node_a().to_string()],
                    users: vec![],
                },
                T0 + 2 + index as u64,
            )
            .await
            .unwrap();
        second_inbound = Some(inbound.id);
    }
    let before_sync = first.generation;
    let changed = service
        .handle_event(ServiceEvent::NodeSync(node_a()), T0 + 5)
        .await
        .unwrap();
    let next = changed
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("changed policy");
    assert!(
        next.generation > before_sync,
        "content change must increase generation: {} -> {}",
        before_sync,
        next.generation
    );

    service.store().delete_inbound("policy-a").await.unwrap();
    if let Some(id) = second_inbound {
        service.store().delete_inbound(&id).await.unwrap();
    }
    let deleted = service
        .handle_event(ServiceEvent::NodeSync(node_a()), T0 + 6)
        .await
        .unwrap();
    let empty = deleted
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref().clone()),
            _ => None,
        })
        .expect("empty policy");
    assert!(empty.inbounds.is_empty());
    assert!(
        empty.generation > next.generation,
        "deleting rows must not decrease the policy generation"
    );
}
