//! Durable master service tests against Postgres.

use std::time::Duration;

use muv::MasterKey;
use sheed_billing::{Amount, GB, Quota, Schedule};
use sheed_control::{
    Assign, ConnectionId, ErrorCode, Heartbeat, Hello, LEASE_FEATURE, LOG_INGEST_FEATURE,
    MasterConfig, Message, MetricRollup, MetricsAck, MetricsBatch, NodeCapabilities, NodeHealth,
    NodeId, NodeIngestBatch, NodeLogEntry, NodeMetrics, NodeStateReport, PROTOCOL_VERSION, Report,
    ReportEntry, RouteMetrics, Snapshot,
};
use sheed_master::{MasterService, PeerIdentity, ServiceEvent};
use sheed_store::{
    InboundInput, InboundUserInput, OutboundInput, PgStore, RedeemOutcome, RedeemTarget,
    RequestContext, UserTemplateInput,
};

const T0: u64 = 1_800_000_000;
fn node_a() -> NodeId {
    NodeId::from(1u128)
}
fn node_b() -> NodeId {
    NodeId::from(2u128)
}
fn node_c() -> NodeId {
    NodeId::from(7u128)
}
const EPOCH_A: u64 = 7;
const EPOCH_B: u64 = 8;
const SUB: u64 = 42;

fn key() -> MasterKey {
    MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(19)))
}

fn config() -> MasterConfig {
    MasterConfig {
        report_interval_ms: 1_000,
        heartbeat_interval_ms: 5_000,
        require_node_auth: false,
        ..MasterConfig::default()
    }
}

fn make_service(pool: sqlx::PgPool, key: MasterKey) -> MasterService {
    MasterService::with_store(PgStore::from_pool(pool), key, config())
}

fn quota(gb: u32, hours: u16, priority: u8) -> Quota {
    Quota {
        amount: Amount::Quota { gb },
        schedule: None,
        duration_h: hours,
        device_limit: 0,
        priority,
        burnable: true,
    }
}

fn nightly(gb: u32, hours: u16) -> Quota {
    Quota {
        amount: Amount::Quota { gb },
        schedule: Some(Schedule {
            tz_offset_15m: 14,
            days: 0x7f,
            start_slot: 8,
            end_slot: 28,
        }),
        duration_h: hours,
        device_limit: 0,
        priority: 0,
        burnable: true,
    }
}

fn token(
    key: &MasterKey,
    created_at: u64,
    provider_id: u16,
    order_id: u32,
    package: &Quota,
    expiry_hr: u16,
) -> String {
    let payload = muv::VoucherPayload {
        contract_id: sheed_billing::CONTRACT_ID,
        created_ts: muv::created_ts_at(created_at).unwrap(),
        expiry_hr,
        provider_id,
        product_id: 1,
        order_id,
        order_opts: package.encode().unwrap(),
    };
    muv::issue(key, &payload).unwrap()
}

fn hello_token(node_id: NodeId, epoch: u64, token: &str) -> Message {
    Message::Hello(Hello {
        protocol_version: PROTOCOL_VERSION,
        node_id,
        epoch,
        software_version: "test".into(),
        auth_token: token.to_owned(),
    })
}

fn hello(node_id: NodeId, epoch: u64) -> Message {
    hello_token(node_id, epoch, "test-token")
}

fn auth_config() -> MasterConfig {
    MasterConfig {
        require_node_auth: true,
        ..config()
    }
}

fn report(epoch: u64, seq: u64, bytes: u64) -> Message {
    Message::Report(Report {
        epoch,
        entries: vec![ReportEntry {
            subscription_id: SUB,
            seq,
            bytes,
        }],
    })
}

fn snapshot_for(out: &[(ConnectionId, Message)], conn: ConnectionId) -> Option<Snapshot> {
    out.iter().find_map(|(target, message)| match message {
        Message::Snapshot(snapshot) if *target == conn => Some(snapshot.clone()),
        _ => None,
    })
}

async fn bootstrap(service: &mut MasterService, package: Quota) {
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service.activate(SUB, package, T0).await.unwrap();
    service.assign(node_a(), SUB, T0).await.unwrap();
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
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

#[sqlx::test(migrations = "../sheed-store/migrations")]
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
                settings: serde_json::json!({"interface": {"private_key": "key"}}),
                enabled: true,
                nodes: vec![node_a().to_string()],
                users: vec![InboundUserInput {
                    subscription_id: SUB,
                    credentials: serde_json::json!({"public_key": "peer"}),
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
    assert_eq!(set.generation, 0);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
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

#[sqlx::test(migrations = "../sheed-store/migrations")]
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

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn node_state_is_retained_and_matches_the_sent_policy(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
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
                policy_checksum: sheed_control::policy_checksum(&policy),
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
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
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

#[sqlx::test(migrations = "../sheed-store/migrations")]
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
        10 * GB - 100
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

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn a_window_tick_is_durable(pool: sqlx::PgPool) {
    let key = key();
    let open = T0 + 14 * 3600 + 1800;
    {
        let mut service = make_service(pool.clone(), key.clone());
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
    assert_eq!(persisted.subscription.estimated_remaining_bytes(), 10 * GB);

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_B), open + 1)
        .await
        .unwrap();
    let snapshot = snapshot_for(&out, conn).unwrap();
    assert!(snapshot.enabled);
    assert_eq!(snapshot.remaining_bytes, 10 * GB);
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn redemption_updates_store_and_broadcasts(pool: sqlx::PgPool) {
    let key = key();
    let mut service = make_service(pool, key.clone());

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

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn two_blue_green_services_converge_via_notifications(pool: sqlx::PgPool) {
    let key = key();
    let mut blue = make_service(pool.clone(), key.clone());
    let mut green = make_service(pool.clone(), key.clone());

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

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn assignments_survive_restart_and_unassign_persists(pool: sqlx::PgPool) {
    let key = key();
    {
        let mut service = make_service(pool.clone(), key.clone());
        bootstrap(&mut service, quota(10, 720, 0)).await;
        service
            .unassign(node_a(), SUB, sheed_control::UnassignReason::Revoked)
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

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn inserting_activating_and_crediting_persist(pool: sqlx::PgPool) {
    let key = key();
    {
        let mut service = make_service(pool.clone(), key.clone());
        service.insert_empty_subscription(9, T0).await.unwrap();
        service
            .activate(
                9,
                Quota {
                    amount: Amount::Roaming { centi_per_gb: 500 },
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
        service.credit(9, 1_000, T0 + 1).await.unwrap();
    }

    let service = make_service(pool, key);
    let persisted = service.store().load_subscription(9).await.unwrap().unwrap();
    assert_eq!(persisted.subscription.balance_centi(), 1_000);
    assert_eq!(persisted.subscription.quotas().len(), 1);
    assert!(persisted.subscription.active().is_some());
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn a_reconnected_node_replaces_its_old_session(pool: sqlx::PgPool) {
    let mut service = make_service(pool, key());
    bootstrap(&mut service, quota(10, 720, 0)).await;
    let first = service.connect();
    let _ = service
        .handle(first, hello(node_a(), EPOCH_A), T0)
        .await
        .unwrap();
    let second = service.connect();
    let out = service
        .handle(second, hello(node_a(), EPOCH_B), T0 + 1)
        .await
        .unwrap();
    assert!(
        out.iter()
            .any(|(target, message)| *target == first && matches!(message, Message::Error(_)))
    );
    assert_eq!(service.connection_for(node_a()), Some(second));
    service.disconnect(first);
    assert_eq!(service.connection_for(node_a()), Some(second));
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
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

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn assignments_carry_request_ids_to_control_messages_and_journal(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();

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

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn subscription_change_carries_request_id_to_snapshot_and_journal(pool: sqlx::PgPool) {
    let mut service = make_service(pool, key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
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

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn exhausted_package_blackholes_only_its_routes(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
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
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node_a().to_string()],
                users: vec![],
            },
            T0,
        )
        .await
        .unwrap();
    let vip_out = service
        .store()
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "vip".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node_a().to_string()],
            },
            T0,
        )
        .await
        .unwrap();
    let std_out = service
        .store()
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "standard".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node_a().to_string()],
            },
            T0,
        )
        .await
        .unwrap();
    let package = |name: &str, outbound: &str| UserTemplateInput {
        template_id: None,
        name: name.into(),
        description: String::new(),
        enabled: true,
        quota_gb: 1,
        duration_h: 0,
        device_limit: 0,
        burnable: false,
        inbound_ids: vec![inbound.id.clone()],
        outbound_ids: vec![outbound.to_owned()],
    };
    let vip = service
        .store()
        .upsert_user_template(package("vip", &vip_out.id), T0)
        .await
        .unwrap();
    let standard = service
        .store()
        .upsert_user_template(package("standard", &std_out.id), T0)
        .await
        .unwrap();
    service.assign(node_a(), SUB, T0).await.unwrap();
    service.activate(SUB, quota(1, 720, 0), T0).await.unwrap();
    service.activate(SUB, quota(1, 720, 0), T0).await.unwrap();
    service
        .store()
        .add_package(SUB, &vip.template_id, Some(0), "vip-token", T0)
        .await
        .unwrap();
    service
        .store()
        .add_package(SUB, &standard.template_id, Some(1), "standard-token", T0)
        .await
        .unwrap();
    service
        .store()
        .set_subscription_route(SUB, None, &vip_out.id, T0)
        .await
        .unwrap();
    service
        .store()
        .set_subscription_route(SUB, Some(&inbound.id), &std_out.id, T0)
        .await
        .unwrap();

    let routes = service.store().routes_for_node(node_a()).await.unwrap();
    let vip_mark = routes
        .iter()
        .find(|route| route.outbound_id == vip_out.id)
        .unwrap()
        .fwmark;
    let std_mark = routes
        .iter()
        .find(|route| route.outbound_id == std_out.id)
        .unwrap()
        .fwmark;
    assert_eq!(
        routes
            .iter()
            .find(|route| route.outbound_id == vip_out.id)
            .unwrap()
            .quota_ids,
        vec![Some(0)]
    );
    assert_eq!(
        routes
            .iter()
            .find(|route| route.outbound_id == vip_out.id)
            .unwrap()
            .quota_ids,
        vec![Some(0)]
    );
    assert_eq!(
        routes
            .iter()
            .find(|route| route.outbound_id == std_out.id)
            .unwrap()
            .quota_ids,
        vec![Some(1)]
    );

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0 + 10)
        .await
        .unwrap();
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref()),
            _ => None,
        })
        .expect("desired policy");
    assert!(
        !policy
            .routes
            .iter()
            .find(|route| route.fwmark == vip_mark)
            .unwrap()
            .blackhole,
        "fresh package must stay routed"
    );

    // Burning the VIP package exhausts only its billing balance.
    service.burn_quota(SUB, 0, T0 + 10).await.unwrap();

    // A fresh session re-plans the node against the burned package.
    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A + 1), T0 + 20)
        .await
        .unwrap();
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref()),
            _ => None,
        })
        .expect("re-planned policy");
    let vip_route = policy
        .routes
        .iter()
        .find(|route| route.fwmark == vip_mark)
        .expect("vip route");
    let std_route = policy
        .routes
        .iter()
        .find(|route| route.fwmark == std_mark)
        .expect("standard route");
    assert!(vip_route.blackhole, "exhausted package must blackhole");
    assert!(!std_route.blackhole, "other package must stay routed");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn direct_quota_top_up_unblocks_an_exhausted_package_route(pool: sqlx::PgPool) {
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
    let package = service
        .store()
        .upsert_user_template(
            UserTemplateInput {
                template_id: None,
                name: "legacy".into(),
                description: String::new(),
                enabled: true,
                quota_gb: 1,
                duration_h: 0,
                device_limit: 0,
                burnable: true,
                inbound_ids: vec![],
                outbound_ids: vec![outbound.id.clone()],
            },
            T0,
        )
        .await
        .unwrap();
    service.assign(node_a(), SUB, T0).await.unwrap();
    service.activate(SUB, quota(1, 720, 0), T0).await.unwrap();
    service
        .store()
        .add_package(SUB, &package.template_id, Some(0), "legacy-token", T0)
        .await
        .unwrap();
    service
        .store()
        .set_subscription_route(SUB, None, &outbound.id, T0)
        .await
        .unwrap();
    service.burn_quota(SUB, 0, T0 + 1).await.unwrap();

    // A direct activate_quota package has no catalog outbound binding. It must
    // still top up the subscription instead of leaving the route tied to the
    // old exhausted grant.
    service
        .activate(SUB, quota(100, 720, 10), T0 + 2)
        .await
        .unwrap();

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0 + 10)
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
    assert!(
        !route.blackhole,
        "direct quota top-up must unblock the route"
    );
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn a_later_package_with_the_same_outbound_keeps_the_route_open(pool: sqlx::PgPool) {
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
    let package = |name: &str| UserTemplateInput {
        template_id: None,
        name: name.into(),
        description: String::new(),
        enabled: true,
        quota_gb: 1,
        duration_h: 0,
        device_limit: 0,
        burnable: true,
        inbound_ids: vec![],
        outbound_ids: vec![outbound.id.clone()],
    };
    let first = service
        .store()
        .upsert_user_template(package("first"), T0)
        .await
        .unwrap();
    let second = service
        .store()
        .upsert_user_template(package("second"), T0 + 1)
        .await
        .unwrap();
    service.assign(node_a(), SUB, T0).await.unwrap();
    service.activate(SUB, quota(1, 720, 0), T0).await.unwrap();
    service
        .store()
        .add_package(SUB, &first.template_id, Some(0), "first-token", T0)
        .await
        .unwrap();
    service
        .activate(SUB, quota(1, 720, 0), T0 + 1)
        .await
        .unwrap();
    service
        .store()
        .add_package(SUB, &second.template_id, Some(1), "second-token", T0 + 1)
        .await
        .unwrap();
    service
        .store()
        .set_subscription_route(SUB, None, &outbound.id, T0)
        .await
        .unwrap();
    service.burn_quota(SUB, 0, T0 + 2).await.unwrap();

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0 + 10)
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
    assert!(
        !route.blackhole,
        "a later package allowing the same outbound must keep the route open"
    );
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn exhausting_one_package_leaves_other_subscriptions_routed(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    for subscription in [SUB, 43] {
        service
            .insert_empty_subscription(subscription, T0)
            .await
            .unwrap();
    }
    service
        .store()
        .upsert_node(node_a(), "token", [5u8; 32], T0)
        .await
        .unwrap();

    let mut routes = Vec::new();
    for (subscription, name) in [(SUB, "vip"), (43, "standard")] {
        let outbound = service
            .store()
            .upsert_outbound(
                OutboundInput {
                    id: None,
                    name: name.into(),
                    protocol: "direct".into(),
                    settings: serde_json::json!({}),
                    enabled: true,
                    nodes: vec![node_a().to_string()],
                },
                T0,
            )
            .await
            .unwrap();
        let package = service
            .store()
            .upsert_user_template(
                UserTemplateInput {
                    template_id: None,
                    name: format!("{name}-package"),
                    description: String::new(),
                    enabled: true,
                    quota_gb: 1,
                    duration_h: 0,
                    device_limit: 0,
                    burnable: false,
                    inbound_ids: vec![],
                    outbound_ids: vec![outbound.id.clone()],
                },
                T0,
            )
            .await
            .unwrap();
        service.assign(node_a(), subscription, T0).await.unwrap();
        service
            .activate(subscription, quota(1, 720, 0), T0)
            .await
            .unwrap();
        service
            .store()
            .add_package(
                subscription,
                &package.template_id,
                Some(0),
                "package-token",
                T0,
            )
            .await
            .unwrap();
        service
            .store()
            .set_subscription_route(subscription, None, &outbound.id, T0)
            .await
            .unwrap();
        routes.push(outbound.id);
    }

    let routes = service.store().routes_for_node(node_a()).await.unwrap();
    let vip_mark = routes
        .iter()
        .find(|route| route.subscription_id == SUB)
        .unwrap()
        .fwmark;
    let standard_mark = routes
        .iter()
        .find(|route| route.subscription_id == 43)
        .unwrap()
        .fwmark;

    // Only the first subscription's quota is exhausted.
    service.burn_quota(SUB, 0, T0 + 10).await.unwrap();

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0 + 10)
        .await
        .unwrap();
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref()),
            _ => None,
        })
        .expect("desired policy");
    assert!(
        policy
            .routes
            .iter()
            .find(|route| route.fwmark == vip_mark)
            .unwrap()
            .blackhole
    );
    assert!(
        !policy
            .routes
            .iter()
            .find(|route| route.fwmark == standard_mark)
            .unwrap()
            .blackhole,
        "an unrelated subscription must stay routed"
    );
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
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

#[sqlx::test(migrations = "../sheed-store/migrations")]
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

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn lease_tracks_the_active_schedule_window(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service
        .store()
        .upsert_node(node_a(), "token-a", [5u8; 32], T0)
        .await
        .unwrap();
    let package = nightly(10, 720);
    let schedule = package.schedule.unwrap();
    bootstrap(&mut service, package).await;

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
    assert!(active.expires_at() > close);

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

#[sqlx::test(migrations = "../sheed-store/migrations")]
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
        "INSERT INTO packages
            (package_id, subscription_id, template_id, token, created_at, revoked,
             name, description, quota_gb, duration_h, device_limit, burnable)
         VALUES ('p1', $1, 't1', 'token-secret', 1, FALSE,
                 'Package', 'Desc', 10, 720, 2, TRUE)",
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
            Message::ReplicaHello(sheed_replica::ReplicaHello {
                have_generation: 0,
                resume_generation: 0,
                resume_offset: 0,
            }),
            T0 + 1,
        )
        .await
        .unwrap();
    let manifest = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::ReplicaManifest(manifest) => Some(manifest.clone()),
            _ => None,
        })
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
                Message::ReplicaAck(sheed_replica::ReplicaAck {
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
            Message::ReplicaAck(sheed_replica::ReplicaAck {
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

    let mut packages = Vec::new();
    let mut pages = Vec::new();
    sheed_replica::decode_snapshot(payload.as_slice(), |record| {
        match record {
            sheed_replica::SnapshotRecord::Package(package) => packages.push(package),
            sheed_replica::SnapshotRecord::Page(page) => pages.push(page),
            sheed_replica::SnapshotRecord::Template(_) => {}
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0].package_id, "p1");
    assert_eq!(
        packages[0].token_hash,
        sheed_replica::token_hash("token-secret")
    );
    assert_eq!(pages.len(), 1);
    assert!(pages[0].settings.contains("Replica"));

    sqlx::query("UPDATE packages SET name = 'Renamed' WHERE package_id = 'p1'")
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
        sheed_store::ReplicaUpdate::Delta(delta) => {
            assert_eq!(delta.packages.len(), 1, "direct delta: {changes:?}");
        }
        other => panic!("expected delta, got {other:?}"),
    }
    let out = service
        .handle(
            conn,
            Message::ReplicaHello(sheed_replica::ReplicaHello {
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
    assert_eq!(delta.packages.len(), 1);
    assert_eq!(delta.packages[0].name, "Renamed");

    sqlx::query("UPDATE packages SET revoked = TRUE WHERE package_id = 'p1'")
        .execute(&pool)
        .await
        .unwrap();
    let out = service
        .handle(
            conn,
            Message::ReplicaHello(sheed_replica::ReplicaHello {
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
        .expect("replica revoke delta");
    assert_eq!(delta.deletes, vec!["p1".to_owned()]);
}
