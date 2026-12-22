//! Durable master service tests against Postgres.

use std::time::Duration;

use sheed::billing::{GB, Quota, Schedule};
use sheed::control::{
    Assign, ConnectionId, ErrorCode, Heartbeat, Hello, LEASE_FEATURE, LOG_INGEST_FEATURE,
    MasterConfig, Message, MetricRollup, MetricsAck, MetricsBatch, NodeCapabilities, NodeHealth,
    NodeId, NodeIngestBatch, NodeLogEntry, NodeMetrics, NodeStateReport, PROTOCOL_VERSION, Report,
    ReportEntry, RouteMetrics, Snapshot,
};
use sheed::muv::MasterKey;
use sheed::panel::{MasterService, PeerIdentity, ServiceEvent};
use sheed::store::{
    AccessGroupInput, InboundInput, InboundUserInput, OutboundInput, PgStore,
    ProvisioningTemplateInput, ProvisioningTemplateRecord, RedeemOutcome, RedeemTarget,
    RequestContext,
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

#[allow(clippy::too_many_arguments)]
async fn provisioning_template(
    store: &PgStore,
    name: &str,
    inbound_ids: Vec<String>,
    outbound_ids: Vec<String>,
    quota_gb: u64,
    duration_h: u16,
    device_limit: u8,
    burnable: bool,
    now: u64,
) -> ProvisioningTemplateRecord {
    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: format!("{name} access"),
                description: String::new(),
                enabled: true,
                inbound_ids,
                outbound_ids,
            },
            now,
        )
        .await
        .unwrap();
    store
        .upsert_provisioning_template(
            ProvisioningTemplateInput {
                template_id: None,
                access_group_id: group.access_group_id,
                name: name.to_owned(),
                description: String::new(),
                enabled: true,
                quota_gb,
                duration_h,
                device_limit,
                burnable,
            },
            now,
        )
        .await
        .unwrap()
}

fn make_service(pool: sqlx::PgPool, key: MasterKey) -> MasterService {
    MasterService::with_store(PgStore::from_pool(pool), key, config())
}

fn quota(gb: u32, hours: u16, priority: u8) -> Quota {
    Quota {
        gb,
        schedule: None,
        duration_h: hours,
        device_limit: 0,
        priority,
        burnable: true,
    }
}

fn nightly(gb: u32, hours: u16) -> Quota {
    Quota {
        gb,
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
    quota: &Quota,
    expiry_hr: u16,
) -> String {
    let payload = sheed::muv::VoucherPayload {
        contract_id: sheed::billing::CONTRACT_ID,
        created_ts: sheed::muv::created_ts_at(created_at).unwrap(),
        expiry_hr,
        provider_id,
        product_id: 1,
        order_id,
        order_opts: quota.encode().unwrap(),
    };
    sheed::muv::issue(key, &payload).unwrap()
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

async fn bootstrap(service: &mut MasterService, quota: Quota) {
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service.activate(SUB, quota, T0).await.unwrap();
    service.assign(node_a(), SUB, T0).await.unwrap();
}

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
    assert_eq!(set.generation, 0);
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
    for name in ["allowed", "blocked"] {
        let inbound = service
            .store()
            .upsert_inbound(
                InboundInput {
                    id: None,
                    name: name.into(),
                    protocol: "wireguard".into(),
                    settings: serde_json::json!({"interface": {"private_key": "key"}}),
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

#[sqlx::test(migrations = "./migrations")]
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

#[sqlx::test(migrations = "./migrations")]
async fn redemption_updates_store_and_broadcasts(pool: sqlx::PgPool) {
    let key = key();
    let mut service = make_service(pool, key.clone());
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
        .set_voucher_product(0, 1, &group.access_group_id, T0)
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
async fn exhausted_subscription_blackholes_all_its_routes(pool: sqlx::PgPool) {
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
    let template = provisioning_template(
        service.store(),
        "tier",
        vec![inbound.id.clone()],
        vec![vip_out.id.clone(), std_out.id.clone()],
        1,
        0,
        0,
        true,
        T0,
    )
    .await;
    service.assign(node_a(), SUB, T0).await.unwrap();
    service
        .store()
        .apply_provisioning_template(SUB, &template.template_id, "vip-token", T0)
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
        "fresh subscription must stay routed"
    );
    assert!(
        !policy
            .routes
            .iter()
            .find(|route| route.fwmark == std_mark)
            .unwrap()
            .blackhole,
        "fresh subscription must route every allowed outbound"
    );

    service.burn_quota(SUB, 0, T0 + 10).await.unwrap();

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
    assert!(vip_route.blackhole, "exhausted subscription must blackhole");
    assert!(
        std_route.blackhole,
        "quota exhaustion applies to every route of the subscription"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn direct_quota_top_up_unblocks_an_exhausted_subscription_route(pool: sqlx::PgPool) {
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
    let template = provisioning_template(
        service.store(),
        "legacy",
        vec![],
        vec![outbound.id.clone()],
        1,
        0,
        0,
        true,
        T0,
    )
    .await;
    service.assign(node_a(), SUB, T0).await.unwrap();
    service
        .store()
        .apply_provisioning_template(SUB, &template.template_id, "legacy-token", T0)
        .await
        .unwrap();
    service
        .store()
        .set_subscription_route(SUB, None, &outbound.id, T0)
        .await
        .unwrap();
    service.burn_quota(SUB, 0, T0 + 1).await.unwrap();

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

#[sqlx::test(migrations = "./migrations")]
async fn a_later_quota_top_up_keeps_the_route_open(pool: sqlx::PgPool) {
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
    let template = provisioning_template(
        service.store(),
        "first",
        vec![],
        vec![outbound.id.clone()],
        1,
        0,
        0,
        true,
        T0,
    )
    .await;
    service.assign(node_a(), SUB, T0).await.unwrap();
    service
        .store()
        .apply_provisioning_template(SUB, &template.template_id, "first-token", T0)
        .await
        .unwrap();
    service
        .activate(SUB, quota(1, 720, 0), T0 + 1)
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
        "a later quota on the same subscription must keep the route open"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn exhausting_one_subscription_leaves_other_subscriptions_routed(pool: sqlx::PgPool) {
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
        let template = provisioning_template(
            service.store(),
            &format!("{name}-template"),
            vec![],
            vec![outbound.id.clone()],
            1,
            0,
            0,
            true,
            T0,
        )
        .await;
        service.assign(node_a(), subscription, T0).await.unwrap();
        service
            .store()
            .apply_provisioning_template(
                subscription,
                &template.template_id,
                &format!("subscription-token-{subscription}"),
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
            .blackhole
    );
}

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
            sheed::replica::SnapshotRecord::Template(_) => {}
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
