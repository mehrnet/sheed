//! Durable master service tests against Postgres.

mod common;

use common::{nightly, quota, voucher_token as token};
use std::time::Duration;

use sheed::billing::{GB, Quota};
use sheed::control::{
    AccessObservationBatch, AccessObservationRow, Assign, CompactIp, ConnectionId, ErrorCode,
    Heartbeat, Hello, LEASE_FEATURE, LOG_INGEST_FEATURE, MasterConfig, Message, MetricRollup,
    MetricsAck, MetricsBatch, NodeCapabilities, NodeHealth, NodeId, NodeIngestBatch, NodeLogEntry,
    NodeMetrics, NodeStateReport, OBSERVATION_FEATURE, PROTOCOL_VERSION, Report, ReportEntry,
    RouteMetrics, Snapshot,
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
                quota_bytes: (quota_gb > 0).then_some(quota_gb * 1_073_741_824),
                validity_seconds: (quota_gb > 0).then_some(
                    if duration_h == 0 {
                        720
                    } else {
                        u64::from(duration_h)
                    } * 3600,
                ),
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
    service
        .store()
        .upsert_node(node_a(), "test-token", [5u8; 32], T0)
        .await
        .unwrap();
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service.activate(SUB, quota, T0).await.unwrap();
    service.assign(node_a(), SUB, T0).await.unwrap();
}

#[path = "panel_service_cases/convergence.rs"]
mod convergence;
#[path = "panel_service_cases/routes.rs"]
mod routes;
#[path = "panel_service_cases/sessions.rs"]
mod sessions;
#[path = "panel_service_cases/sync.rs"]
mod sync;
