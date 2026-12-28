//! Postgres store tests. Each test gets a fresh migrated database from
//! `#[sqlx::test]`.

mod common;

use common::{nightly, quota, voucher_token as token};
use std::time::Duration;

use serde_json::json;
use sheed::muv::MasterKey;
fn nid(n: u128) -> sheed::id::Id {
    sheed::id::Id::from(n)
}

use sheed::billing::{BillingError, BillingMode, GB, Subscription};
use sheed::store::{
    AccessGroupInput, InboundInput, InboundUserInput, JournalAppend, ListenerGroupInput,
    MetricRollupRow, NODE_SESSION_CHANNEL, NODE_SYNC_CHANNEL, NodeIngestInput, NotificationCursor,
    NotificationFilter, NotificationInput, OutboundInput, PgStore, ProvisioningTemplateInput,
    RedeemOutcome, RedeemTarget, ReportApply, ReportUpdate, RequestContext, SUBSCRIPTION_CHANNEL,
    StoreError, with_request_context,
};

const NOW: u64 = sheed::muv::FIXED_EPOCH + 1_000_000;

fn key() -> MasterKey {
    MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(17)))
}

async fn map_voucher_product(store: &PgStore, provider_id: u16, product_id: u16) -> String {
    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: format!("voucher-{provider_id}-{product_id}"),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![],
                outbound_ids: vec![],
            },
            NOW,
        )
        .await
        .unwrap();
    store
        .set_voucher_product(
            provider_id,
            product_id,
            &group.access_group_id,
            None,
            None,
            NOW,
        )
        .await
        .unwrap();
    group.access_group_id
}

fn subscription() -> Subscription {
    let mut subscription = Subscription::new(7);
    subscription.activate(quota(10, 720, 0), NOW).unwrap();
    subscription.charge(GB);
    subscription
}

#[path = "store_cases/access.rs"]
mod access;
#[path = "store_cases/audit.rs"]
mod audit;
#[path = "store_cases/billing.rs"]
mod billing;
#[path = "store_cases/metrics.rs"]
mod metrics;
#[path = "store_cases/observations.rs"]
mod observations;
