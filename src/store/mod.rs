//! Postgres-authoritative master state.
//!
//! The ledger is not cached as the source of truth. Reports, time ticks, and
//! redemptions each run in a Postgres transaction with row locks, so two
//! master processes can overlap during a blue/green deployment without
//! diverging.
//!
//! `pg_notify` is emitted in the same transaction for:
//!
//! * `sheed_subscription` — `<subscription_id>:<control_version>` changed;
//! * `sheed_assignments` — a node's assignment set changed.
//!
//! Every master process listens and pushes fresh snapshots to its connected
//! nodes, which gives cross-process broadcast during handoff.

use std::collections::{BTreeMap, BTreeSet};

use crate::billing::{
    BillingError, BillingMode, ProviderOrder, RedemptionRecord, Subscription, SubscriptionSnapshot,
    verify_claim,
};
use crate::id::Id;
use crate::muv::MasterKey;
use sha2::{Digest, Sha256};
use sqlx::postgres::{PgListener, PgPool, PgPoolOptions, PgRow, Postgres};
use sqlx::{Row, Transaction};

mod access;
mod access_groups;
mod alerts;
mod assignments;
mod auth;
mod batch;
mod control;
mod guards;
mod inbounds;
mod ingest;
mod jobs;
mod journal;
mod ledger;
mod legacy_snapshot;
mod metrics;
mod nodes;
mod notifications;
mod observations;
mod outbounds;
mod overage;
mod panel;
mod pasarguard;
mod redemption;
mod replica;
mod reports;
mod snapshot;
mod subscription_pages;
mod subscriptions;
mod templates;
mod tokens;
mod totp;
mod types;
mod updates;
mod voucher_limits;
mod voucher_products;
pub use access::AppliedTemplate;
pub use batch::{
    BatchTemplateEntry, BatchTemplateResult, CreatedSubscription, NewSubscriptionInput,
};
pub use ingest::{NodeIngestInput, NodeIngestProcessed, node_ingest_max_rows};
pub use metrics::MetricRollupRow;
pub use observations::{
    IpAccessWindowInput, IpAccessWindowRow, ObservationSummary, UsageWindowRow,
};
pub use panel::PanelAdminSummary;
pub use pasarguard::{
    NewPasarguardUser, PasarguardGroupRecord, PasarguardUserRecord, PasarguardUserUpdate,
    SubscriptionUpdateRecord,
};
pub use redemption::CredentialGenerator;
pub use replica::{ReplicaDeltaData, ReplicaRefresh, ReplicaUpdate};
pub use snapshot::{NodePolicyData, NodePolicyTransaction, ReadSnapshot};
pub use subscription_pages::{
    SubscriptionPageSettings, SubscriptionTemplateRecord, SubscriptionUserPage,
};
pub use totp::TotpState;
pub use types::*;

type CountsCache =
    std::sync::Arc<std::sync::Mutex<Option<(std::time::Instant, BTreeMap<String, u64>, u64)>>>;

#[derive(Clone)]
pub struct PgStore {
    pool: PgPool,
    database_url: Option<String>,
    counts_cache: CountsCache,
}

impl PgStore {
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        let store = Self::connect_without_backfill(url).await?;
        store.backfill_redemption_tokens().await?;
        Ok(store)
    }

    /// Connect and apply migrations without touching legacy redemption rows.
    /// Used by the explicit backfill tooling so it can report the exact count.
    pub async fn connect_without_backfill(url: &str) -> Result<Self, StoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .connect(url)
            .await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Self {
            pool,
            database_url: Some(url.to_owned()),
            counts_cache: std::sync::Arc::new(std::sync::Mutex::new(None)),
        })
    }

    /// Use an already-migrated pool (tests, embedded master).
    pub fn from_pool(pool: PgPool) -> Self {
        Self {
            pool,
            database_url: None,
            counts_cache: std::sync::Arc::new(std::sync::Mutex::new(None)),
        }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub fn database_url(&self) -> Option<&str> {
        self.database_url.as_deref()
    }

    /// Hash and clear any legacy raw voucher tokens in redemption history.
    pub async fn backfill_redemption_tokens(&self) -> Result<u64, StoreError> {
        let mut tx = self.pool.begin().await?;
        let updated = backfill_redemption_tokens_tx(&mut tx).await?;
        tx.commit().await?;
        Ok(updated)
    }

    /// Create a listener for cross-process change notifications.
    pub async fn listener(&self) -> Result<PgListener, StoreError> {
        let mut listener = PgListener::connect_with(&self.pool).await?;
        listener
            .listen_all([
                SUBSCRIPTION_CHANNEL,
                ASSIGNMENTS_CHANNEL,
                NODE_SYNC_CHANNEL,
                NODE_SESSION_CHANNEL,
            ])
            .await?;
        Ok(listener)
    }

    /// Open a consistent, read-only snapshot for a multi-query request.
    pub async fn read_snapshot(&self) -> Result<ReadSnapshot<'_>, StoreError> {
        ReadSnapshot::new(&self.pool).await
    }

    /// Readiness probe: verifies that the pool can execute a trivial query.
    pub async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_existing(
    mut tx: Transaction<'_, Postgres>,
    existing: RedemptionRecord,
    target: RedeemTarget,
    verified: &crate::billing::VerifiedVoucher,
    generator: Option<&redemption::CredentialGenerator<'_>>,
    expected_subscription_token: Option<&str>,
    idempotency: Option<(
        &str,
        &(dyn Fn(&RedeemResult) -> Option<serde_json::Value> + Send + Sync),
    )>,
    idempotency_now: u64,
    now: u64,
) -> Result<RedeemResult, StoreError> {
    let target_id = match target {
        RedeemTarget::Bootstrap | RedeemTarget::BootstrapFor(_) => existing.subscription_id,
        RedeemTarget::TopUp(id) => id,
    };
    if existing.token_hash != verified.token_hash {
        return Err(BillingError::TokenMismatch.into());
    }
    if target_id != existing.subscription_id {
        return Err(BillingError::RedeemedElsewhere.into());
    }
    // Replays also repair credentials/routes missing from legacy or partially
    // provisioned redemptions without consuming another voucher. Read the
    // current group before locking it, then lock the subscription and verify
    // the group did not change under us; a concurrent group switch retries
    // instead of provisioning credentials for the stale group.
    let preview_row = sqlx::query("SELECT access_group_id FROM subscriptions WHERE id = $1")
        .bind(id_i64(existing.subscription_id)?)
        .fetch_optional(&mut *tx)
        .await?;
    let preview_group: Option<String> = match preview_row {
        Some(row) => row.try_get("access_group_id")?,
        None => None,
    };
    if let Some(group) = &preview_group {
        let _ = access_groups::lock_access_group_tx(&mut tx, group).await?;
        access_groups::lock_access_group_scope_tx(&mut tx, group, &[], &[]).await?;
    }
    let row = sqlx::query(
        "SELECT access_group_id, subscription_token
         FROM subscriptions WHERE id = $1 FOR UPDATE",
    )
    .bind(id_i64(existing.subscription_id)?)
    .fetch_optional(&mut *tx)
    .await?;
    let (access_group_id, subscription_token): (Option<String>, Option<String>) = match row {
        Some(row) => (
            row.try_get("access_group_id")?,
            row.try_get("subscription_token")?,
        ),
        None => (None, None),
    };
    if preview_group != access_group_id {
        return Err(StoreError::Conflict(
            "subscription access group changed during redemption replay",
        ));
    }
    if let Some(expected) = expected_subscription_token
        && subscription_token.as_deref() != Some(expected)
    {
        return Err(StoreError::NoSuchAccount(existing.subscription_id));
    }
    if let Some(access_group_id) = &access_group_id
        && access_groups::lock_access_group_tx(&mut tx, access_group_id).await? == Some(true)
    {
        redemption::provision_access_group_tx(
            &mut tx,
            existing.subscription_id,
            access_group_id,
            now,
            generator,
        )
        .await?;
    }
    // Legacy rows may still carry a raw token. Replays opportunistically
    // replace it with the digest so cleanup does not depend only on startup.
    sqlx::query(
        "UPDATE redemptions
         SET token_hash = COALESCE(token_hash, $3), token = NULL
         WHERE provider_id = $1 AND order_id = $2",
    )
    .bind(i32::from(existing.key.provider_id))
    .bind(i64::from(existing.key.order_id))
    .bind(&existing.token_hash[..])
    .execute(&mut *tx)
    .await?;
    let persisted = load_subscription_tx(&mut tx, existing.subscription_id, false)
        .await?
        .ok_or(StoreError::Corrupt(
            "redemption points to a missing subscription",
        ))?;
    let result = RedeemResult {
        outcome: RedeemOutcome::AlreadyRedeemed,
        subscription_id: existing.subscription_id,
        subscription: persisted.subscription,
        control_version: persisted.control_version,
        access_group_id,
        subscription_token,
    };
    redemption::record_redeem_idempotency_tx(&mut tx, idempotency, &result, idempotency_now)
        .await?;
    tx.commit().await?;
    Ok(result)
}

async fn load_subscription_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
    for_update: bool,
) -> Result<Option<PersistedSubscription>, StoreError> {
    let sql = if for_update {
        "SELECT id, control_version, state, next_event_at FROM subscriptions WHERE id = $1 FOR UPDATE"
    } else {
        "SELECT id, control_version, state, next_event_at FROM subscriptions WHERE id = $1"
    };
    let row = sqlx::query(sql)
        .bind(id_i64(subscription_id)?)
        .fetch_optional(&mut **tx)
        .await?;
    row.as_ref().map(decode_subscription).transpose()
}

pub(super) async fn get_redemption_tx(
    tx: &mut Transaction<'_, Postgres>,
    order: ProviderOrder,
) -> Result<Option<RedemptionRecord>, StoreError> {
    let row = sqlx::query(
        "SELECT provider_id, order_id, subscription_id, token, token_hash, redeemed_at
         FROM redemptions WHERE provider_id = $1 AND order_id = $2",
    )
    .bind(i32::from(order.provider_id))
    .bind(i64::from(order.order_id))
    .fetch_optional(&mut **tx)
    .await?;
    row.as_ref().map(decode_redemption).transpose()
}

fn decode_redemption(row: &sqlx::postgres::PgRow) -> Result<RedemptionRecord, StoreError> {
    let subscription_id: i64 = row.try_get("subscription_id")?;
    let token: Option<Vec<u8>> = row.try_get("token")?;
    let token_hash: Option<Vec<u8>> = row.try_get("token_hash")?;
    let redeemed_at: i64 = row.try_get("redeemed_at")?;
    let provider_id: i32 = row.try_get("provider_id")?;
    let order_id: i64 = row.try_get("order_id")?;
    let token_hash: [u8; 32] = match token_hash {
        Some(bytes) => bytes
            .try_into()
            .map_err(|_| StoreError::Corrupt("redemption token hash has the wrong length"))?,
        None => {
            let legacy = token.ok_or(StoreError::Corrupt("redemption has no token digest"))?;
            if legacy.len() != crate::muv::TOKEN_LEN {
                return Err(StoreError::Corrupt("redemption token has the wrong length"));
            }
            let token = std::str::from_utf8(&legacy)
                .map_err(|_| StoreError::Corrupt("legacy redemption token is not UTF-8"))?;
            crate::billing::voucher_token_hash(token)
        }
    };
    Ok(RedemptionRecord {
        key: ProviderOrder {
            provider_id: u16::try_from(provider_id)
                .map_err(|_| StoreError::Corrupt("provider id out of range"))?,
            order_id: u32::try_from(order_id)
                .map_err(|_| StoreError::Corrupt("order id out of range"))?,
        },
        subscription_id: u64_from_i64(subscription_id)?,
        token_hash,
        redeemed_at: u64_from_i64(redeemed_at)?,
    })
}

async fn backfill_redemption_tokens_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<u64, StoreError> {
    let rows = sqlx::query(
        "SELECT provider_id, order_id, token
         FROM redemptions
         WHERE token IS NOT NULL
         ORDER BY provider_id, order_id
         FOR UPDATE",
    )
    .fetch_all(&mut **tx)
    .await?;
    let mut updated = 0u64;
    for row in rows {
        let provider_id: i32 = row.try_get("provider_id")?;
        let order_id: i64 = row.try_get("order_id")?;
        let legacy: Option<Vec<u8>> = row.try_get("token")?;
        let Some(legacy) = legacy else {
            continue;
        };
        if legacy.len() != crate::muv::TOKEN_LEN {
            return Err(StoreError::Corrupt("redemption token has the wrong length"));
        }
        let token = std::str::from_utf8(&legacy)
            .map_err(|_| StoreError::Corrupt("legacy redemption token is not UTF-8"))?;
        let hash = crate::billing::voucher_token_hash(token);
        sqlx::query(
            "UPDATE redemptions
             SET token_hash = $3, token = NULL
             WHERE provider_id = $1 AND order_id = $2",
        )
        .bind(provider_id)
        .bind(order_id)
        .bind(&hash[..])
        .execute(&mut **tx)
        .await?;
        updated = updated.saturating_add(1);
    }
    Ok(updated)
}

pub(super) fn parse_billing_mode(value: &str) -> Result<BillingMode, StoreError> {
    BillingMode::parse(value).map_err(|_| StoreError::Corrupt("invalid subscription billing mode"))
}

pub(super) async fn billing_mode_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: u64,
) -> Result<Option<BillingMode>, StoreError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT billing_mode FROM subscriptions WHERE id = $1")
            .bind(id_i64(id)?)
            .fetch_optional(&mut **tx)
            .await?;
    value.as_deref().map(parse_billing_mode).transpose()
}

fn decode_subscription(row: &sqlx::postgres::PgRow) -> Result<PersistedSubscription, StoreError> {
    let id: i64 = row.try_get("id")?;
    let control_version: i64 = row.try_get("control_version")?;
    let state: Vec<u8> = row.try_get("state")?;
    let next_event_at: Option<i64> = row.try_get("next_event_at")?;
    let id = u64_from_i64(id)?;
    let version = *state
        .first()
        .ok_or(StoreError::Corrupt("empty subscription snapshot"))?;
    let snapshot: SubscriptionSnapshot = match version {
        2..=4 => crate::store::legacy_snapshot::decode(&state)?,
        5 => postcard::from_bytes(&state)?,
        1 => {
            return Err(StoreError::Corrupt(
                "subscription snapshot version 1 is no longer supported",
            ));
        }
        other => {
            return Err(StoreError::Corrupt(match other {
                0 => "invalid subscription snapshot version",
                _ => "unsupported subscription snapshot version",
            }));
        }
    };
    if snapshot.id != id {
        return Err(StoreError::Corrupt("snapshot id does not match its row"));
    }
    let subscription = Subscription::from_snapshot(snapshot)?;
    Ok(PersistedSubscription {
        id,
        subscription,
        control_version,
        next_event_at,
    })
}

async fn upsert_subscription(
    tx: &mut Transaction<'_, Postgres>,
    item: &PersistedSubscription,
    now: i64,
    notify_change: bool,
) -> Result<(), StoreError> {
    let blob = postcard::to_stdvec(&item.subscription.snapshot())?;
    sqlx::query(
        "INSERT INTO subscriptions
            (id, user_id, control_version, state, next_event_at, updated_at)
         VALUES ($1, $1, $2, $3, $4, $5)
         ON CONFLICT (id) DO UPDATE SET
            control_version = EXCLUDED.control_version,
            state = EXCLUDED.state,
            next_event_at = EXCLUDED.next_event_at,
            updated_at = EXCLUDED.updated_at",
    )
    .bind(id_i64(item.id)?)
    .bind(item.control_version)
    .bind(blob)
    .bind(item.next_event_at)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    if notify_change {
        let context = types::current_request_context();
        let payload = match context.request_id.as_deref() {
            Some(request_id) if !request_id.is_empty() => {
                format!("{}:{}:{}", item.id, item.control_version, request_id)
            }
            _ => format!("{}:{}", item.id, item.control_version),
        };
        notify(tx, SUBSCRIPTION_CHANNEL, &payload).await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn record_control_request(
    tx: &mut Transaction<'_, Postgres>,
    node_id: Id,
    subscription_id: Option<u64>,
    kind: &str,
    actor: Option<&str>,
    request_id: Option<&str>,
    now: u64,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO control_requests
             (node_id, subscription_id, kind, request_id, actor, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(node_id.to_string())
    .bind(subscription_id.map(id_i64).transpose()?)
    .bind(kind)
    .bind(request_id)
    .bind(actor)
    .bind(now_i64(now)?)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn replace_link_rows_tx(
    tx: &mut Transaction<'_, Postgres>,
    delete_sql: &'static str,
    insert_sql: &'static str,
    owner: &str,
    targets: &[String],
) -> Result<(), StoreError> {
    sqlx::query(delete_sql)
        .bind(owner)
        .execute(&mut **tx)
        .await?;
    sqlx::query(insert_sql)
        .bind(owner)
        .bind(targets)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn notify_nodes_tx(
    tx: &mut Transaction<'_, Postgres>,
    nodes: &[String],
) -> Result<(), StoreError> {
    for node in nodes {
        notify(tx, NODE_SYNC_CHANNEL, node).await?;
    }
    Ok(())
}

async fn notify_node_changes_tx(
    tx: &mut Transaction<'_, Postgres>,
    old_nodes: &[String],
    new_nodes: &[String],
) -> Result<(), StoreError> {
    let mut nodes = new_nodes.to_vec();
    nodes.extend_from_slice(old_nodes);
    nodes.sort();
    nodes.dedup();
    notify_nodes_tx(tx, &nodes).await
}

async fn bump_inbound(
    tx: &mut Transaction<'_, Postgres>,
    inbound_id: &str,
    now: u64,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE inbounds SET generation = generation + 1, updated_at = $2 WHERE id = $1")
        .bind(inbound_id)
        .bind(now_i64(now)?)
        .execute(&mut **tx)
        .await?;
    let nodes: Vec<String> =
        sqlx::query_scalar("SELECT node_id FROM inbound_nodes WHERE inbound_id = $1")
            .bind(inbound_id)
            .fetch_all(&mut **tx)
            .await?;
    for node in nodes {
        notify(tx, NODE_SYNC_CHANNEL, &node).await?;
    }
    Ok(())
}

async fn sync_subscription_access_group_effects_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
    now: u64,
) -> Result<(), StoreError> {
    prune_provisioned_inbound_users_tx(tx, subscription_id, now).await?;
    prune_subscription_routes(tx, subscription_id).await?;
    Ok(())
}

/// Apply the Access Group's derived access to one subscription: reconcile
/// auto-assigned nodes (preserving manual assignments), prune credentials and
/// routes the group no longer covers, and notify affected nodes.
async fn sync_subscription_access_group_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
    access_group_id: &str,
    now: u64,
) -> Result<(), StoreError> {
    let old_nodes: Vec<String> = sqlx::query_scalar(
        "SELECT node_id FROM assignments WHERE subscription_id = $1 ORDER BY node_id",
    )
    .bind(id_i64(subscription_id)?)
    .fetch_all(&mut **tx)
    .await?;
    let desired_nodes: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT inb.node_id
         FROM access_group_inbounds agi
         JOIN access_groups ag
           ON ag.access_group_id = agi.access_group_id AND ag.enabled
         JOIN inbound_nodes inb ON inb.inbound_id = agi.inbound_id
         JOIN nodes n ON n.id = inb.node_id AND n.revoked = FALSE
         WHERE agi.access_group_id = $1
         ORDER BY inb.node_id",
    )
    .bind(access_group_id)
    .fetch_all(&mut **tx)
    .await?;
    sqlx::query(
        "DELETE FROM assignments a
         WHERE a.subscription_id = $1
           AND a.provisioned_by IS NOT NULL
           AND NOT (a.node_id = ANY($2::text[]))",
    )
    .bind(id_i64(subscription_id)?)
    .bind(&desired_nodes)
    .execute(&mut **tx)
    .await?;
    if !desired_nodes.is_empty() {
        sqlx::query(
            "INSERT INTO assignments (node_id, subscription_id, provisioned_by)
             SELECT node_id, $1, $2 FROM unnest($3::text[]) AS node_id
             ON CONFLICT (node_id, subscription_id) DO UPDATE SET
                provisioned_by = CASE
                    WHEN assignments.provisioned_by IS NULL THEN NULL
                    ELSE EXCLUDED.provisioned_by
                END",
        )
        .bind(id_i64(subscription_id)?)
        .bind(access_group_id)
        .bind(&desired_nodes)
        .execute(&mut **tx)
        .await?;
    }
    sync_subscription_access_group_effects_tx(tx, subscription_id, now).await?;
    let new_nodes: Vec<String> = sqlx::query_scalar(
        "SELECT node_id FROM assignments WHERE subscription_id = $1 ORDER BY node_id",
    )
    .bind(id_i64(subscription_id)?)
    .fetch_all(&mut **tx)
    .await?;
    let mut affected: BTreeSet<String> = old_nodes.into_iter().collect();
    affected.extend(new_nodes);
    for node in affected {
        notify(tx, NODE_SYNC_CHANNEL, &node).await?;
    }
    Ok(())
}

/// Drop provisioned inbound users that the subscription's Access Group no
/// longer covers, and bump each affected inbound once. Operator-added rows
/// (`provisioned_by IS NULL`) are left untouched.
async fn prune_provisioned_inbound_users_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
    now: u64,
) -> Result<(), StoreError> {
    let rows = sqlx::query(
        "DELETE FROM inbound_users iu
         WHERE iu.subscription_id = $1
           AND iu.provisioned_by IS NOT NULL
           AND NOT EXISTS (
             SELECT 1
             FROM subscriptions s
             JOIN access_group_inbounds agi
               ON agi.access_group_id = s.access_group_id
             WHERE s.id = $1 AND agi.inbound_id = iu.inbound_id
           )
         RETURNING iu.inbound_id",
    )
    .bind(id_i64(subscription_id)?)
    .fetch_all(&mut **tx)
    .await?;
    let mut inbound_ids = BTreeSet::new();
    for row in rows {
        inbound_ids.insert(row.try_get::<String, _>("inbound_id")?);
    }
    for inbound_id in inbound_ids {
        bump_inbound(tx, &inbound_id, now).await?;
    }
    Ok(())
}

async fn prune_subscription_routes(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
) -> Result<(), StoreError> {
    sqlx::query(
        "DELETE FROM subscription_routes r
         WHERE r.subscription_id = $1
           AND (
             NOT EXISTS (
               SELECT 1
               FROM subscriptions s
               JOIN access_group_outbounds ago
                 ON ago.access_group_id = s.access_group_id
               WHERE s.id = r.subscription_id
                 AND ago.outbound_id = r.outbound_id
             )
             OR (
               r.inbound_id <> ''
               AND NOT EXISTS (
                 SELECT 1
                 FROM subscriptions s
                 JOIN access_group_inbounds agi
                   ON agi.access_group_id = s.access_group_id
                 WHERE s.id = r.subscription_id
                   AND agi.inbound_id = r.inbound_id
               )
             )
           )",
    )
    .bind(id_i64(subscription_id)?)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn notify_subscription_nodes(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
) -> Result<(), StoreError> {
    let nodes: Vec<String> =
        sqlx::query_scalar("SELECT node_id FROM assignments WHERE subscription_id = $1")
            .bind(id_i64(subscription_id)?)
            .fetch_all(&mut **tx)
            .await?;
    for node in nodes {
        notify(tx, NODE_SYNC_CHANNEL, &node).await?;
    }
    Ok(())
}

async fn notify(
    tx: &mut Transaction<'_, Postgres>,
    channel: &str,
    payload: &str,
) -> Result<(), StoreError> {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(channel)
        .bind(payload)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

fn decode_job(row: &PgRow) -> Result<Job, StoreError> {
    let id: i64 = row.try_get("id")?;
    let kind: String = row.try_get("kind")?;
    let payload: serde_json::Value = row.try_get("payload")?;
    let status: String = row.try_get("status")?;
    let attempts: i32 = row.try_get("attempts")?;
    let replay_count: i32 = row.try_get("replay_count")?;
    let error: Option<String> = row.try_get("error")?;
    let result: Option<serde_json::Value> = row.try_get("result")?;
    let requested_by: Option<String> = row.try_get("requested_by")?;
    let request_id: Option<String> = row.try_get("request_id")?;
    let actor_ip: Option<String> = row.try_get("actor_ip")?;
    let user_agent: Option<String> = row.try_get("user_agent")?;
    let client_type: Option<String> = row.try_get("client_type")?;
    let client_version: Option<String> = row.try_get("client_version")?;
    let created_at: i64 = row.try_get("created_at")?;
    let started_at: Option<i64> = row.try_get("started_at")?;
    let finished_at: Option<i64> = row.try_get("finished_at")?;
    let updated_at: i64 = row.try_get("updated_at")?;
    Ok(Job {
        id: u64_from_i64(id)?,
        kind,
        payload,
        status,
        attempts: u32::try_from(attempts).map_err(|_| StoreError::Corrupt("negative attempts"))?,
        replay_count: u32::try_from(replay_count)
            .map_err(|_| StoreError::Corrupt("negative replay count"))?,
        error,
        result,
        requested_by,
        request_id,
        actor_ip,
        user_agent,
        client_type,
        client_version,
        created_at: u64_from_i64(created_at)?,
        started_at: started_at.map(u64_from_i64).transpose()?,
        finished_at: finished_at.map(u64_from_i64).transpose()?,
        updated_at: u64_from_i64(updated_at)?,
    })
}

fn decode_journal_entry(row: &PgRow) -> Result<JournalEntry, StoreError> {
    let id: i64 = row.try_get("id")?;
    let source: String = row.try_get("source")?;
    let source_id: Option<String> = row.try_get("source_id")?;
    let level: String = row.try_get("level")?;
    let message: String = row.try_get("message")?;
    let context: Option<serde_json::Value> = row.try_get("context")?;
    let actor: Option<String> = row.try_get("actor")?;
    let request_id: Option<String> = row.try_get("request_id")?;
    let actor_ip: Option<String> = row.try_get("actor_ip")?;
    let user_agent: Option<String> = row.try_get("user_agent")?;
    let auth_method: Option<String> = row.try_get("auth_method")?;
    let client_type: Option<String> = row.try_get("client_type")?;
    let client_version: Option<String> = row.try_get("client_version")?;
    let status: Option<String> = row.try_get("status")?;
    let duration_ms: Option<i64> = row.try_get("duration_ms")?;
    let error_code: Option<String> = row.try_get("error_code")?;
    let prev_hash: Option<String> = row.try_get("prev_hash")?;
    let entry_hash: Option<String> = row.try_get("entry_hash")?;
    let hash_version: i32 = row.try_get("hash_version")?;
    let created_at: i64 = row.try_get("created_at")?;
    Ok(JournalEntry {
        id: u64_from_i64(id)?,
        source,
        source_id,
        level,
        message,
        context,
        actor,
        request_id,
        actor_ip,
        user_agent,
        auth_method,
        client_type,
        client_version,
        status,
        duration_ms: duration_ms.map(u64_from_i64).transpose()?,
        error_code,
        prev_hash,
        entry_hash,
        hash_version,
        created_at: u64_from_i64(created_at)?,
    })
}

fn decode_notification(row: &PgRow) -> Result<Notification, StoreError> {
    let id: i64 = row.try_get("id")?;
    let subscription_id: Option<i64> = row.try_get("subscription_id")?;
    let created_at: i64 = row.try_get("created_at")?;
    let read_at: Option<i64> = row.try_get("read_at")?;
    let acknowledged_at: Option<i64> = row.try_get("acknowledged_at")?;
    Ok(Notification {
        id: u64_from_i64(id)?,
        scope: row.try_get("scope")?,
        kind: row.try_get("kind")?,
        severity: row.try_get("severity")?,
        title: row.try_get("title")?,
        body: row.try_get("body")?,
        context: row.try_get("context")?,
        source: row.try_get("source")?,
        source_id: row.try_get("source_id")?,
        subscription_id: subscription_id.map(u64_from_i64).transpose()?,
        created_at: u64_from_i64(created_at)?,
        read_at: read_at.map(u64_from_i64).transpose()?,
        acknowledged_at: acknowledged_at.map(u64_from_i64).transpose()?,
    })
}

fn decode_notification_hook(row: &PgRow) -> Result<NotificationHook, StoreError> {
    let id: i64 = row.try_get("id")?;
    let created_at: i64 = row.try_get("created_at")?;
    Ok(NotificationHook {
        id: u64_from_i64(id)?,
        scope: row.try_get("scope")?,
        kind: row.try_get("kind")?,
        url: row.try_get("url")?,
        secret: row.try_get("secret")?,
        enabled: row.try_get("enabled")?,
        created_at: u64_from_i64(created_at)?,
    })
}

#[allow(clippy::too_many_arguments)]
async fn insert_job_log(
    tx: &mut Transaction<'_, Postgres>,
    job_id: u64,
    level: &str,
    message: &str,
    context: Option<serde_json::Value>,
    attribution: &RequestContext,
    now: u64,
) -> Result<(), StoreError> {
    let source_id = job_id.to_string();
    let mut entry = JournalAppend::new("job", level, message, now);
    entry.source_id = Some(source_id);
    entry.context = context;
    entry.actor = attribution.actor.clone();
    entry.request_id = attribution.request_id.clone();
    entry.actor_ip = attribution.actor_ip.clone();
    entry.user_agent = attribution.user_agent.clone();
    entry.client_type = attribution.client_type.clone();
    entry.client_version = attribution.client_version.clone();
    journal::insert_entry(tx, &entry).await?;
    Ok(())
}

fn canonical_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for key in keys {
                out.insert(key.clone(), canonical_value(&map[key]));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonical_value).collect())
        }
        other => other.clone(),
    }
}

fn journal_hash(prev: Option<&str>, entry: &JournalAppend, version: i32) -> String {
    let payload = if version <= 1 {
        serde_json::json!([
            prev,
            entry.source,
            entry.source_id,
            entry.level,
            entry.message,
            entry.context.as_ref().map(canonical_value),
            entry.actor,
            entry.request_id,
            entry.actor_ip,
            entry.user_agent,
            entry.auth_method,
            entry.status,
            entry.duration_ms,
            entry.error_code,
            entry.created_at,
        ])
    } else {
        serde_json::json!([
            prev,
            entry.source,
            entry.source_id,
            entry.level,
            entry.message,
            entry.context.as_ref().map(canonical_value),
            entry.actor,
            entry.request_id,
            entry.actor_ip,
            entry.user_agent,
            entry.auth_method,
            entry.client_type,
            entry.client_version,
            entry.status,
            entry.duration_ms,
            entry.error_code,
            entry.created_at,
        ])
    };
    let mut hasher = Sha256::new();
    hasher.update(payload.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

async fn finish_job_failed(
    tx: &mut Transaction<'_, Postgres>,
    job_id: i64,
    error: &str,
    now: u64,
) -> Result<(), StoreError> {
    let row = sqlx::query(
        "UPDATE jobs SET status = 'failed', error = $2, finished_at = $3, updated_at = $3
         WHERE id = $1 RETURNING requested_by, request_id, actor_ip, user_agent,
               client_type, client_version",
    )
    .bind(job_id)
    .bind(error)
    .bind(now_i64(now)?)
    .fetch_one(&mut **tx)
    .await?;
    let attribution = RequestContext {
        actor: row.try_get("requested_by")?,
        request_id: row.try_get("request_id")?,
        actor_ip: row.try_get("actor_ip")?,
        user_agent: row.try_get("user_agent")?,
        client_type: row.try_get("client_type")?,
        client_version: row.try_get("client_version")?,
    };
    insert_job_log(
        tx,
        u64_from_i64(job_id)?,
        "error",
        "Job failed",
        Some(serde_json::json!({ "error": error })),
        &attribution,
        now,
    )
    .await?;
    Ok(())
}

async fn finish_job_applied(
    tx: &mut Transaction<'_, Postgres>,
    job_id: i64,
    result: &serde_json::Value,
    now: u64,
) -> Result<(), StoreError> {
    let row = sqlx::query(
        "UPDATE jobs SET status = 'applied', result = $2, finished_at = $3, updated_at = $3
         WHERE id = $1 RETURNING requested_by, request_id, actor_ip, user_agent,
               client_type, client_version",
    )
    .bind(job_id)
    .bind(result)
    .bind(now_i64(now)?)
    .fetch_one(&mut **tx)
    .await?;
    let attribution = RequestContext {
        actor: row.try_get("requested_by")?,
        request_id: row.try_get("request_id")?,
        actor_ip: row.try_get("actor_ip")?,
        user_agent: row.try_get("user_agent")?,
        client_type: row.try_get("client_type")?,
        client_version: row.try_get("client_version")?,
    };
    insert_job_log(
        tx,
        u64_from_i64(job_id)?,
        "info",
        "Job applied",
        Some(result.clone()),
        &attribution,
        now,
    )
    .await?;
    Ok(())
}

fn parse_assignment_payload(payload: &serde_json::Value) -> Result<(u64, BTreeSet<Id>), String> {
    let subscription_id = payload
        .get("subscription_id")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| "assignment.set payload is missing `subscription_id`".to_owned())?;
    let node_ids = payload
        .get("node_ids")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "assignment.set payload is missing `node_ids`".to_owned())?;
    let mut desired = BTreeSet::new();
    for value in node_ids {
        let text = value
            .as_str()
            .ok_or_else(|| "assignment.set `node_ids` must contain strings".to_owned())?;
        let id = crate::id::parse(text)
            .map_err(|_| "assignment.set `node_ids` contains an invalid id".to_owned())?;
        desired.insert(id);
    }
    Ok((subscription_id, desired))
}

fn parse_node_sync_payload(payload: &serde_json::Value) -> Result<Id, String> {
    let text = payload
        .get("node_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "node.sync payload is missing `node_id`".to_owned())?;
    crate::id::parse(text).map_err(|_| "node.sync `node_id` is invalid".to_owned())
}

#[allow(clippy::too_many_arguments)]
async fn apply_assignment_diff(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
    desired: &BTreeSet<Id>,
    actor: Option<&str>,
    request_id: Option<&str>,
    now: u64,
) -> Result<serde_json::Value, StoreError> {
    let subscription_id_i64 = id_i64(subscription_id)?;
    for node_id in desired {
        let state: Option<(bool,)> =
            sqlx::query_as("SELECT revoked FROM nodes WHERE id = $1 FOR UPDATE")
                .bind(node_id.to_string())
                .fetch_optional(&mut **tx)
                .await?;
        match state {
            None => return Err(StoreError::Conflict("node not found")),
            Some((true,)) => return Err(StoreError::Conflict("node is revoked")),
            Some((false,)) => {}
        }
    }
    let exists: Option<i64> =
        sqlx::query_scalar("SELECT id FROM subscriptions WHERE id = $1 FOR UPDATE")
            .bind(subscription_id_i64)
            .fetch_optional(&mut **tx)
            .await?;
    if exists.is_none() {
        return Err(StoreError::UnknownSubscription(subscription_id));
    }
    let current_rows = sqlx::query("SELECT node_id FROM assignments WHERE subscription_id = $1")
        .bind(subscription_id_i64)
        .fetch_all(&mut **tx)
        .await?;
    let current = current_rows
        .iter()
        .map(|row| {
            let id: String = row.try_get("node_id")?;
            parse_id(&id)
        })
        .collect::<Result<BTreeSet<_>, _>>()?;

    let mut added = Vec::new();
    let mut removed = Vec::new();
    for node_id in desired.difference(&current) {
        sqlx::query(
            "INSERT INTO assignments (node_id, subscription_id, provisioned_by)
             VALUES ($1, $2, NULL)
             ON CONFLICT (node_id, subscription_id) DO UPDATE
             SET provisioned_by = NULL
             WHERE assignments.provisioned_by IS NOT NULL",
        )
        .bind(node_id.to_string())
        .bind(subscription_id_i64)
        .execute(&mut **tx)
        .await?;
        record_control_request(
            tx,
            *node_id,
            Some(subscription_id),
            "assign",
            actor,
            request_id,
            now,
        )
        .await?;
        notify(tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
        added.push(node_id.to_string());
    }
    for node_id in current.difference(desired) {
        sqlx::query("DELETE FROM assignments WHERE node_id = $1 AND subscription_id = $2")
            .bind(node_id.to_string())
            .bind(subscription_id_i64)
            .execute(&mut **tx)
            .await?;
        record_control_request(
            tx,
            *node_id,
            Some(subscription_id),
            "unassign",
            actor,
            request_id,
            now,
        )
        .await?;
        notify(tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
        removed.push(node_id.to_string());
    }

    Ok(serde_json::json!({
        "subscription_id": subscription_id,
        "node_ids": desired.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "added": added,
        "removed": removed,
    }))
}

fn next_event_at(subscription: &Subscription) -> Result<Option<i64>, StoreError> {
    subscription
        .next_event(subscription.last_event_at())
        .map(|event| {
            i64::try_from(event).map_err(|_| StoreError::Corrupt("next event out of range"))
        })
        .transpose()
}

fn fingerprint(subscription: &Subscription) -> (Option<u64>, Option<u64>) {
    (
        subscription.active().map(|quota| quota.id()),
        subscription.estimated_remaining_bytes(),
    )
}

fn id_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::Corrupt("id out of range"))
}

fn u64_from_i64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Corrupt("negative id or timestamp"))
}

fn now_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::Corrupt("timestamp out of range"))
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

fn principal(
    user_id: u64,
    username: String,
    role: &str,
    permissions: Vec<String>,
    own_permissions: Vec<String>,
) -> PanelPrincipal {
    PanelPrincipal {
        user_id,
        username,
        role: role.to_owned(),
        permissions,
        own_permissions,
        password_changed_at: None,
    }
}

fn hash_password(password: &str) -> Result<String, StoreError> {
    use argon2::password_hash::SaltString;
    use argon2::{Argon2, PasswordHasher};
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| StoreError::Auth(error.to_string()))
}

fn verify_password(password: &str, hash: &str) -> Result<bool, StoreError> {
    use argon2::password_hash::PasswordHash;
    use argon2::{Argon2, PasswordVerifier};
    let parsed = PasswordHash::new(hash).map_err(|error| StoreError::Auth(error.to_string()))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

fn map_conflict(message: &'static str) -> impl FnOnce(sqlx::Error) -> StoreError {
    move |error| {
        if error
            .as_database_error()
            .is_some_and(|error| error.is_unique_violation())
        {
            StoreError::Conflict(message)
        } else {
            StoreError::Sqlx(error)
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn sorted_ids(values: &[u64]) -> Result<Vec<u64>, StoreError> {
    let mut ids = values.to_vec();
    ids.sort_unstable();
    ids.dedup();
    for id in &ids {
        id_i64(*id)?;
    }
    Ok(ids)
}

fn parse_id(value: &str) -> Result<Id, StoreError> {
    crate::id::parse(value).map_err(|error| StoreError::InvalidId(error.to_string()))
}

fn escape_like(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}
