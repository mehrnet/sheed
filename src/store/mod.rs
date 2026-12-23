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
use std::future::Future;

use crate::billing::{
    BillingError, ChargeReport, ProviderOrder, RedemptionRecord, Subscription,
    SubscriptionSnapshot, verify_claim,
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
mod inbounds;
mod ingest;
mod jobs;
mod journal;
mod ledger;
mod legacy_snapshot;
mod metrics;
mod nodes;
mod notifications;
mod outbounds;
mod overage;
mod panel;
mod redemption;
mod replica;
mod reports;
mod subscription_devices;
mod subscription_pages;
mod subscriptions;
mod templates;
mod tokens;
mod totp;
mod voucher_products;
pub use access::AppliedTemplate;
pub use batch::{
    BatchTemplateEntry, BatchTemplateResult, CreatedSubscription, NewSubscriptionInput,
};
pub use ingest::{NodeIngestInput, NodeIngestProcessed, node_ingest_max_rows};
pub use metrics::MetricRollupRow;
pub use panel::PanelAdminSummary;
pub use replica::{ReplicaDeltaData, ReplicaUpdate};
pub use subscription_devices::{SubscriptionDeviceInput, SubscriptionDeviceRecord};
pub use subscription_pages::{
    SubscriptionPageSettings, SubscriptionTemplateRecord, SubscriptionUserPage,
};
pub use totp::TotpState;

pub const SUBSCRIPTION_CHANNEL: &str = "sheed_subscription";
pub const ASSIGNMENTS_CHANNEL: &str = "sheed_assignments";
pub const NODE_SYNC_CHANNEL: &str = "sheed_node_sync";
pub const NODE_SESSION_CHANNEL: &str = "sheed_node_session";

/// Scoped request attribution for store mutations.
///
/// The API wraps action execution in [`with_request_context`]. Store methods
/// then record the request id on subscription/assignment changes without every
/// call site having to pass it explicitly. Code outside a scope gets `None`.
#[derive(Debug, Clone, Default)]
pub struct RequestContext {
    pub request_id: Option<String>,
    pub actor: Option<String>,
    pub actor_ip: Option<String>,
    pub user_agent: Option<String>,
    pub client_type: Option<String>,
    pub client_version: Option<String>,
}

tokio::task_local! {
    static REQUEST_CONTEXT: RequestContext;
}

/// Run `future` with `context` available to store mutations.
pub async fn with_request_context<F, T>(context: RequestContext, future: F) -> T
where
    F: Future<Output = T>,
{
    REQUEST_CONTEXT.scope(context, future).await
}

fn current_request_context() -> RequestContext {
    REQUEST_CONTEXT.try_with(Clone::clone).unwrap_or_default()
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlx error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("snapshot codec error: {0}")]
    Codec(#[from] postcard::Error),
    #[error("billing error: {0}")]
    Billing(#[from] BillingError),
    #[error("corrupt persisted state: {0}")]
    Corrupt(&'static str),
    #[error("account {0} does not exist")]
    NoSuchAccount(u64),
    #[error("authentication error: {0}")]
    Auth(String),
    #[error("conflict: {0}")]
    Conflict(&'static str),
    #[error("voucher product {provider_id}/{product_id} is not mapped to an access group")]
    VoucherProductUnmapped { provider_id: u16, product_id: u16 },
    #[error("voucher product requires access group {expected}, but subscription has {actual:?}")]
    VoucherAccessGroupMismatch {
        expected: String,
        actual: Option<String>,
    },
    #[error("backpressure: {0}")]
    Backpressure(String),
    #[error("invalid machine id: {0}")]
    InvalidId(String),
    #[error("subscription {0} does not exist")]
    UnknownSubscription(u64),
}

#[derive(Debug, Clone)]
pub struct PersistedSubscription {
    pub id: u64,
    pub subscription: Subscription,
    pub control_version: i64,
    pub next_event_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct Job {
    pub id: u64,
    pub kind: String,
    pub payload: serde_json::Value,
    pub status: String,
    pub attempts: u32,
    pub replay_count: u32,
    pub error: Option<String>,
    pub result: Option<serde_json::Value>,
    pub requested_by: Option<String>,
    pub request_id: Option<String>,
    pub actor_ip: Option<String>,
    pub user_agent: Option<String>,
    pub client_type: Option<String>,
    pub client_version: Option<String>,
    pub created_at: u64,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct JournalEntry {
    pub id: u64,
    pub source: String,
    pub source_id: Option<String>,
    pub level: String,
    pub message: String,
    pub context: Option<serde_json::Value>,
    pub actor: Option<String>,
    pub request_id: Option<String>,
    pub actor_ip: Option<String>,
    pub user_agent: Option<String>,
    pub auth_method: Option<String>,
    pub client_type: Option<String>,
    pub client_version: Option<String>,
    pub status: Option<String>,
    pub duration_ms: Option<u64>,
    pub error_code: Option<String>,
    pub prev_hash: Option<String>,
    pub entry_hash: Option<String>,
    pub hash_version: i32,
    pub created_at: u64,
}

/// A journal row to append. All attribution fields are optional so callers can
/// provide as much context as they have.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct JournalAppend {
    pub source: String,
    pub source_id: Option<String>,
    pub level: String,
    pub message: String,
    pub context: Option<serde_json::Value>,
    pub actor: Option<String>,
    pub request_id: Option<String>,
    pub actor_ip: Option<String>,
    pub user_agent: Option<String>,
    pub auth_method: Option<String>,
    pub client_type: Option<String>,
    pub client_version: Option<String>,
    pub status: Option<String>,
    pub duration_ms: Option<u64>,
    pub error_code: Option<String>,
    pub hash_version: i32,
    pub created_at: u64,
}

impl JournalAppend {
    pub fn new(
        source: impl Into<String>,
        level: impl Into<String>,
        message: impl Into<String>,
        now: u64,
    ) -> Self {
        Self {
            source: source.into(),
            source_id: None,
            level: level.into(),
            message: message.into(),
            context: None,
            actor: None,
            request_id: None,
            actor_ip: None,
            user_agent: None,
            auth_method: None,
            client_type: None,
            client_version: None,
            status: None,
            duration_ms: None,
            error_code: None,
            hash_version: 2,
            created_at: now,
        }
    }
}

pub type JobLog = JournalEntry;

#[derive(Debug, Default)]
pub struct PersistedMaster {
    pub subscriptions: Vec<PersistedSubscription>,
    pub assignments: Vec<(Id, u64)>,
}

#[derive(Debug, Clone, Copy)]
pub struct ReportUpdate {
    pub subscription_id: u64,
    pub bytes: u64,
}

#[derive(Debug)]
pub struct AppliedReport {
    pub subscription_id: u64,
    pub subscription: Subscription,
    pub control_version: i64,
    pub charge: ChargeReport,
}

#[derive(Debug)]
pub enum ReportApply {
    Applied(AppliedReport),
    UnknownSubscription(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemTarget {
    /// Bootstrap a subscription with no managing panel admin. Unowned rows are
    /// visible only to all-data subscription scopes.
    Bootstrap,
    /// Bootstrap a subscription and record the panel admin that redeemed it as
    /// the managing admin.
    BootstrapFor(u64),
    TopUp(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemOutcome {
    Bootstrapped,
    ToppedUp,
    AlreadyRedeemed,
}

#[derive(Debug)]
pub struct RedeemResult {
    pub outcome: RedeemOutcome,
    pub subscription_id: u64,
    pub subscription: Subscription,
    pub control_version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelPrincipal {
    pub user_id: u64,
    pub username: String,
    pub role: String,
    /// All-data permission scopes.
    pub permissions: Vec<String>,
    /// Own-data permission scopes.
    pub own_permissions: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ApiKeySummary {
    pub key_id: u64,
    pub user_id: u64,
    pub name: String,
    pub description: String,
    /// `None` inherits the owning admin's current permissions.
    pub permissions: Option<Vec<String>>,
    pub own_permissions: Vec<String>,
    pub created_at: u64,
    pub updated_at: u64,
    pub last_used_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub revoked: bool,
}

#[derive(Debug, Clone)]
pub struct NodeSummary {
    pub id: Id,
    pub revoked: bool,
    pub created_at: u64,
    pub last_seen_at: Option<u64>,
    pub cert_fingerprint: String,
    /// Public address clients dial, for example `vpn.example.com` or `1.2.3.4`.
    pub address: Option<String>,
    /// Human-facing exit location, for example `Finland · Helsinki`.
    pub display_name: Option<String>,
    /// ISO 3166-1 alpha-2 country code, for example `FI`.
    pub country: Option<String>,
    /// Country name, for example `Finland`.
    pub country_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct InboundRecord {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub settings: serde_json::Value,
    pub enabled: bool,
    pub generation: u64,
    pub nodes: Vec<String>,
    pub users: Vec<InboundUserRecord>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct InboundUserRecord {
    pub subscription_id: u64,
    pub credentials: serde_json::Value,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct InboundInput {
    pub id: Option<String>,
    pub name: String,
    pub protocol: String,
    pub settings: serde_json::Value,
    pub enabled: bool,
    pub nodes: Vec<String>,
    pub users: Vec<InboundUserInput>,
}

#[derive(Debug, Clone)]
pub struct InboundUserInput {
    pub subscription_id: u64,
    pub credentials: serde_json::Value,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct OutboundRecord {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub settings: serde_json::Value,
    pub enabled: bool,
    pub generation: u64,
    pub nodes: Vec<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct OutboundInput {
    pub id: Option<String>,
    pub name: String,
    pub protocol: String,
    pub settings: serde_json::Value,
    pub enabled: bool,
    pub nodes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AccessGroupRecord {
    pub access_group_id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub inbound_ids: Vec<String>,
    pub outbound_ids: Vec<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct AccessGroupInput {
    pub access_group_id: Option<String>,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub inbound_ids: Vec<String>,
    pub outbound_ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ProvisioningTemplateRecord {
    pub template_id: String,
    pub access_group_id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    /// Default data allowance in GiB; 0 means access-only.
    pub quota_gb: u64,
    /// Default validity in hours; 0 means no default duration.
    pub duration_h: u16,
    /// Default concurrent device limit; 0 means unlimited.
    pub device_limit: u8,
    pub burnable: bool,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct ProvisioningTemplateInput {
    pub template_id: Option<String>,
    pub access_group_id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub quota_gb: u64,
    pub duration_h: u16,
    pub device_limit: u8,
    pub burnable: bool,
}

#[derive(Debug, Clone)]
pub struct VoucherProductRecord {
    pub provider_id: u16,
    pub product_id: u16,
    pub access_group_id: String,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct SubscriptionRoute {
    /// `None` is the subscription-wide default route.
    pub inbound_id: Option<String>,
    pub outbound_id: String,
    pub fwmark: u64,
}

#[derive(Debug, Clone)]
pub struct NodeRoute {
    pub subscription_id: u64,
    pub fwmark: u64,
    pub inbound_id: Option<String>,
    pub outbound_id: String,
    pub outbound_enabled: bool,
}

#[derive(Debug, Clone)]
pub struct AssignedMark {
    pub subscription_id: u64,
    pub fwmark: u64,
}

/// One shared listener for a `(node, inbound, outbound)` egress group.
#[derive(Debug, Clone)]
pub struct ListenerGroupRecord {
    pub node_id: String,
    pub inbound_id: String,
    pub outbound_id: String,
    pub port: u16,
    /// Server address for tunnel protocols; empty for process-global cores.
    pub address: String,
}

/// A group the master wants to exist. The store allocates the final port and
/// address from the inbound template.
#[derive(Debug, Clone)]
pub struct ListenerGroupInput {
    pub inbound_id: String,
    pub outbound_id: String,
    /// First port to try for this group.
    pub base_port: u16,
    /// Tunnel server address template (for example `10.66.0.1/24`).
    pub base_address: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SubscriptionEntitlement {
    pub subscription_id: u64,
    pub fwmark: u64,
    pub access_group_id: Option<String>,
    pub access_group_name: Option<String>,
    pub access_enabled: bool,
    /// Inbound IDs granted by the subscription's enabled Access Group.
    pub inbound_ids: Vec<String>,
    /// Group-granted outbounds that are currently enabled.
    pub outbound_ids: Vec<String>,
    /// Stored routes permitted by the current group state.
    pub routes: Vec<SubscriptionRoute>,
    /// Group-granted inbounds that are themselves enabled.
    pub enabled_inbound_ids: Vec<String>,
    /// Stored inbound user rows covered by the group, keyed by inbound.
    pub users_by_inbound: BTreeMap<String, Vec<EntitlementUser>>,
    /// Effective route per enabled allowed inbound, only when the route
    /// resolves to an enabled outbound the group grants.
    pub open_routes: BTreeMap<String, String>,
    /// Nodes currently assigned this subscription.
    pub assigned_node_ids: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct EntitlementUser {
    pub subscription_id: u64,
    pub enabled: bool,
    pub inbound_enabled: bool,
}

/// Compatibility alias for callers that used the old access snapshot name.
pub type SubscriptionAccess = SubscriptionEntitlement;

impl SubscriptionEntitlement {
    pub fn allows_inbound(&self, inbound_id: &str) -> bool {
        self.inbound_ids.iter().any(|id| id == inbound_id)
    }

    pub fn allows_enabled_inbound(&self, inbound_id: &str) -> bool {
        self.enabled_inbound_ids.iter().any(|id| id == inbound_id)
    }

    pub fn allows_outbound(&self, outbound_id: &str) -> bool {
        self.outbound_ids.iter().any(|id| id == outbound_id)
    }

    pub fn assigned_to_node(&self, node_id: &str) -> bool {
        self.assigned_node_ids.contains(node_id)
    }

    /// Stored route for one inbound, preferring an inbound-specific route over
    /// the subscription-wide default.
    pub fn route_outbound(&self, inbound_id: &str) -> Option<&str> {
        self.routes
            .iter()
            .find(|route| route.inbound_id.as_deref() == Some(inbound_id))
            .or_else(|| self.routes.iter().find(|route| route.inbound_id.is_none()))
            .map(|route| route.outbound_id.as_str())
    }

    /// Outbound a renderer may use for this inbound.
    ///
    /// A configured route must point at an enabled outbound granted by the
    /// group. A subscription without any stored route keeps the legacy
    /// access-only rendering path (`Some(None)`).
    pub fn render_outbound(&self, inbound_id: &str) -> Option<Option<&str>> {
        match self.route_outbound(inbound_id) {
            None => Some(None),
            Some(outbound) if self.allows_outbound(outbound) => Some(Some(outbound)),
            Some(_) => None,
        }
    }

    /// Effective open outbound for this inbound, if one is routed and allowed.
    pub fn open_outbound(&self, inbound_id: &str) -> Option<&str> {
        self.open_routes.get(inbound_id).map(String::as_str)
    }

    /// Whether at least one enabled user for this subscription is eligible on
    /// the enabled inbound.
    pub fn has_enabled_user(&self, inbound_id: &str) -> bool {
        self.users_by_inbound.get(inbound_id).is_some_and(|users| {
            users.iter().any(|user| {
                user.subscription_id == self.subscription_id && user.enabled && user.inbound_enabled
            })
        })
    }

    /// Whether a stored user row for this subscription is covered by the
    /// group on this inbound. Disabled users remain covered so node policy can
    /// fail them closed.
    pub fn allows_user_on(&self, inbound_id: &str, subscription_id: u64) -> bool {
        self.users_by_inbound.get(inbound_id).is_some_and(|users| {
            users
                .iter()
                .any(|user| user.subscription_id == subscription_id)
        })
    }
}

#[derive(Debug, Clone)]
pub struct SubscriptionPage {
    pub items: Vec<SubscriptionSummary>,
    pub total: u64,
    pub next_cursor: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct SubscriptionSummary {
    pub id: u64,
    pub user_id: u64,
    pub name: Option<String>,
    pub control_version: i64,
    pub access_group_id: Option<String>,
    pub active_quota_id: Option<u64>,
    pub remaining_bytes: u64,
    pub overage_bytes: u64,
    pub net_remaining_bytes: i64,
    pub quotas: usize,
    pub last_event_at: u64,
    pub last_usage_at: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct JournalFilter {
    pub sources: Vec<String>,
    pub levels: Vec<String>,
    pub query: Option<String>,
    pub full_text: bool,
    pub actor: Option<String>,
    pub actor_ip: Option<String>,
    pub source_id: Option<String>,
    pub request_id: Option<String>,
    pub context: Option<serde_json::Value>,
    pub since: Option<u64>,
    pub until: Option<u64>,
    pub sort_asc: bool,
    pub limit: usize,
    pub cursor: Option<u64>,
}

#[derive(Debug, Clone)]
pub enum IdempotencyState {
    Started,
    InProgress,
    Completed {
        action_id: String,
        response_status: i32,
        response_body: Option<serde_json::Value>,
        error_code: Option<String>,
        error_message: Option<String>,
    },
    Conflict {
        action_id: String,
    },
}

#[derive(Debug, Clone)]
pub struct Checkpoint {
    pub id: u64,
    pub last_id: u64,
    pub last_hash: Option<String>,
    pub signature: String,
    pub created_at: u64,
}

#[derive(Debug, Clone)]
pub struct AlertState {
    pub rule: String,
    pub last_fired_at: u64,
    pub status: String,
    pub acknowledged_at: Option<u64>,
    pub acknowledged_by: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Notification {
    pub id: u64,
    pub scope: String,
    pub kind: String,
    pub severity: String,
    pub title: String,
    pub body: Option<String>,
    pub context: Option<serde_json::Value>,
    pub source: Option<String>,
    pub source_id: Option<String>,
    pub subscription_id: Option<u64>,
    pub created_at: u64,
    pub read_at: Option<u64>,
    pub acknowledged_at: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct NotificationInput {
    pub scope: String,
    pub kind: String,
    pub severity: String,
    pub title: String,
    pub body: Option<String>,
    pub context: Option<serde_json::Value>,
    pub source: Option<String>,
    pub source_id: Option<String>,
    pub subscription_id: Option<u64>,
    pub created_at: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct NotificationCursor {
    pub unread: bool,
    pub id: u64,
}

#[derive(Debug, Clone)]
pub struct NotificationFilter {
    pub scope: Option<String>,
    pub kind: Option<String>,
    pub severity: Option<String>,
    pub unread: bool,
    pub limit: usize,
    pub cursor: Option<NotificationCursor>,
}

#[derive(Debug, Clone)]
pub struct NotificationHook {
    pub id: u64,
    pub scope: String,
    pub kind: Option<String>,
    pub url: String,
    pub secret: Option<String>,
    pub enabled: bool,
    pub created_at: u64,
}

#[derive(Debug, Clone)]
pub struct JournalVerification {
    pub checked: u64,
    pub first_broken_id: Option<u64>,
    pub next_cursor: Option<u64>,
    pub last_hash: Option<String>,
}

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

    /// Readiness probe: verifies that the pool can execute a trivial query.
    pub async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }
}

async fn finish_existing(
    mut tx: Transaction<'_, Postgres>,
    existing: RedemptionRecord,
    target: RedeemTarget,
    verified: &crate::billing::VerifiedVoucher,
) -> Result<RedeemResult, StoreError> {
    let target_id = match target {
        RedeemTarget::Bootstrap | RedeemTarget::BootstrapFor(_) => existing.subscription_id,
        RedeemTarget::TopUp(id) => id,
    };
    if existing.token != verified.token {
        return Err(BillingError::TokenMismatch.into());
    }
    if target_id != existing.subscription_id {
        return Err(BillingError::RedeemedElsewhere.into());
    }
    let persisted = load_subscription_tx(&mut tx, existing.subscription_id, false)
        .await?
        .ok_or(StoreError::Corrupt(
            "redemption points to a missing subscription",
        ))?;
    tx.commit().await?;
    Ok(RedeemResult {
        outcome: RedeemOutcome::AlreadyRedeemed,
        subscription_id: existing.subscription_id,
        subscription: persisted.subscription,
        control_version: persisted.control_version,
    })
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

async fn get_redemption_tx(
    tx: &mut Transaction<'_, Postgres>,
    order: ProviderOrder,
) -> Result<Option<RedemptionRecord>, StoreError> {
    let row = sqlx::query(
        "SELECT provider_id, order_id, subscription_id, token, redeemed_at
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
    let token: Vec<u8> = row.try_get("token")?;
    let redeemed_at: i64 = row.try_get("redeemed_at")?;
    let provider_id: i32 = row.try_get("provider_id")?;
    let order_id: i64 = row.try_get("order_id")?;
    let token: [u8; crate::muv::TOKEN_LEN] = token
        .try_into()
        .map_err(|_| StoreError::Corrupt("redemption token has the wrong length"))?;
    Ok(RedemptionRecord {
        key: ProviderOrder {
            provider_id: u16::try_from(provider_id)
                .map_err(|_| StoreError::Corrupt("provider id out of range"))?,
            order_id: u32::try_from(order_id)
                .map_err(|_| StoreError::Corrupt("order id out of range"))?,
        },
        subscription_id: u64_from_i64(subscription_id)?,
        token,
        redeemed_at: u64_from_i64(redeemed_at)?,
    })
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
        2 => crate::store::legacy_snapshot::decode(&state)?,
        3 => postcard::from_bytes(&state)?,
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
        let context = current_request_context();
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
    notify_subscription_nodes(tx, subscription_id).await?;
    Ok(())
}

/// Apply the access group's derived access to one subscription: auto-assign
/// serving nodes, prune credentials and routes the group no longer covers, and
/// notify assigned nodes.
async fn sync_subscription_access_group_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
    access_group_id: &str,
    now: u64,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO assignments (node_id, subscription_id)
         SELECT DISTINCT n.id, $1
         FROM access_group_inbounds agi
         JOIN inbound_nodes inb ON inb.inbound_id = agi.inbound_id
         JOIN nodes n ON n.id = inb.node_id AND n.revoked = FALSE
         WHERE agi.access_group_id = $2
         ON CONFLICT DO NOTHING",
    )
    .bind(id_i64(subscription_id)?)
    .bind(access_group_id)
    .execute(&mut **tx)
    .await?;
    sync_subscription_access_group_effects_tx(tx, subscription_id, now).await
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
            "INSERT INTO assignments (node_id, subscription_id) VALUES ($1, $2)
             ON CONFLICT (node_id, subscription_id) DO NOTHING",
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

fn fingerprint(subscription: &Subscription) -> (Option<u64>, u64) {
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

async fn ensure_subscriptions_exist(
    tx: &mut Transaction<'_, sqlx::Postgres>,
    ids: &[u64],
) -> Result<(), StoreError> {
    let sql_ids = ids
        .iter()
        .map(|id| id_i64(*id))
        .collect::<Result<Vec<_>, _>>()?;
    let rows = sqlx::query("SELECT id FROM subscriptions WHERE id = ANY($1)")
        .bind(&sql_ids)
        .fetch_all(&mut **tx)
        .await?;
    let existing: std::collections::BTreeSet<u64> = rows
        .iter()
        .map(|row| u64_from_i64(row.get::<i64, _>("id")))
        .collect::<Result<_, _>>()?;
    if let Some(missing) = ids.iter().find(|id| !existing.contains(id)) {
        return Err(StoreError::UnknownSubscription(*missing));
    }
    Ok(())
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
