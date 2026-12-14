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

use muv::MasterKey;
use sha2::{Digest, Sha256};
use sheed_billing::{
    BillingError, ChargeReport, ProviderOrder, RedemptionRecord, Subscription,
    SubscriptionSnapshot, verify_claim,
};
use sheed_id::Id;
use sqlx::postgres::{PgListener, PgPool, PgPoolOptions, PgRow, Postgres};
use sqlx::{Row, Transaction};

mod batch;
mod ingest;
mod journal;
mod metrics;
mod overage;
mod panel;
mod replica;
mod subscription_devices;
mod subscription_pages;
mod tokens;
mod totp;
pub use batch::{
    BatchPackageEntry, BatchPackageResult, CreatedSubscription, NewSubscriptionInput,
    RevokedPackage,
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
pub struct UserTemplateRecord {
    pub template_id: String,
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
    pub inbound_ids: Vec<String>,
    pub outbound_ids: Vec<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct UserTemplateInput {
    pub template_id: Option<String>,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub quota_gb: u64,
    pub duration_h: u16,
    pub device_limit: u8,
    pub burnable: bool,
    pub inbound_ids: Vec<String>,
    pub outbound_ids: Vec<String>,
}

/// One user template issued to one subscription, with its own access,
/// public URL, and quotas.
#[derive(Debug, Clone)]
pub struct PackageRecord {
    pub package_id: String,
    pub subscription_id: u64,
    pub template_id: String,
    /// Materialized display name from the user template at issue time.
    pub name: String,
    /// Materialized description from the user template at issue time.
    pub description: String,
    /// Materialized default quota terms from the user template.
    pub quota_gb: u64,
    pub duration_h: u16,
    pub device_limit: u8,
    pub burnable: bool,
    /// Bearer token for the public subscription URL.
    pub token: String,
    pub created_at: u64,
    pub revoked: bool,
    pub inbound_ids: Vec<String>,
    pub outbound_ids: Vec<String>,
    pub quota_ids: Vec<u64>,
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
    /// Quota ids owned by packages that allow the outbound. `None` entries
    /// are packages without a quota.
    pub quota_ids: Vec<Option<u64>>,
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
pub struct SubscriptionAccess {
    pub subscription_id: u64,
    pub fwmark: u64,
    pub template_ids: Vec<String>,
    pub packages: Vec<PackageRecord>,
    pub inbound_ids: Vec<String>,
    pub outbound_ids: Vec<String>,
    pub routes: Vec<SubscriptionRoute>,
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
    pub balance_centi: u64,
    pub active_quota_id: Option<u64>,
    pub remaining_bytes: u64,
    pub overage_bytes: u64,
    pub net_remaining_bytes: i64,
    pub packages: usize,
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
            .listen_all([SUBSCRIPTION_CHANNEL, ASSIGNMENTS_CHANNEL, NODE_SYNC_CHANNEL])
            .await?;
        Ok(listener)
    }

    /// Provision or rotate a node's token and certificate fingerprint.
    ///
    /// Only the SHA-256 token hash is stored. The fingerprint is the SHA-256
    /// of the node's client certificate DER.
    pub async fn upsert_node(
        &self,
        node_id: Id,
        token: &str,
        cert_fingerprint: [u8; 32],
        now: u64,
    ) -> Result<(), StoreError> {
        let token_hash = sha256(token.as_bytes());
        sqlx::query(
            "INSERT INTO nodes (id, token_hash, cert_fingerprint, revoked, created_at, last_seen_at)
             VALUES ($1, $2, $3, FALSE, $4, NULL)
             ON CONFLICT (id) DO UPDATE SET
                token_hash = EXCLUDED.token_hash,
                cert_fingerprint = EXCLUDED.cert_fingerprint,
                revoked = FALSE",
        )
        .bind(node_id.to_string())
        .bind(&token_hash[..])
        .bind(&cert_fingerprint[..])
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Revoke or restore a node. Returns whether the node exists.
    pub async fn set_node_address(
        &self,
        node_id: Id,
        address: Option<&str>,
    ) -> Result<bool, StoreError> {
        let updated = sqlx::query("UPDATE nodes SET address = $2 WHERE id = $1")
            .bind(node_id.to_string())
            .bind(address.map(str::trim).filter(|value| !value.is_empty()))
            .execute(&self.pool)
            .await?
            .rows_affected()
            > 0;
        Ok(updated)
    }

    /// Set the human-facing location used to label this node's exit profiles.
    pub async fn set_node_location(
        &self,
        node_id: Id,
        display_name: Option<&str>,
        country: Option<&str>,
        country_name: Option<&str>,
    ) -> Result<bool, StoreError> {
        let updated = sqlx::query(
            "UPDATE nodes
             SET display_name = $2, country = $3, country_name = $4
             WHERE id = $1",
        )
        .bind(node_id.to_string())
        .bind(
            display_name
                .map(str::trim)
                .filter(|value| !value.is_empty()),
        )
        .bind(country.map(str::trim).filter(|value| !value.is_empty()))
        .bind(
            country_name
                .map(str::trim)
                .filter(|value| !value.is_empty()),
        )
        .execute(&self.pool)
        .await?
        .rows_affected()
            > 0;
        Ok(updated)
    }

    pub async fn set_node_revoked(&self, node_id: Id, revoked: bool) -> Result<bool, StoreError> {
        let result = sqlx::query("UPDATE nodes SET revoked = $2 WHERE id = $1")
            .bind(node_id.to_string())
            .bind(revoked)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Verify a node token and client-certificate fingerprint.
    ///
    /// Returns `false` for a missing, revoked, or mismatched node. Comparisons
    /// are constant-time over the digests.
    pub async fn authenticate_node(
        &self,
        node_id: Id,
        token: &str,
        cert_fingerprint: &[u8; 32],
    ) -> Result<bool, StoreError> {
        use subtle::ConstantTimeEq;
        let row =
            sqlx::query("SELECT token_hash, cert_fingerprint, revoked FROM nodes WHERE id = $1")
                .bind(node_id.to_string())
                .fetch_optional(&self.pool)
                .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        let revoked: bool = row.try_get("revoked")?;
        if revoked {
            return Ok(false);
        }
        let token_hash: Vec<u8> = row.try_get("token_hash")?;
        let stored_fingerprint: Vec<u8> = row.try_get("cert_fingerprint")?;
        if token_hash.len() != 32 || stored_fingerprint.len() != 32 {
            return Err(StoreError::Corrupt("node auth digest has the wrong length"));
        }
        let expected = sha256(token.as_bytes());
        Ok(bool::from(
            expected.ct_eq(token_hash.as_slice())
                & cert_fingerprint
                    .as_slice()
                    .ct_eq(stored_fingerprint.as_slice()),
        ))
    }

    /// Record a successful node authentication for presence/audit.
    pub async fn touch_node(&self, node_id: Id, now: u64) -> Result<(), StoreError> {
        sqlx::query("UPDATE nodes SET last_seen_at = $2 WHERE id = $1")
            .bind(node_id.to_string())
            .bind(now_i64(now)?)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn node_revoked(&self, node_id: Id) -> Result<Option<bool>, StoreError> {
        let row = sqlx::query("SELECT revoked FROM nodes WHERE id = $1")
            .bind(node_id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.map(|row| row.try_get::<bool, _>("revoked").map_err(StoreError::from))
            .transpose()
    }

    pub async fn owner_exists(&self) -> Result<bool, StoreError> {
        let row = sqlx::query("SELECT 1 FROM panel_users WHERE role = 'owner' LIMIT 1")
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }

    pub async fn create_owner(
        &self,
        username: &str,
        password: &str,
        now: u64,
    ) -> Result<PanelPrincipal, StoreError> {
        let password_hash = hash_password(password)?;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO panel_users
                 (username, password_hash, role, permissions, created_at, password_changed_at)
             VALUES ($1, $2, 'owner', jsonb_build_array('*'), $3, $3)
             RETURNING id",
        )
        .bind(username)
        .bind(password_hash)
        .bind(now_i64(now)?)
        .fetch_one(&self.pool)
        .await
        .map_err(map_conflict("owner account already exists"))?;
        Ok(principal(
            u64_from_i64(id)?,
            username.to_owned(),
            "owner",
            vec!["*".to_owned()],
            Vec::new(),
        ))
    }

    /// Verify a username/password pair. Returns `None` for invalid credentials.
    pub async fn verify_login(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<PanelPrincipal>, StoreError> {
        let row = sqlx::query(
            "SELECT id, password_hash, role, disabled, permissions, own_permissions
             FROM panel_users WHERE username = $1",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let disabled: bool = row.try_get("disabled")?;
        if disabled {
            return Ok(None);
        }
        let password_hash: String = row.try_get("password_hash")?;
        if !verify_password(password, &password_hash)? {
            return Ok(None);
        }
        let id: i64 = row.try_get("id")?;
        let role: String = row.try_get("role")?;
        let permissions: serde_json::Value = row.try_get("permissions")?;
        let permissions: Vec<String> = serde_json::from_value(permissions)
            .map_err(|_| StoreError::Corrupt("panel permissions are not a string array"))?;
        let own_permissions: serde_json::Value = row.try_get("own_permissions")?;
        let own_permissions: Vec<String> = serde_json::from_value(own_permissions)
            .map_err(|_| StoreError::Corrupt("panel own permissions are not a string array"))?;
        Ok(Some(principal(
            u64_from_i64(id)?,
            username.to_owned(),
            &role,
            permissions,
            own_permissions,
        )))
    }

    /// Change a panel user's password after verifying the current one.
    pub async fn change_password(
        &self,
        user_id: u64,
        current_password: &str,
        new_password: &str,
        now: u64,
    ) -> Result<(), StoreError> {
        let row =
            sqlx::query("SELECT password_hash FROM panel_users WHERE id = $1 AND NOT disabled")
                .bind(id_i64(user_id)?)
                .fetch_optional(&self.pool)
                .await?;
        let Some(row) = row else {
            return Err(StoreError::Auth("account is not available".into()));
        };
        let password_hash: String = row.try_get("password_hash")?;
        if !verify_password(current_password, &password_hash)? {
            return Err(StoreError::Auth("current password is incorrect".into()));
        }
        let new_hash = hash_password(new_password)?;
        sqlx::query(
            "UPDATE panel_users
             SET password_hash = $1, password_changed_at = $2
             WHERE id = $3",
        )
        .bind(new_hash)
        .bind(now_i64(now)?)
        .bind(id_i64(user_id)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// When the signed-in panel account last changed its password.
    pub async fn password_changed_at(&self, user_id: u64) -> Result<Option<u64>, StoreError> {
        let row = sqlx::query("SELECT password_changed_at FROM panel_users WHERE id = $1")
            .bind(id_i64(user_id)?)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Err(StoreError::Auth("account is not available".into()));
        };
        let changed_at: Option<i64> = row.try_get("password_changed_at")?;
        changed_at.map(u64_from_i64).transpose()
    }

    pub async fn list_nodes(&self) -> Result<Vec<NodeSummary>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, revoked, created_at, last_seen_at, cert_fingerprint, address,
                    display_name, country, country_name
             FROM nodes ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: String = row.try_get("id")?;
                let revoked: bool = row.try_get("revoked")?;
                let created_at: i64 = row.try_get("created_at")?;
                let last_seen_at: Option<i64> = row.try_get("last_seen_at")?;
                let fingerprint: Vec<u8> = row.try_get("cert_fingerprint")?;
                Ok(NodeSummary {
                    id: parse_id(&id)?,
                    revoked,
                    created_at: u64_from_i64(created_at)?,
                    last_seen_at: last_seen_at.map(u64_from_i64).transpose()?,
                    cert_fingerprint: hex::encode(fingerprint),
                    address: row.try_get("address")?,
                    display_name: row.try_get("display_name")?,
                    country: row.try_get("country")?,
                    country_name: row.try_get("country_name")?,
                })
            })
            .collect()
    }

    pub async fn list_inbounds(&self) -> Result<Vec<InboundRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, protocol, settings, enabled, generation, created_at, updated_at
             FROM inbounds ORDER BY created_at, id",
        )
        .fetch_all(&self.pool)
        .await?;
        let node_rows = sqlx::query(
            "SELECT inbound_id, node_id FROM inbound_nodes ORDER BY inbound_id, node_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let user_rows = sqlx::query(
            "SELECT inbound_id, subscription_id, credentials, enabled
             FROM inbound_users ORDER BY inbound_id, subscription_id",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut nodes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in node_rows {
            let inbound_id: String = row.try_get("inbound_id")?;
            let node_id: String = row.try_get("node_id")?;
            nodes.entry(inbound_id).or_default().push(node_id);
        }
        let mut users: BTreeMap<String, Vec<InboundUserRecord>> = BTreeMap::new();
        for row in user_rows {
            let inbound_id: String = row.try_get("inbound_id")?;
            let subscription_id = u64_from_i64(row.try_get("subscription_id")?)?;
            let credentials: serde_json::Value = row.try_get("credentials")?;
            let enabled: bool = row.try_get("enabled")?;
            users
                .entry(inbound_id)
                .or_default()
                .push(InboundUserRecord {
                    subscription_id,
                    credentials,
                    enabled,
                });
        }

        rows.iter()
            .map(|row| {
                let id: String = row.try_get("id")?;
                Ok(InboundRecord {
                    nodes: nodes.remove(&id).unwrap_or_default(),
                    users: users.remove(&id).unwrap_or_default(),
                    id,
                    name: row.try_get("name")?,
                    protocol: row.try_get("protocol")?,
                    settings: row.try_get("settings")?,
                    enabled: row.try_get("enabled")?,
                    generation: u64_from_i64(row.try_get("generation")?)?,
                    created_at: u64_from_i64(row.try_get("created_at")?)?,
                    updated_at: u64_from_i64(row.try_get("updated_at")?)?,
                })
            })
            .collect()
    }

    pub async fn inbounds_for_node(&self, node_id: Id) -> Result<Vec<InboundRecord>, StoreError> {
        let target = node_id.to_string();
        Ok(self
            .list_inbounds()
            .await?
            .into_iter()
            .filter(|inbound| inbound.nodes.iter().any(|node| node == &target))
            .collect())
    }

    /// Outbounds that subscriptions using an inbound currently route through.
    ///
    /// Returns `(inbound_id, outbound_id, enabled)` for every distinct pair.
    pub async fn inbound_route_outbounds(&self) -> Result<Vec<(String, String, bool)>, StoreError> {
        let rows = sqlx::query(
            "SELECT DISTINCT iu.inbound_id, r.outbound_id, o.enabled
             FROM inbound_users iu
             JOIN subscription_routes r ON r.subscription_id = iu.subscription_id
             JOIN outbounds o ON o.id = r.outbound_id
             ORDER BY iu.inbound_id, r.outbound_id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok((
                    row.try_get("inbound_id")?,
                    row.try_get("outbound_id")?,
                    row.try_get("enabled")?,
                ))
            })
            .collect()
    }

    /// Credentials of every user on an inbound, used for address allocation.
    pub async fn inbound_user_credentials(
        &self,
        inbound_id: &str,
    ) -> Result<Vec<serde_json::Value>, StoreError> {
        let rows: Vec<serde_json::Value> =
            sqlx::query_scalar("SELECT credentials FROM inbound_users WHERE inbound_id = $1")
                .bind(inbound_id)
                .fetch_all(&self.pool)
                .await?;
        Ok(rows)
    }

    /// Private key already used by this subscription for WireGuard, if any.
    ///
    /// A client keypair is shared across a subscription's WireGuard inbounds so
    /// one generated config can hold every peer.
    pub async fn subscription_wireguard_private(
        &self,
        subscription_id: u64,
    ) -> Result<Option<String>, StoreError> {
        Ok(self
            .subscription_wireguard_privates(&[subscription_id])
            .await?
            .remove(&subscription_id))
    }

    /// Add a user to an inbound if it is not already present.
    ///
    /// Returns whether a row was inserted. Bumps the inbound generation and
    /// notifies its nodes so the new credentials reach the data plane.
    pub async fn ensure_inbound_user(
        &self,
        inbound_id: &str,
        subscription_id: u64,
        credentials: &serde_json::Value,
        provisioned_by: &str,
        now: u64,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let inserted = sqlx::query(
            "INSERT INTO inbound_users
                (inbound_id, subscription_id, credentials, enabled, provisioned_by)
             VALUES ($1, $2, $3, TRUE, $4)
             ON CONFLICT (inbound_id, subscription_id) DO NOTHING",
        )
        .bind(inbound_id)
        .bind(id_i64(subscription_id)?)
        .bind(credentials)
        .bind(provisioned_by)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            > 0;
        if inserted {
            bump_inbound(&mut tx, inbound_id, now).await?;
        }
        tx.commit().await?;
        Ok(inserted)
    }

    /// Remove a package-provisioned user from an inbound.
    ///
    /// Rows an admin added through the panel (`provisioned_by IS NULL`) are
    /// left alone. Returns
    /// whether a row was removed.
    pub async fn delete_inbound_user(
        &self,
        inbound_id: &str,
        subscription_id: u64,
        now: u64,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let removed = sqlx::query(
            "DELETE FROM inbound_users
             WHERE inbound_id = $1 AND subscription_id = $2 AND provisioned_by IS NOT NULL",
        )
        .bind(inbound_id)
        .bind(id_i64(subscription_id)?)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            > 0;
        if removed {
            bump_inbound(&mut tx, inbound_id, now).await?;
        }
        tx.commit().await?;
        Ok(removed)
    }

    pub async fn upsert_inbound(
        &self,
        input: InboundInput,
        now: u64,
    ) -> Result<InboundRecord, StoreError> {
        let id = input
            .id
            .clone()
            .unwrap_or_else(|| sheed_id::new().to_string());
        let mut tx = self.pool.begin().await?;
        let old_nodes: Vec<String> = if input.id.is_some() {
            sqlx::query_scalar("SELECT node_id FROM inbound_nodes WHERE inbound_id = $1")
                .bind(&id)
                .fetch_all(&mut *tx)
                .await?
        } else {
            Vec::new()
        };
        let row = sqlx::query(
            "INSERT INTO inbounds
                (id, name, protocol, settings, enabled, generation, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, 1, $6, $6)
             ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                protocol = EXCLUDED.protocol,
                settings = EXCLUDED.settings,
                enabled = EXCLUDED.enabled,
                generation = inbounds.generation + 1,
                updated_at = EXCLUDED.updated_at
             RETURNING generation, created_at, updated_at",
        )
        .bind(&id)
        .bind(&input.name)
        .bind(&input.protocol)
        .bind(&input.settings)
        .bind(input.enabled)
        .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM inbound_nodes WHERE inbound_id = $1")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        for node in &input.nodes {
            sqlx::query(
                "INSERT INTO inbound_nodes (inbound_id, node_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(&id)
            .bind(node)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("DELETE FROM inbound_users WHERE inbound_id = $1")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        for user in &input.users {
            sqlx::query(
                "INSERT INTO inbound_users
                    (inbound_id, subscription_id, credentials, enabled)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(&id)
            .bind(id_i64(user.subscription_id)?)
            .bind(&user.credentials)
            .bind(user.enabled)
            .execute(&mut *tx)
            .await?;
        }
        let mut notify_nodes = input.nodes.clone();
        notify_nodes.extend(old_nodes);
        notify_nodes.sort();
        notify_nodes.dedup();
        for node in notify_nodes {
            notify(&mut tx, NODE_SYNC_CHANNEL, &node).await?;
        }
        let generation = u64_from_i64(row.try_get("generation")?)?;
        let created_at = u64_from_i64(row.try_get("created_at")?)?;
        let updated_at = u64_from_i64(row.try_get("updated_at")?)?;
        tx.commit().await?;
        Ok(InboundRecord {
            id,
            name: input.name,
            protocol: input.protocol,
            settings: input.settings,
            enabled: input.enabled,
            generation,
            nodes: input.nodes,
            users: input
                .users
                .into_iter()
                .map(|user| InboundUserRecord {
                    subscription_id: user.subscription_id,
                    credentials: user.credentials,
                    enabled: user.enabled,
                })
                .collect(),
            created_at,
            updated_at,
        })
    }

    pub async fn set_inbound_enabled(
        &self,
        id: &str,
        enabled: bool,
        now: u64,
    ) -> Result<InboundRecord, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE inbounds SET enabled = $2, generation = generation + 1, updated_at = $3
             WHERE id = $1",
        )
        .bind(id)
        .bind(enabled)
        .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
        .execute(&mut *tx)
        .await?;
        let nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM inbound_nodes WHERE inbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        for node in &nodes {
            notify(&mut tx, NODE_SYNC_CHANNEL, node).await?;
        }
        tx.commit().await?;
        self.list_inbounds()
            .await?
            .into_iter()
            .find(|inbound| inbound.id == id)
            .ok_or(StoreError::Conflict("inbound not found"))
    }

    pub async fn set_inbound_nodes(
        &self,
        id: &str,
        nodes: &[String],
        now: u64,
    ) -> Result<InboundRecord, StoreError> {
        let mut tx = self.pool.begin().await?;
        let old_nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM inbound_nodes WHERE inbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        sqlx::query("DELETE FROM inbound_nodes WHERE inbound_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for node in nodes {
            sqlx::query(
                "INSERT INTO inbound_nodes (inbound_id, node_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(node)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "UPDATE inbounds SET generation = generation + 1, updated_at = $2 WHERE id = $1",
        )
        .bind(id)
        .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
        .execute(&mut *tx)
        .await?;
        let mut notify_nodes = nodes.to_vec();
        notify_nodes.extend(old_nodes);
        notify_nodes.sort();
        notify_nodes.dedup();
        for node in notify_nodes {
            notify(&mut tx, NODE_SYNC_CHANNEL, &node).await?;
        }
        tx.commit().await?;
        self.list_inbounds()
            .await?
            .into_iter()
            .find(|inbound| inbound.id == id)
            .ok_or(StoreError::Conflict("inbound not found"))
    }

    pub async fn delete_inbound(&self, id: &str) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM inbound_nodes WHERE inbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        sqlx::query("DELETE FROM inbounds WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for node in nodes {
            notify(&mut tx, NODE_SYNC_CHANNEL, &node).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn list_outbounds(&self) -> Result<Vec<OutboundRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, protocol, settings, enabled, generation, created_at, updated_at
             FROM outbounds ORDER BY created_at, id",
        )
        .fetch_all(&self.pool)
        .await?;
        let node_rows = sqlx::query(
            "SELECT outbound_id, node_id FROM outbound_nodes ORDER BY outbound_id, node_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut nodes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in node_rows {
            let outbound_id: String = row.try_get("outbound_id")?;
            let node_id: String = row.try_get("node_id")?;
            nodes.entry(outbound_id).or_default().push(node_id);
        }
        rows.iter()
            .map(|row| {
                let id: String = row.try_get("id")?;
                Ok(OutboundRecord {
                    nodes: nodes.remove(&id).unwrap_or_default(),
                    id,
                    name: row.try_get("name")?,
                    protocol: row.try_get("protocol")?,
                    settings: row.try_get("settings")?,
                    enabled: row.try_get("enabled")?,
                    generation: u64_from_i64(row.try_get("generation")?)?,
                    created_at: u64_from_i64(row.try_get("created_at")?)?,
                    updated_at: u64_from_i64(row.try_get("updated_at")?)?,
                })
            })
            .collect()
    }

    pub async fn outbounds_for_node(&self, node_id: Id) -> Result<Vec<OutboundRecord>, StoreError> {
        let target = node_id.to_string();
        Ok(self
            .list_outbounds()
            .await?
            .into_iter()
            .filter(|outbound| outbound.nodes.iter().any(|node| node == &target))
            .collect())
    }

    pub async fn upsert_outbound(
        &self,
        input: OutboundInput,
        now: u64,
    ) -> Result<OutboundRecord, StoreError> {
        let id = input
            .id
            .clone()
            .unwrap_or_else(|| sheed_id::new().to_string());
        let mut tx = self.pool.begin().await?;
        let old_nodes: Vec<String> = if input.id.is_some() {
            sqlx::query_scalar("SELECT node_id FROM outbound_nodes WHERE outbound_id = $1")
                .bind(&id)
                .fetch_all(&mut *tx)
                .await?
        } else {
            Vec::new()
        };
        let row = sqlx::query(
            "INSERT INTO outbounds
                (id, name, protocol, settings, enabled, generation, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, 1, $6, $6)
             ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                protocol = EXCLUDED.protocol,
                settings = EXCLUDED.settings,
                enabled = EXCLUDED.enabled,
                generation = outbounds.generation + 1,
                updated_at = EXCLUDED.updated_at
             RETURNING generation, created_at, updated_at",
        )
        .bind(&id)
        .bind(&input.name)
        .bind(&input.protocol)
        .bind(&input.settings)
        .bind(input.enabled)
        .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM outbound_nodes WHERE outbound_id = $1")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        for node in &input.nodes {
            sqlx::query(
                "INSERT INTO outbound_nodes (outbound_id, node_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(&id)
            .bind(node)
            .execute(&mut *tx)
            .await?;
        }
        let mut notify_nodes = input.nodes.clone();
        notify_nodes.extend(old_nodes);
        notify_nodes.sort();
        notify_nodes.dedup();
        for node in notify_nodes {
            notify(&mut tx, NODE_SYNC_CHANNEL, &node).await?;
        }
        let generation = u64_from_i64(row.try_get("generation")?)?;
        let created_at = u64_from_i64(row.try_get("created_at")?)?;
        let updated_at = u64_from_i64(row.try_get("updated_at")?)?;
        tx.commit().await?;
        Ok(OutboundRecord {
            id,
            name: input.name,
            protocol: input.protocol,
            settings: input.settings,
            enabled: input.enabled,
            generation,
            nodes: input.nodes,
            created_at,
            updated_at,
        })
    }

    pub async fn set_outbound_enabled(
        &self,
        id: &str,
        enabled: bool,
        now: u64,
    ) -> Result<OutboundRecord, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE outbounds SET enabled = $2, generation = generation + 1, updated_at = $3
             WHERE id = $1",
        )
        .bind(id)
        .bind(enabled)
        .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
        .execute(&mut *tx)
        .await?;
        let nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM outbound_nodes WHERE outbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        for node in &nodes {
            notify(&mut tx, NODE_SYNC_CHANNEL, node).await?;
        }
        tx.commit().await?;
        self.list_outbounds()
            .await?
            .into_iter()
            .find(|outbound| outbound.id == id)
            .ok_or(StoreError::Conflict("outbound not found"))
    }

    pub async fn set_outbound_nodes(
        &self,
        id: &str,
        nodes: &[String],
        now: u64,
    ) -> Result<OutboundRecord, StoreError> {
        let mut tx = self.pool.begin().await?;
        let old_nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM outbound_nodes WHERE outbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        sqlx::query("DELETE FROM outbound_nodes WHERE outbound_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for node in nodes {
            sqlx::query(
                "INSERT INTO outbound_nodes (outbound_id, node_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(node)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "UPDATE outbounds SET generation = generation + 1, updated_at = $2 WHERE id = $1",
        )
        .bind(id)
        .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
        .execute(&mut *tx)
        .await?;
        let mut notify_nodes = nodes.to_vec();
        notify_nodes.extend(old_nodes);
        notify_nodes.sort();
        notify_nodes.dedup();
        for node in notify_nodes {
            notify(&mut tx, NODE_SYNC_CHANNEL, &node).await?;
        }
        tx.commit().await?;
        self.list_outbounds()
            .await?
            .into_iter()
            .find(|outbound| outbound.id == id)
            .ok_or(StoreError::Conflict("outbound not found"))
    }

    pub async fn delete_outbound(&self, id: &str) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM outbound_nodes WHERE outbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        sqlx::query("DELETE FROM outbounds WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for node in nodes {
            notify(&mut tx, NODE_SYNC_CHANNEL, &node).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn list_user_templates(&self) -> Result<Vec<UserTemplateRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT template_id, name, description, enabled, quota_gb, duration_h,
                    device_limit, burnable, created_at, updated_at
             FROM user_templates ORDER BY created_at, template_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let inbound_rows = sqlx::query(
            "SELECT template_id, inbound_id FROM user_template_inbounds ORDER BY inbound_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let outbound_rows = sqlx::query(
            "SELECT template_id, outbound_id FROM user_template_outbounds ORDER BY outbound_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut inbounds: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in inbound_rows {
            inbounds
                .entry(row.try_get("template_id")?)
                .or_default()
                .push(row.try_get("inbound_id")?);
        }
        let mut outbounds: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in outbound_rows {
            outbounds
                .entry(row.try_get("template_id")?)
                .or_default()
                .push(row.try_get("outbound_id")?);
        }
        rows.iter()
            .map(|row| {
                let id: String = row.try_get("template_id")?;
                Ok(UserTemplateRecord {
                    inbound_ids: inbounds.remove(&id).unwrap_or_default(),
                    outbound_ids: outbounds.remove(&id).unwrap_or_default(),
                    template_id: id,
                    name: row.try_get("name")?,
                    description: row.try_get("description")?,
                    enabled: row.try_get("enabled")?,
                    quota_gb: u64_from_i64(row.try_get("quota_gb")?)?,
                    duration_h: u16::try_from(row.try_get::<i32, _>("duration_h")?)
                        .map_err(|_| StoreError::Corrupt("template duration out of range"))?,
                    device_limit: u8::try_from(row.try_get::<i32, _>("device_limit")?)
                        .map_err(|_| StoreError::Corrupt("template device limit out of range"))?,
                    burnable: row.try_get("burnable")?,
                    created_at: u64_from_i64(row.try_get("created_at")?)?,
                    updated_at: u64_from_i64(row.try_get("updated_at")?)?,
                })
            })
            .collect()
    }

    pub async fn upsert_user_template(
        &self,
        input: UserTemplateInput,
        now: u64,
    ) -> Result<UserTemplateRecord, StoreError> {
        let id = input
            .template_id
            .clone()
            .unwrap_or_else(|| sheed_id::new().to_string());
        let mut tx = self.pool.begin().await?;
        let now = i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?;
        let row = sqlx::query(
            "INSERT INTO user_templates (template_id, name, description, enabled, quota_gb,
                                         duration_h, device_limit, burnable, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
             ON CONFLICT (template_id) DO UPDATE SET
                name = EXCLUDED.name,
                description = EXCLUDED.description,
                enabled = EXCLUDED.enabled,
                quota_gb = EXCLUDED.quota_gb,
                duration_h = EXCLUDED.duration_h,
                device_limit = EXCLUDED.device_limit,
                burnable = EXCLUDED.burnable,
                updated_at = EXCLUDED.updated_at
             RETURNING created_at, updated_at",
        )
        .bind(&id)
        .bind(&input.name)
        .bind(&input.description)
        .bind(input.enabled)
        .bind(i64::try_from(input.quota_gb).unwrap_or(i64::MAX))
        .bind(i32::from(input.duration_h))
        .bind(i32::from(input.device_limit))
        .bind(input.burnable)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM user_template_inbounds WHERE template_id = $1")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        for inbound in &input.inbound_ids {
            sqlx::query(
                "INSERT INTO user_template_inbounds (template_id, inbound_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(&id)
            .bind(inbound)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("DELETE FROM user_template_outbounds WHERE template_id = $1")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        for outbound in &input.outbound_ids {
            sqlx::query(
                "INSERT INTO user_template_outbounds (template_id, outbound_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(&id)
            .bind(outbound)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(UserTemplateRecord {
            template_id: id,
            name: input.name,
            description: input.description,
            enabled: input.enabled,
            quota_gb: input.quota_gb,
            duration_h: input.duration_h,
            device_limit: input.device_limit,
            burnable: input.burnable,
            inbound_ids: input.inbound_ids,
            outbound_ids: input.outbound_ids,
            created_at: u64_from_i64(row.try_get("created_at")?)?,
            updated_at: u64_from_i64(row.try_get("updated_at")?)?,
        })
    }

    pub async fn set_user_template_access(
        &self,
        template_id: &str,
        inbound_ids: &[String],
        outbound_ids: &[String],
        now: u64,
    ) -> Result<UserTemplateRecord, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM user_template_inbounds WHERE template_id = $1")
            .bind(template_id)
            .execute(&mut *tx)
            .await?;
        for inbound in inbound_ids {
            sqlx::query(
                "INSERT INTO user_template_inbounds (template_id, inbound_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(template_id)
            .bind(inbound)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("DELETE FROM user_template_outbounds WHERE template_id = $1")
            .bind(template_id)
            .execute(&mut *tx)
            .await?;
        for outbound in outbound_ids {
            sqlx::query(
                "INSERT INTO user_template_outbounds (template_id, outbound_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(template_id)
            .bind(outbound)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("UPDATE user_templates SET updated_at = $2 WHERE template_id = $1")
            .bind(template_id)
            .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.list_user_templates()
            .await?
            .into_iter()
            .find(|template| template.template_id == template_id)
            .ok_or(StoreError::Conflict("user template not found"))
    }

    pub async fn delete_user_template(&self, template_id: &str) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let subscriptions: Vec<i64> = sqlx::query_scalar(
            "SELECT DISTINCT subscription_id FROM packages WHERE template_id = $1",
        )
        .bind(template_id)
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM user_templates WHERE template_id = $1")
            .bind(template_id)
            .execute(&mut *tx)
            .await?;
        for subscription_id in subscriptions {
            let subscription_id = u64_from_i64(subscription_id)?;
            prune_subscription_routes(&mut tx, subscription_id).await?;
            notify_subscription_nodes(&mut tx, subscription_id).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_subscription_access(
        &self,
        subscription_id: u64,
        inbound_ids: &[String],
        outbound_ids: &[String],
        now: u64,
    ) -> Result<SubscriptionAccess, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM subscription_inbounds WHERE subscription_id = $1")
            .bind(id_i64(subscription_id)?)
            .execute(&mut *tx)
            .await?;
        for inbound_id in inbound_ids {
            sqlx::query(
                "INSERT INTO subscription_inbounds (subscription_id, inbound_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(id_i64(subscription_id)?)
            .bind(inbound_id)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("DELETE FROM subscription_outbounds WHERE subscription_id = $1")
            .bind(id_i64(subscription_id)?)
            .execute(&mut *tx)
            .await?;
        for outbound_id in outbound_ids {
            sqlx::query(
                "INSERT INTO subscription_outbounds (subscription_id, outbound_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(id_i64(subscription_id)?)
            .bind(outbound_id)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("UPDATE subscriptions SET updated_at = $2 WHERE id = $1")
            .bind(id_i64(subscription_id)?)
            .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
            .execute(&mut *tx)
            .await?;
        prune_subscription_routes(&mut tx, subscription_id).await?;
        notify_subscription_nodes(&mut tx, subscription_id).await?;
        tx.commit().await?;
        self.subscription_access(subscription_id).await
    }

    pub async fn set_subscription_route(
        &self,
        subscription_id: u64,
        inbound_id: Option<&str>,
        outbound_id: &str,
        now: u64,
    ) -> Result<SubscriptionAccess, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO subscription_routes
                (subscription_id, inbound_id, outbound_id, updated_at)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (subscription_id, inbound_id) DO UPDATE SET
                outbound_id = EXCLUDED.outbound_id,
                updated_at = EXCLUDED.updated_at",
        )
        .bind(id_i64(subscription_id)?)
        .bind(inbound_id.unwrap_or(""))
        .bind(outbound_id)
        .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
        .execute(&mut *tx)
        .await?;
        notify_subscription_nodes(&mut tx, subscription_id).await?;
        tx.commit().await?;
        self.subscription_access(subscription_id).await
    }

    /// Create or re-activate one user-template package on one subscription.
    ///
    /// The package id is stable across re-issues so the public URL does not
    /// change; the token is rotated and the package access is refreshed from
    /// the current template.
    pub async fn add_package(
        &self,
        subscription_id: u64,
        template_id: &str,
        quota_id: Option<u64>,
        token: &str,
        now: u64,
    ) -> Result<PackageRecord, StoreError> {
        let mut tx = self.pool.begin().await?;
        let package_id = sheed_id::new().to_string();
        let row = sqlx::query(
            "INSERT INTO packages
                (package_id, subscription_id, template_id, name, description,
                 quota_gb, duration_h, device_limit, burnable, token, created_at)
             SELECT $1, $2, t.template_id, t.name, t.description,
                    t.quota_gb, t.duration_h, t.device_limit, t.burnable, $4, $5
             FROM user_templates t
             WHERE t.template_id = $3
             ON CONFLICT (subscription_id, template_id) DO UPDATE SET
                token = EXCLUDED.token,
                revoked = FALSE,
                name = EXCLUDED.name,
                description = EXCLUDED.description,
                quota_gb = EXCLUDED.quota_gb,
                duration_h = EXCLUDED.duration_h,
                device_limit = EXCLUDED.device_limit,
                burnable = EXCLUDED.burnable
             RETURNING package_id, created_at",
        )
        .bind(&package_id)
        .bind(id_i64(subscription_id)?)
        .bind(template_id)
        .bind(token)
        .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(StoreError::Conflict("user template not found"));
        };
        let package_id: String = row.try_get("package_id")?;
        sqlx::query("DELETE FROM package_inbounds WHERE package_id = $1")
            .bind(&package_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO package_inbounds (package_id, inbound_id)
             SELECT $1, inbound_id FROM user_template_inbounds WHERE template_id = $2
             ON CONFLICT DO NOTHING",
        )
        .bind(&package_id)
        .bind(template_id)
        .execute(&mut *tx)
        .await?;
        // Auto-assign serving nodes; existing assignments are kept (union).
        sqlx::query(
            "INSERT INTO assignments (node_id, subscription_id)
             SELECT DISTINCT n.id, $1
             FROM package_inbounds pi
             JOIN inbound_nodes inb ON inb.inbound_id = pi.inbound_id
             JOIN nodes n ON n.id = inb.node_id AND n.revoked = FALSE
             WHERE pi.package_id = $2
             ON CONFLICT DO NOTHING",
        )
        .bind(id_i64(subscription_id)?)
        .bind(&package_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM package_outbounds WHERE package_id = $1")
            .bind(&package_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO package_outbounds (package_id, outbound_id)
             SELECT $1, outbound_id FROM user_template_outbounds WHERE template_id = $2
             ON CONFLICT DO NOTHING",
        )
        .bind(&package_id)
        .bind(template_id)
        .execute(&mut *tx)
        .await?;
        if let Some(quota_id) = quota_id {
            sqlx::query(
                "INSERT INTO quota_packages (subscription_id, quota_id, package_id)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (subscription_id, quota_id) DO UPDATE SET
                    package_id = EXCLUDED.package_id",
            )
            .bind(id_i64(subscription_id)?)
            .bind(id_i64(quota_id)?)
            .bind(&package_id)
            .execute(&mut *tx)
            .await?;
        }
        prune_subscription_routes(&mut tx, subscription_id).await?;
        notify_subscription_nodes(&mut tx, subscription_id).await?;
        tx.commit().await?;
        self.package(&package_id)
            .await?
            .ok_or(StoreError::Conflict("package not found"))
    }

    /// Rotate the bearer token behind a package's public subscription URL.
    pub async fn rotate_package_token(
        &self,
        package_id: &str,
        token: &str,
    ) -> Result<Option<PackageRecord>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let subscription_id: Option<i64> = sqlx::query_scalar(
            "UPDATE packages SET token = $2 WHERE package_id = $1 RETURNING subscription_id",
        )
        .bind(package_id)
        .bind(token)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(subscription_id) = subscription_id {
            notify_subscription_nodes(&mut tx, u64_from_i64(subscription_id)?).await?;
        }
        tx.commit().await?;
        self.package(package_id).await
    }

    pub async fn package(&self, package_id: &str) -> Result<Option<PackageRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT package_id, subscription_id, template_id, name, description,
                    quota_gb, duration_h, device_limit, burnable, token, created_at,
                    revoked
             FROM packages
             WHERE package_id = $1",
        )
        .bind(package_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let subscription_id = u64_from_i64(row.try_get("subscription_id")?)?;
        let mut package = package_from_row(&row)?;
        package.inbound_ids = sqlx::query_scalar(
            "SELECT inbound_id FROM package_inbounds WHERE package_id = $1 ORDER BY inbound_id",
        )
        .bind(package_id)
        .fetch_all(&self.pool)
        .await?;
        package.outbound_ids = sqlx::query_scalar(
            "SELECT outbound_id FROM package_outbounds WHERE package_id = $1 ORDER BY outbound_id",
        )
        .bind(package_id)
        .fetch_all(&self.pool)
        .await?;
        package.quota_ids = sqlx::query_scalar(
            "SELECT quota_id FROM quota_packages
             WHERE subscription_id = $1 AND package_id = $2 ORDER BY quota_id",
        )
        .bind(id_i64(subscription_id)?)
        .bind(package_id)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(u64_from_i64)
        .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(package))
    }

    pub async fn list_packages(
        &self,
        subscription_id: u64,
    ) -> Result<Vec<PackageRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT package_id, subscription_id, template_id, name, description,
                    quota_gb, duration_h, device_limit, burnable, token, created_at,
                    revoked
             FROM packages
             WHERE subscription_id = $1
             ORDER BY created_at, package_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        let mut packages = rows
            .iter()
            .map(package_from_row)
            .collect::<Result<Vec<_>, _>>()?;
        let inbound_rows = sqlx::query(
            "SELECT pi.package_id, pi.inbound_id
             FROM package_inbounds pi
             JOIN packages p ON p.package_id = pi.package_id
             WHERE p.subscription_id = $1
             ORDER BY pi.inbound_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        let outbound_rows = sqlx::query(
            "SELECT po.package_id, po.outbound_id
             FROM package_outbounds po
             JOIN packages p ON p.package_id = po.package_id
             WHERE p.subscription_id = $1
             ORDER BY po.outbound_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        let quota_rows = sqlx::query(
            "SELECT quota_id, package_id FROM quota_packages
             WHERE subscription_id = $1 ORDER BY quota_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        let mut inbounds: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in inbound_rows {
            inbounds
                .entry(row.try_get("package_id")?)
                .or_default()
                .push(row.try_get("inbound_id")?);
        }
        let mut outbounds: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in outbound_rows {
            outbounds
                .entry(row.try_get("package_id")?)
                .or_default()
                .push(row.try_get("outbound_id")?);
        }
        let mut quotas: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for row in quota_rows {
            quotas
                .entry(row.try_get("package_id")?)
                .or_default()
                .push(u64_from_i64(row.try_get("quota_id")?)?);
        }
        for package in &mut packages {
            package.inbound_ids = inbounds.remove(&package.package_id).unwrap_or_default();
            package.outbound_ids = outbounds.remove(&package.package_id).unwrap_or_default();
            package.quota_ids = quotas.remove(&package.package_id).unwrap_or_default();
        }
        Ok(packages)
    }

    /// Revoke one package and remove its issued access.
    pub async fn revoke_package(
        &self,
        package_id: &str,
        now: u64,
    ) -> Result<Option<u64>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "UPDATE packages SET revoked = TRUE
             WHERE package_id = $1
             RETURNING subscription_id",
        )
        .bind(package_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            tx.commit().await?;
            return Ok(None);
        };
        let subscription_id = u64_from_i64(row.try_get("subscription_id")?)?;
        sqlx::query("DELETE FROM package_inbounds WHERE package_id = $1")
            .bind(package_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM package_outbounds WHERE package_id = $1")
            .bind(package_id)
            .execute(&mut *tx)
            .await?;
        let _ = now;
        prune_subscription_routes(&mut tx, subscription_id).await?;
        notify_subscription_nodes(&mut tx, subscription_id).await?;
        tx.commit().await?;
        Ok(Some(subscription_id))
    }

    pub async fn set_quota_package(
        &self,
        subscription_id: u64,
        quota_id: u64,
        package_id: &str,
    ) -> Result<(), StoreError> {
        let result = sqlx::query(
            "INSERT INTO quota_packages (subscription_id, quota_id, package_id)
             SELECT $1, $2, $3
             WHERE EXISTS (
                 SELECT 1 FROM packages
                 WHERE package_id = $3 AND subscription_id = $1
             )
             ON CONFLICT (subscription_id, quota_id) DO UPDATE SET
                package_id = EXCLUDED.package_id",
        )
        .bind(id_i64(subscription_id)?)
        .bind(id_i64(quota_id)?)
        .bind(package_id)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::Conflict("package not found"));
        }
        Ok(())
    }

    /// Quota ids owned by each package on one subscription.
    pub async fn quota_packages(
        &self,
        subscription_id: u64,
    ) -> Result<BTreeMap<u64, String>, StoreError> {
        let rows = sqlx::query(
            "SELECT quota_id, package_id FROM quota_packages
             WHERE subscription_id = $1 ORDER BY quota_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok((
                    u64_from_i64(row.try_get("quota_id")?)?,
                    row.try_get("package_id")?,
                ))
            })
            .collect()
    }

    /// Remove a route (default when `inbound_id` is `None`).
    pub async fn delete_subscription_route(
        &self,
        subscription_id: u64,
        inbound_id: Option<&str>,
        now: u64,
    ) -> Result<SubscriptionAccess, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "DELETE FROM subscription_routes
             WHERE subscription_id = $1 AND inbound_id = $2",
        )
        .bind(id_i64(subscription_id)?)
        .bind(inbound_id.unwrap_or(""))
        .execute(&mut *tx)
        .await?;
        let _ = now;
        notify_subscription_nodes(&mut tx, subscription_id).await?;
        tx.commit().await?;
        self.subscription_access(subscription_id).await
    }

    pub async fn assigned_marks_for_node(
        &self,
        node_id: Id,
    ) -> Result<Vec<AssignedMark>, StoreError> {
        let rows = sqlx::query(
            "SELECT a.subscription_id, s.fwmark
             FROM assignments a JOIN subscriptions s ON s.id = a.subscription_id
             WHERE a.node_id = $1 ORDER BY a.subscription_id",
        )
        .bind(node_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(AssignedMark {
                    subscription_id: u64_from_i64(row.try_get("subscription_id")?)?,
                    fwmark: u64_from_i64(row.try_get("fwmark")?)?,
                })
            })
            .collect()
    }

    pub async fn routes_for_node(&self, node_id: Id) -> Result<Vec<NodeRoute>, StoreError> {
        let rows = sqlx::query(
            "SELECT a.subscription_id, r.fwmark, r.inbound_id, r.outbound_id, o.enabled,
                    ARRAY(
                        SELECT qp.quota_id
                        FROM packages p
                        JOIN package_outbounds po ON po.package_id = p.package_id
                        LEFT JOIN quota_packages qp
                          ON qp.subscription_id = p.subscription_id
                         AND qp.package_id = p.package_id
                        WHERE p.subscription_id = r.subscription_id
                          AND p.revoked = FALSE
                          AND po.outbound_id = r.outbound_id
                        ORDER BY p.created_at, p.package_id
                    ) AS quota_ids
             FROM assignments a
             JOIN subscriptions s ON s.id = a.subscription_id
             JOIN subscription_routes r ON r.subscription_id = a.subscription_id
             JOIN outbounds o ON o.id = r.outbound_id
             WHERE a.node_id = $1
             ORDER BY a.subscription_id, r.inbound_id",
        )
        .bind(node_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let inbound_id: String = row.try_get("inbound_id")?;
                Ok(NodeRoute {
                    subscription_id: u64_from_i64(row.try_get("subscription_id")?)?,
                    fwmark: u64_from_i64(row.try_get("fwmark")?)?,
                    inbound_id: if inbound_id.is_empty() {
                        None
                    } else {
                        Some(inbound_id)
                    },
                    outbound_id: row.try_get("outbound_id")?,
                    outbound_enabled: row.try_get("enabled")?,
                    quota_ids: row
                        .try_get::<Vec<Option<i64>>, _>("quota_ids")?
                        .into_iter()
                        .map(|value| value.map(u64_from_i64).transpose())
                        .collect::<Result<Vec<_>, _>>()?,
                })
            })
            .collect()
    }

    /// Quota ids that are explicitly owned by a package for each subscription.
    /// Direct `activate_quota` quotas are absent and remain account-level.
    pub async fn quota_ids_for_subscriptions(
        &self,
        subscription_ids: &[u64],
    ) -> Result<BTreeMap<u64, BTreeSet<u64>>, StoreError> {
        if subscription_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let ids = subscription_ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;
        let rows = sqlx::query(
            "SELECT qp.subscription_id, qp.quota_id
             FROM quota_packages qp
             JOIN packages p
               ON p.package_id = qp.package_id
              AND p.subscription_id = qp.subscription_id
             WHERE qp.subscription_id = ANY($1)
               AND p.revoked = FALSE",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await?;
        let mut out: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        for row in rows {
            out.entry(u64_from_i64(row.try_get("subscription_id")?)?)
                .or_default()
                .insert(u64_from_i64(row.try_get("quota_id")?)?);
        }
        Ok(out)
    }

    /// Shared listener groups for a node.
    pub async fn listener_groups_for_node(
        &self,
        node_id: Id,
    ) -> Result<Vec<ListenerGroupRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT node_id, inbound_id, outbound_id, port, address
             FROM inbound_listener_groups
             WHERE node_id = $1
             ORDER BY inbound_id, outbound_id",
        )
        .bind(node_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(ListenerGroupRecord {
                    node_id: row.try_get("node_id")?,
                    inbound_id: row.try_get("inbound_id")?,
                    outbound_id: row.try_get("outbound_id")?,
                    port: u16::try_from(row.try_get::<i32, _>("port")?)
                        .map_err(|_| StoreError::Corrupt("listener group port out of range"))?,
                    address: row.try_get("address")?,
                })
            })
            .collect()
    }

    /// Allocate any missing listener groups, then return the node's groups.
    ///
    /// The first group for an inbound keeps the inbound template's port so
    /// existing client profiles continue to work. Additional groups start at
    /// 1024 (or the template port when it is higher). Tunnel addresses
    /// increment the third octet of the template so two groups on one node
    /// never share a subnet.
    pub async fn ensure_listener_groups(
        &self,
        node_id: Id,
        groups: &[ListenerGroupInput],
        now: u64,
    ) -> Result<Vec<ListenerGroupRecord>, StoreError> {
        let node = node_id.to_string();
        for group in groups {
            let existing: Option<(i32,)> = sqlx::query_as(
                "SELECT port FROM inbound_listener_groups
                 WHERE node_id = $1 AND inbound_id = $2 AND outbound_id = $3",
            )
            .bind(&node)
            .bind(&group.inbound_id)
            .bind(&group.outbound_id)
            .fetch_optional(&self.pool)
            .await?;
            if existing.is_some() {
                continue;
            }
            let has_inbound_group: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1 FROM inbound_listener_groups
                    WHERE node_id = $1 AND inbound_id = $2
                )",
            )
            .bind(&node)
            .bind(&group.inbound_id)
            .fetch_one(&self.pool)
            .await?;
            let base = if has_inbound_group || group.base_port == 0 {
                group.base_port.max(1024)
            } else {
                group.base_port
            };
            let port = self.allocate_listener_port(&node, base).await?;
            let address = match group.base_address.as_deref() {
                Some(base) => self.allocate_listener_address(&node, base).await?,
                None => String::new(),
            };
            sqlx::query(
                "INSERT INTO inbound_listener_groups
                 (node_id, inbound_id, outbound_id, port, address, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (node_id, inbound_id, outbound_id) DO NOTHING",
            )
            .bind(&node)
            .bind(&group.inbound_id)
            .bind(&group.outbound_id)
            .bind(i32::from(port))
            .bind(&address)
            .bind(i64::try_from(now).unwrap_or(i64::MAX))
            .execute(&self.pool)
            .await?;
        }
        // Remove groups that no longer have a route on this node. The
        // port/subnet rows are stable while the group exists.
        let inbound_ids: Vec<String> = groups
            .iter()
            .map(|group| group.inbound_id.clone())
            .collect();
        let outbound_ids: Vec<String> = groups
            .iter()
            .map(|group| group.outbound_id.clone())
            .collect();
        sqlx::query(
            "DELETE FROM inbound_listener_groups g
             WHERE g.node_id = $1
               AND NOT EXISTS (
                   SELECT 1
                   FROM unnest($2::text[], $3::text[]) AS k(inbound_id, outbound_id)
                   WHERE k.inbound_id = g.inbound_id
                     AND k.outbound_id = g.outbound_id
               )",
        )
        .bind(&node)
        .bind(&inbound_ids)
        .bind(&outbound_ids)
        .execute(&self.pool)
        .await?;
        self.listener_groups_for_node(node_id).await
    }

    async fn allocate_listener_port(&self, node: &str, base: u16) -> Result<u16, StoreError> {
        let start = if base == 0 { 1024 } else { base };
        for port in start..=u16::MAX {
            let taken: Option<(i32,)> = sqlx::query_as(
                "SELECT 1 FROM inbound_listener_groups WHERE node_id = $1 AND port = $2",
            )
            .bind(node)
            .bind(i32::from(port))
            .fetch_optional(&self.pool)
            .await?;
            if taken.is_none() {
                return Ok(port);
            }
        }
        Err(StoreError::Conflict("no free listener port"))
    }

    async fn allocate_listener_address(
        &self,
        node: &str,
        base: &str,
    ) -> Result<String, StoreError> {
        let (address, prefix) = base.split_once('/').unwrap_or((base, "24"));
        let address: std::net::Ipv4Addr = address
            .parse()
            .map_err(|_| StoreError::Corrupt("listener group base address is not IPv4"))?;
        let octets = address.octets();
        for offset in 0..=255u16 {
            let third = u16::from(octets[2]) + offset;
            if third > 255 {
                break;
            }
            let candidate = format!(
                "{}.{}.{}.{}/{}",
                octets[0], octets[1], third, octets[3], prefix
            );
            let taken: Option<(i32,)> = sqlx::query_as(
                "SELECT 1 FROM inbound_listener_groups WHERE node_id = $1 AND address = $2",
            )
            .bind(node)
            .bind(&candidate)
            .fetch_optional(&self.pool)
            .await?;
            if taken.is_none() {
                return Ok(candidate);
            }
        }
        Err(StoreError::Conflict("no free listener subnet"))
    }

    pub async fn subscription_access(
        &self,
        subscription_id: u64,
    ) -> Result<SubscriptionAccess, StoreError> {
        let row = sqlx::query("SELECT fwmark FROM subscriptions WHERE id = $1")
            .bind(id_i64(subscription_id)?)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::Conflict("subscription not found"))?;
        let fwmark = u64_from_i64(row.try_get("fwmark")?)?;
        let template_ids: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT template_id FROM packages
             WHERE subscription_id = $1 AND revoked = FALSE ORDER BY template_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        let package_inbounds: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT pi.inbound_id
             FROM packages p
             JOIN package_inbounds pi ON pi.package_id = p.package_id
             WHERE p.subscription_id = $1 AND p.revoked = FALSE
             ORDER BY pi.inbound_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        let package_outbounds: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT po.outbound_id
             FROM packages p
             JOIN package_outbounds po ON po.package_id = p.package_id
             WHERE p.subscription_id = $1 AND p.revoked = FALSE
             ORDER BY po.outbound_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        let explicit_inbounds: Vec<String> = sqlx::query_scalar(
            "SELECT inbound_id FROM subscription_inbounds
             WHERE subscription_id = $1 ORDER BY inbound_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        let explicit_outbounds: Vec<String> = sqlx::query_scalar(
            "SELECT outbound_id FROM subscription_outbounds
             WHERE subscription_id = $1 ORDER BY outbound_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        let inbound_ids: BTreeSet<String> = package_inbounds
            .into_iter()
            .chain(explicit_inbounds)
            .collect();
        let outbound_ids: BTreeSet<String> = package_outbounds
            .into_iter()
            .chain(explicit_outbounds)
            .collect();
        let route_rows = sqlx::query(
            "SELECT inbound_id, outbound_id, fwmark FROM subscription_routes
             WHERE subscription_id = $1 ORDER BY inbound_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        let routes = route_rows
            .iter()
            .map(|row| {
                let inbound_id: String = row.try_get("inbound_id")?;
                Ok(SubscriptionRoute {
                    inbound_id: if inbound_id.is_empty() {
                        None
                    } else {
                        Some(inbound_id)
                    },
                    outbound_id: row.try_get("outbound_id")?,
                    fwmark: u64_from_i64(row.try_get("fwmark")?)?,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let packages = self.list_packages(subscription_id).await?;
        Ok(SubscriptionAccess {
            subscription_id,
            fwmark,
            template_ids,
            packages,
            inbound_ids: inbound_ids.into_iter().collect(),
            outbound_ids: outbound_ids.into_iter().collect(),
            routes,
        })
    }

    pub async fn count_nodes(&self) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nodes")
            .fetch_one(&self.pool)
            .await?;
        u64_from_i64(count)
    }

    pub async fn count_subscriptions(&self) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM subscriptions")
            .fetch_one(&self.pool)
            .await?;
        u64_from_i64(count)
    }

    pub async fn list_subscriptions(
        &self,
        limit: usize,
    ) -> Result<Vec<SubscriptionSummary>, StoreError> {
        Ok(self.list_subscriptions_page(None, None, limit).await?.items)
    }

    /// Search and keyset-paginate subscriptions by id.
    pub async fn list_subscriptions_page(
        &self,
        query: Option<&str>,
        after: Option<u64>,
        limit: usize,
    ) -> Result<SubscriptionPage, StoreError> {
        self.list_subscriptions_page_scoped(query, after, limit, None)
            .await
    }

    /// Search and keyset-paginate subscriptions, optionally restricted to one
    /// managing admin.
    pub async fn list_subscriptions_page_scoped(
        &self,
        query: Option<&str>,
        after: Option<u64>,
        limit: usize,
        managed_by: Option<u64>,
    ) -> Result<SubscriptionPage, StoreError> {
        let limit = limit.clamp(1, 1000) as i64;
        let pattern = query
            .filter(|value| !value.is_empty())
            .map(|value| format!("%{}%", escape_like(value)));
        let rows = sqlx::query(
            "SELECT id, user_id, name, control_version, state, next_event_at, last_usage_at,
                    (SELECT COUNT(*) FROM packages p
                     WHERE p.subscription_id = subscriptions.id
                       AND p.revoked = FALSE) AS package_count,
                    COALESCE((SELECT SUM(bytes) FROM subscription_quota_overage o
                              WHERE o.subscription_id = subscriptions.id), 0)::bigint
                        AS overage_bytes
             FROM subscriptions
             WHERE ($1::text IS NULL OR id::text ILIKE $1 ESCAPE '\\' OR name ILIKE $1 ESCAPE '\\')
               AND ($2::bigint IS NULL OR id > $2)
               AND ($4::bigint IS NULL OR managed_by = $4)
             ORDER BY id
             LIMIT $3",
        )
        .bind(pattern.as_deref())
        .bind(after.map(id_i64).transpose()?)
        .bind(limit + 1)
        .bind(managed_by.map(id_i64).transpose()?)
        .fetch_all(&self.pool)
        .await?;

        let mut items = rows
            .iter()
            .map(|row| {
                let item = decode_subscription(row)?;
                let name: Option<String> = row.try_get("name")?;
                let user_id: i64 = row.try_get("user_id")?;
                let remaining_bytes = item.subscription.estimated_remaining_bytes();
                let overage_bytes = u64_from_i64(row.try_get("overage_bytes")?)?;
                Ok(SubscriptionSummary {
                    id: item.id,
                    user_id: u64_from_i64(user_id)?,
                    name,
                    control_version: item.control_version,
                    balance_centi: item.subscription.balance_centi(),
                    active_quota_id: item.subscription.active().map(|quota| quota.id()),
                    remaining_bytes,
                    overage_bytes,
                    net_remaining_bytes: i64::try_from(remaining_bytes)
                        .unwrap_or(i64::MAX)
                        .saturating_sub(i64::try_from(overage_bytes).unwrap_or(i64::MAX)),
                    packages: usize::try_from(row.try_get::<i64, _>("package_count")?)
                        .unwrap_or(usize::MAX),
                    quotas: item.subscription.quotas().len(),
                    last_event_at: item.subscription.last_event_at(),
                    last_usage_at: row
                        .try_get::<Option<i64>, _>("last_usage_at")?
                        .map(u64_from_i64)
                        .transpose()?,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let has_more = items.len() as i64 > limit;
        if has_more {
            items.truncate(limit as usize);
        }
        let next_cursor = if has_more {
            items.last().map(|item| item.id)
        } else {
            None
        };
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM subscriptions
             WHERE ($1::text IS NULL OR id::text ILIKE $1 ESCAPE '\\' OR name ILIKE $1 ESCAPE '\\')
               AND ($2::bigint IS NULL OR managed_by = $2)",
        )
        .bind(pattern.as_deref())
        .bind(managed_by.map(id_i64).transpose()?)
        .fetch_one(&self.pool)
        .await?;
        Ok(SubscriptionPage {
            items,
            total: u64_from_i64(total)?,
            next_cursor,
        })
    }

    /// Allocate the next machine-appointed subscription id.
    pub async fn next_subscription_id(&self) -> Result<u64, StoreError> {
        let id: i64 = sqlx::query_scalar("SELECT nextval('subscription_id_seq')")
            .fetch_one(&self.pool)
            .await?;
        u64_from_i64(id)
    }

    /// Insert a new subscription without overwriting an existing row.
    pub async fn insert_subscription(
        &self,
        subscription: &Subscription,
        control_version: i64,
        now: u64,
    ) -> Result<(), StoreError> {
        self.insert_subscription_named(subscription, None, control_version, now)
            .await
    }

    /// Insert a new subscription as its own user.
    pub async fn insert_subscription_for_user(
        &self,
        subscription: &Subscription,
        user_id: u64,
        control_version: i64,
        now: u64,
    ) -> Result<(), StoreError> {
        self.insert_subscription_named_for_user(subscription, None, user_id, control_version, now)
            .await
    }

    /// Insert a new subscription with an optional display name.
    pub async fn insert_subscription_named(
        &self,
        subscription: &Subscription,
        name: Option<&str>,
        control_version: i64,
        now: u64,
    ) -> Result<(), StoreError> {
        self.insert_subscription_named_for_user(
            subscription,
            name,
            subscription.id(),
            control_version,
            now,
        )
        .await
    }

    /// Insert a new subscription as a channel of `user_id`.
    pub async fn insert_subscription_named_for_user(
        &self,
        subscription: &Subscription,
        name: Option<&str>,
        user_id: u64,
        control_version: i64,
        now: u64,
    ) -> Result<(), StoreError> {
        let blob = postcard::to_stdvec(&subscription.snapshot())?;
        sqlx::query(
            "INSERT INTO subscriptions
                (id, user_id, name, control_version, state, next_event_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id_i64(subscription.id())?)
        .bind(id_i64(user_id)?)
        .bind(name)
        .bind(control_version)
        .bind(blob)
        .bind(next_event_at(subscription)?)
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await
        .map_err(map_conflict("subscription already exists"))?;
        Ok(())
    }

    /// Managing panel admin for a subscription. `None` means the subscription
    /// does not exist; `Some(None)` means it is unowned.
    pub async fn subscription_manager(&self, id: u64) -> Result<Option<Option<u64>>, StoreError> {
        let row = sqlx::query("SELECT managed_by FROM subscriptions WHERE id = $1")
            .bind(id_i64(id)?)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let manager: Option<i64> = row.try_get("managed_by")?;
        Ok(Some(manager.map(u64_from_i64).transpose()?))
    }

    pub async fn set_subscription_manager(
        &self,
        id: u64,
        manager_id: u64,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query("UPDATE subscriptions SET managed_by = $2 WHERE id = $1")
            .bind(id_i64(id)?)
            .bind(id_i64(manager_id)?)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn package_subscription_id(
        &self,
        package_id: &str,
    ) -> Result<Option<u64>, StoreError> {
        let id: Option<i64> =
            sqlx::query_scalar("SELECT subscription_id FROM packages WHERE package_id = $1")
                .bind(package_id)
                .fetch_optional(&self.pool)
                .await?;
        id.map(u64_from_i64).transpose()
    }

    /// The public user that owns a channel subscription.
    pub async fn user_id_for_subscription(&self, id: u64) -> Result<Option<u64>, StoreError> {
        let row = sqlx::query("SELECT user_id FROM subscriptions WHERE id = $1")
            .bind(id_i64(id)?)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|row| {
            let user_id: i64 = row.try_get("user_id")?;
            u64_from_i64(user_id)
        })
        .transpose()
    }

    /// All channel subscription ids for a user, oldest first.
    pub async fn subscription_ids_for_user(&self, user_id: u64) -> Result<Vec<u64>, StoreError> {
        let rows = sqlx::query_scalar::<_, i64>(
            "SELECT id FROM subscriptions WHERE user_id = $1 ORDER BY id",
        )
        .bind(id_i64(user_id)?)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(u64_from_i64).collect()
    }

    pub async fn count_packages(&self, subscription_id: u64) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM packages
             WHERE subscription_id = $1 AND revoked = FALSE",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_one(&self.pool)
        .await?;
        u64_from_i64(count)
    }

    /// Channel summaries for a public user, oldest first.
    pub async fn channel_summaries_for_user(
        &self,
        user_id: u64,
    ) -> Result<Vec<SubscriptionSummary>, StoreError> {
        let ids = self.subscription_ids_for_user(user_id).await?;
        let mut summaries = Vec::with_capacity(ids.len());
        for id in ids {
            let Some(item) = self.load_subscription(id).await? else {
                continue;
            };
            let name = self.subscription_name(id).await?;
            let remaining_bytes = item.subscription.estimated_remaining_bytes();
            let overage_bytes = self
                .quota_overage(id)
                .await?
                .values()
                .copied()
                .fold(0u64, u64::saturating_add);
            summaries.push(SubscriptionSummary {
                id,
                user_id,
                name,
                control_version: item.control_version,
                balance_centi: item.subscription.balance_centi(),
                active_quota_id: item.subscription.active().map(|quota| quota.id()),
                remaining_bytes,
                overage_bytes,
                net_remaining_bytes: i64::try_from(remaining_bytes)
                    .unwrap_or(i64::MAX)
                    .saturating_sub(i64::try_from(overage_bytes).unwrap_or(i64::MAX)),
                packages: usize::try_from(self.count_packages(id).await?).unwrap_or(usize::MAX),
                quotas: item.subscription.quotas().len(),
                last_event_at: item.subscription.last_event_at(),
                last_usage_at: self.subscription_last_usage(id).await?,
            });
        }
        Ok(summaries)
    }

    pub async fn subscription_last_usage(&self, id: u64) -> Result<Option<u64>, StoreError> {
        let value: Option<i64> =
            sqlx::query_scalar("SELECT last_usage_at FROM subscriptions WHERE id = $1")
                .bind(id_i64(id)?)
                .fetch_optional(&self.pool)
                .await?
                .flatten();
        value.map(u64_from_i64).transpose()
    }

    /// Move a subscription under a public user.
    pub async fn set_subscription_user(&self, id: u64, user_id: u64) -> Result<bool, StoreError> {
        let updated = sqlx::query("UPDATE subscriptions SET user_id = $2 WHERE id = $1")
            .bind(id_i64(id)?)
            .bind(id_i64(user_id)?)
            .execute(&self.pool)
            .await?
            .rows_affected()
            > 0;
        Ok(updated)
    }

    /// Read the display name for an existing subscription.
    pub async fn subscription_name(&self, id: u64) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT name FROM subscriptions WHERE id = $1")
            .bind(id_i64(id)?)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(row) => Ok(row.try_get("name")?),
            None => Ok(None),
        }
    }

    /// Readiness probe: verifies that the pool can execute a trivial query.
    pub async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    pub async fn load_all(&self) -> Result<PersistedMaster, StoreError> {
        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;
        let subscriptions = rows
            .iter()
            .map(decode_subscription)
            .collect::<Result<Vec<_>, _>>()?;

        let rows = sqlx::query(
            "SELECT node_id, subscription_id FROM assignments ORDER BY node_id, subscription_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let assignments = rows
            .iter()
            .map(|row| {
                let node: String = row.try_get("node_id")?;
                let subscription: i64 = row.try_get("subscription_id")?;
                Ok((parse_id(&node)?, u64_from_i64(subscription)?))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;

        Ok(PersistedMaster {
            subscriptions,
            assignments,
        })
    }

    pub async fn load_subscription(
        &self,
        subscription_id: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        let row = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions WHERE id = $1",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_subscription).transpose()
    }

    pub async fn load_subscriptions(
        &self,
        subscription_ids: &[u64],
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        if subscription_ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids = subscription_ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;
        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions
             WHERE id = ANY($1) ORDER BY id",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(decode_subscription)
            .collect::<Result<Vec<_>, _>>()
    }

    /// Atomically activate a quota on a locked subscription row.
    pub async fn activate(
        &self,
        subscription_id: u64,
        quota: sheed_billing::Quota,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        self.update(subscription_id, now, |subscription, effective| {
            subscription.activate(quota, effective)?;
            Ok(true)
        })
        .await
    }

    pub async fn credit(
        &self,
        subscription_id: u64,
        centi: u64,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        self.update(subscription_id, now, |subscription, effective| {
            subscription.credit(centi, effective)?;
            Ok(true)
        })
        .await
    }

    pub async fn debit(
        &self,
        subscription_id: u64,
        centi: u64,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        self.update(subscription_id, now, |subscription, effective| {
            subscription.debit(centi, effective)?;
            Ok(true)
        })
        .await
    }

    pub async fn burn_quota(
        &self,
        subscription_id: u64,
        quota_id: u64,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        self.update(subscription_id, now, |subscription, effective| {
            subscription.burn(quota_id, effective)
        })
        .await
    }

    pub async fn void_quota(
        &self,
        subscription_id: u64,
        quota_id: u64,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        self.update(subscription_id, now, |subscription, effective| {
            subscription.void_quota(quota_id, effective)
        })
        .await
    }

    pub async fn set_active_devices(
        &self,
        subscription_id: u64,
        devices: u32,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        self.update(subscription_id, now, |subscription, effective| {
            subscription.set_active_devices(devices, effective)?;
            Ok(true)
        })
        .await
    }

    pub async fn batch_credit(
        &self,
        subscription_ids: &[u64],
        centi: u64,
        now: u64,
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        self.batch_update(subscription_ids, now, |subscription, effective| {
            subscription.credit(centi, effective)?;
            Ok(true)
        })
        .await
    }

    pub async fn batch_debit(
        &self,
        subscription_ids: &[u64],
        centi: u64,
        now: u64,
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        self.batch_update(subscription_ids, now, |subscription, effective| {
            subscription.debit(centi, effective)?;
            Ok(true)
        })
        .await
    }

    pub async fn batch_activate(
        &self,
        subscription_ids: &[u64],
        quota: sheed_billing::Quota,
        now: u64,
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        self.batch_update(subscription_ids, now, |subscription, effective| {
            subscription.activate(quota.clone(), effective)?;
            Ok(true)
        })
        .await
    }

    pub async fn batch_set_active_devices(
        &self,
        subscription_ids: &[u64],
        devices: u32,
        now: u64,
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        self.batch_update(subscription_ids, now, |subscription, effective| {
            subscription.set_active_devices(devices, effective)?;
            Ok(true)
        })
        .await
    }

    /// Apply one billing mutation to every selected subscription in a single
    /// transaction. Any error rolls the whole batch back.
    pub async fn batch_update<F>(
        &self,
        subscription_ids: &[u64],
        now: u64,
        mut change: F,
    ) -> Result<Vec<PersistedSubscription>, StoreError>
    where
        F: FnMut(&mut Subscription, u64) -> Result<bool, BillingError>,
    {
        let mut ids = subscription_ids.to_vec();
        ids.sort_unstable();
        ids.dedup();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql_ids = ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;

        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at
             FROM subscriptions
             WHERE id = ANY($1)
             ORDER BY id
             FOR UPDATE",
        )
        .bind(&sql_ids)
        .fetch_all(&mut *tx)
        .await?;
        let mut items = rows
            .iter()
            .map(decode_subscription)
            .collect::<Result<Vec<_>, StoreError>>()?;
        if items.len() != ids.len() {
            let existing: std::collections::BTreeSet<u64> =
                items.iter().map(|item| item.id).collect();
            let missing = ids
                .into_iter()
                .find(|id| !existing.contains(id))
                .unwrap_or_default();
            return Err(StoreError::UnknownSubscription(missing));
        }

        let mut changed = Vec::with_capacity(items.len());
        for item in &mut items {
            let effective = now.max(item.subscription.last_event_at());
            if change(&mut item.subscription, effective)? {
                item.control_version = item.control_version.saturating_add(1);
                item.next_event_at = next_event_at(&item.subscription)?;
                upsert_subscription(&mut tx, item, now_i64(effective)?, true).await?;
                changed.push(item.clone());
            }
        }
        tx.commit().await?;
        Ok(changed)
    }

    async fn update<F>(
        &self,
        subscription_id: u64,
        now: u64,
        change: F,
    ) -> Result<Option<PersistedSubscription>, StoreError>
    where
        F: FnOnce(&mut Subscription, u64) -> Result<bool, BillingError>,
    {
        let mut tx = self.pool.begin().await?;
        let Some(mut item) = load_subscription_tx(&mut tx, subscription_id, true).await? else {
            tx.commit().await?;
            return Ok(None);
        };
        let effective = now.max(item.subscription.last_event_at());
        if !change(&mut item.subscription, effective)? {
            tx.commit().await?;
            return Ok(None);
        }
        item.control_version = item.control_version.saturating_add(1);
        item.next_event_at = next_event_at(&item.subscription)?;
        upsert_subscription(&mut tx, &item, now_i64(effective)?, true).await?;
        tx.commit().await?;
        Ok(Some(item))
    }

    pub async fn save_subscription(
        &self,
        subscription: &Subscription,
        control_version: i64,
        now: u64,
    ) -> Result<(), StoreError> {
        self.save_subscriptions(&[(subscription.id(), subscription, control_version)], now)
            .await
    }

    pub async fn save_subscriptions(
        &self,
        states: &[(u64, &Subscription, i64)],
        now: u64,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        for (id, subscription, control_version) in states {
            let persisted = PersistedSubscription {
                id: *id,
                subscription: (*subscription).clone(),
                control_version: *control_version,
                next_event_at: next_event_at(subscription)?,
            };
            upsert_subscription(&mut tx, &persisted, now_i64(now)?, true).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn assignments_for(&self, node_id: Id) -> Result<Vec<u64>, StoreError> {
        let rows = sqlx::query(
            "SELECT subscription_id FROM assignments WHERE node_id = $1 ORDER BY subscription_id",
        )
        .bind(node_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: i64 = row.try_get("subscription_id")?;
                u64_from_i64(id)
            })
            .collect()
    }

    pub async fn nodes_for(&self, subscription_id: u64) -> Result<Vec<Id>, StoreError> {
        let rows = sqlx::query(
            "SELECT node_id FROM assignments WHERE subscription_id = $1 ORDER BY node_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: String = row.try_get("node_id")?;
                parse_id(&id)
            })
            .collect()
    }

    pub async fn is_assigned(&self, node_id: Id, subscription_id: u64) -> Result<bool, StoreError> {
        let row =
            sqlx::query("SELECT 1 FROM assignments WHERE node_id = $1 AND subscription_id = $2")
                .bind(node_id.to_string())
                .bind(id_i64(subscription_id)?)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.is_some())
    }

    pub async fn save_assignment(
        &self,
        node_id: Id,
        subscription_id: u64,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let inserted = sqlx::query(
            "INSERT INTO assignments (node_id, subscription_id) VALUES ($1, $2)
             ON CONFLICT (node_id, subscription_id) DO NOTHING",
        )
        .bind(node_id.to_string())
        .bind(id_i64(subscription_id)?)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() > 0 {
            let context = current_request_context();
            record_control_request(
                &mut tx,
                node_id,
                Some(subscription_id),
                "assign",
                context.actor.as_deref(),
                context.request_id.as_deref(),
                unix_now(),
            )
            .await?;
            notify(&mut tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn save_assignments(
        &self,
        node_id: Id,
        subscription_ids: &[u64],
    ) -> Result<usize, StoreError> {
        let ids = sorted_ids(subscription_ids)?;
        if ids.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        ensure_subscriptions_exist(&mut tx, &ids).await?;
        let mut applied = 0usize;
        for subscription_id in ids {
            let result = sqlx::query(
                "INSERT INTO assignments (node_id, subscription_id) VALUES ($1, $2)
                 ON CONFLICT (node_id, subscription_id) DO NOTHING",
            )
            .bind(node_id.to_string())
            .bind(id_i64(subscription_id)?)
            .execute(&mut *tx)
            .await?;
            if result.rows_affected() > 0 {
                applied += 1;
                let context = current_request_context();
                record_control_request(
                    &mut tx,
                    node_id,
                    Some(subscription_id),
                    "assign",
                    context.actor.as_deref(),
                    context.request_id.as_deref(),
                    unix_now(),
                )
                .await?;
            }
        }
        if applied > 0 {
            notify(&mut tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
        }
        tx.commit().await?;
        Ok(applied)
    }

    pub async fn remove_assignments(
        &self,
        node_id: Id,
        subscription_ids: &[u64],
    ) -> Result<usize, StoreError> {
        let ids = sorted_ids(subscription_ids)?;
        if ids.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        let mut removed = 0usize;
        for subscription_id in ids {
            let result =
                sqlx::query("DELETE FROM assignments WHERE node_id = $1 AND subscription_id = $2")
                    .bind(node_id.to_string())
                    .bind(id_i64(subscription_id)?)
                    .execute(&mut *tx)
                    .await?;
            if result.rows_affected() > 0 {
                removed += 1;
                let context = current_request_context();
                record_control_request(
                    &mut tx,
                    node_id,
                    Some(subscription_id),
                    "unassign",
                    context.actor.as_deref(),
                    context.request_id.as_deref(),
                    unix_now(),
                )
                .await?;
            }
        }
        if removed > 0 {
            notify(&mut tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
        }
        tx.commit().await?;
        Ok(removed)
    }

    pub async fn remove_assignment(
        &self,
        node_id: Id,
        subscription_id: u64,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let removed =
            sqlx::query("DELETE FROM assignments WHERE node_id = $1 AND subscription_id = $2")
                .bind(node_id.to_string())
                .bind(id_i64(subscription_id)?)
                .execute(&mut *tx)
                .await?;
        let removed = removed.rows_affected() > 0;
        if removed {
            let context = current_request_context();
            record_control_request(
                &mut tx,
                node_id,
                Some(subscription_id),
                "unassign",
                context.actor.as_deref(),
                context.request_id.as_deref(),
                unix_now(),
            )
            .await?;
            notify(&mut tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
        }
        tx.commit().await?;
        Ok(removed)
    }

    /// Queue a durable job. The payload is kind-specific and stored as JSON.
    pub async fn enqueue_job(
        &self,
        kind: &str,
        payload: serde_json::Value,
        requested_by: Option<&str>,
        request_id: Option<&str>,
        now: u64,
    ) -> Result<Job, StoreError> {
        let mut tx = self.pool.begin().await?;
        let context = current_request_context();
        let row = sqlx::query(
            "INSERT INTO jobs (
                 kind, payload, status, requested_by, request_id,
                 actor_ip, user_agent, client_type, client_version,
                 created_at, updated_at
             )
             VALUES ($1, $2, 'pending', $3, $4, $5, $6, $7, $8, $9, $9)
             RETURNING id, kind, payload, status, attempts, replay_count, error, result,
                       requested_by, request_id, actor_ip, user_agent, client_type,
                       client_version, created_at, started_at, finished_at, updated_at",
        )
        .bind(kind)
        .bind(&payload)
        .bind(requested_by)
        .bind(request_id)
        .bind(&context.actor_ip)
        .bind(&context.user_agent)
        .bind(&context.client_type)
        .bind(&context.client_version)
        .bind(now_i64(now)?)
        .fetch_one(&mut *tx)
        .await?;
        let job = decode_job(&row)?;
        insert_job_log(
            &mut tx,
            job.id,
            "info",
            "Job queued",
            Some(serde_json::json!({
                "kind": job.kind,
                "requested_by": job.requested_by,
                "request_id": job.request_id,
            })),
            &RequestContext {
                request_id: job.request_id.clone(),
                actor: job.requested_by.clone(),
                actor_ip: job.actor_ip.clone(),
                user_agent: job.user_agent.clone(),
                client_type: job.client_type.clone(),
                client_version: job.client_version.clone(),
            },
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(job)
    }

    pub async fn get_job(&self, job_id: u64) -> Result<Option<Job>, StoreError> {
        let row = sqlx::query(
            "SELECT id, kind, payload, status, attempts, replay_count, error, result,
                    requested_by, request_id, actor_ip, user_agent, client_type, client_version,
                    created_at, started_at, finished_at, updated_at
             FROM jobs WHERE id = $1",
        )
        .bind(id_i64(job_id)?)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_job).transpose()
    }

    pub async fn job_logs(&self, job_id: u64) -> Result<Vec<JobLog>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at
             FROM journal WHERE source = 'job' AND source_id = $1 ORDER BY id",
        )
        .bind(job_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_journal_entry).collect()
    }

    pub async fn append_journal(&self, entry: JournalAppend) -> Result<JournalEntry, StoreError> {
        let mut tx = self.pool.begin().await?;
        let entry = journal::insert_entry(&mut tx, &entry).await?;
        tx.commit().await?;
        Ok(entry)
    }

    /// Append a batch under one journal-chain lock and one transaction.
    pub async fn append_journal_batch(
        &self,
        entries: &[JournalAppend],
    ) -> Result<usize, StoreError> {
        if entries.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        journal::insert_batch(&mut tx, entries).await?;
        tx.commit().await?;
        Ok(entries.len())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn list_journal(
        &self,
        source: Option<&str>,
        level: Option<&str>,
        query: Option<&str>,
        actor: Option<&str>,
        request_id: Option<&str>,
        since: Option<u64>,
        until: Option<u64>,
        limit: usize,
        cursor: Option<u64>,
    ) -> Result<(Vec<JournalEntry>, Option<u64>), StoreError> {
        let limit = limit.clamp(1, 500);
        let cursor = cursor.map(id_i64).transpose()?;
        let since = since.map(now_i64).transpose()?;
        let until = until.map(now_i64).transpose()?;
        let rows = sqlx::query(
            "SELECT id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at
             FROM journal
             WHERE ($1::text IS NULL OR source = $1)
               AND ($2::text IS NULL OR level = $2)
               AND ($3::text IS NULL OR message ILIKE '%' || $3 || '%'
                    OR context::text ILIKE '%' || $3 || '%')
               AND ($4::text IS NULL OR actor = $4)
               AND ($5::text IS NULL OR request_id = $5)
               AND ($6::bigint IS NULL OR created_at >= $6)
               AND ($7::bigint IS NULL OR created_at <= $7)
               AND ($8::bigint IS NULL OR id < $8)
             ORDER BY id DESC LIMIT $9",
        )
        .bind(source)
        .bind(level)
        .bind(query)
        .bind(actor)
        .bind(request_id)
        .bind(since)
        .bind(until)
        .bind(cursor)
        .bind((limit + 1) as i64)
        .fetch_all(&self.pool)
        .await?;
        let mut entries = rows
            .iter()
            .map(decode_journal_entry)
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = if entries.len() > limit {
            entries.truncate(limit);
            entries.last().map(|entry| entry.id)
        } else {
            None
        };
        Ok((entries, next_cursor))
    }

    pub async fn journal_counts(
        &self,
    ) -> Result<(std::collections::BTreeMap<String, u64>, u64), StoreError> {
        if let Ok(cache) = self.counts_cache.lock()
            && let Some((at, counts, errors)) = cache.as_ref()
            && at.elapsed() < std::time::Duration::from_secs(15)
        {
            return Ok((counts.clone(), *errors));
        }
        let rows = sqlx::query("SELECT source, COUNT(*) AS count FROM journal GROUP BY source")
            .fetch_all(&self.pool)
            .await?;
        let mut counts = std::collections::BTreeMap::new();
        for source in [
            "job", "action", "schedule", "backup", "system", "security", "node", "alert",
        ] {
            counts.insert(source.to_owned(), 0);
        }
        for row in rows {
            let source: String = row.try_get("source")?;
            let count: i64 = row.try_get("count")?;
            counts.insert(
                source,
                u64::try_from(count).map_err(|_| StoreError::Corrupt("negative journal count"))?,
            );
        }
        let errors: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM journal WHERE level = 'error'")
            .fetch_one(&self.pool)
            .await?;
        let errors =
            u64::try_from(errors).map_err(|_| StoreError::Corrupt("negative journal count"))?;
        if let Ok(mut cache) = self.counts_cache.lock() {
            *cache = Some((std::time::Instant::now(), counts.clone(), errors));
        }
        Ok((counts, errors))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn export_journal(
        &self,
        source: Option<&str>,
        level: Option<&str>,
        query: Option<&str>,
        actor: Option<&str>,
        request_id: Option<&str>,
        since: Option<u64>,
        until: Option<u64>,
        limit: usize,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        let limit = limit.clamp(1, 10_000);
        let since = since.map(now_i64).transpose()?;
        let until = until.map(now_i64).transpose()?;
        let rows = sqlx::query(
            "SELECT id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at
             FROM journal
             WHERE ($1::text IS NULL OR source = $1)
               AND ($2::text IS NULL OR level = $2)
               AND ($3::text IS NULL OR message ILIKE '%' || $3 || '%'
                    OR context::text ILIKE '%' || $3 || '%')
               AND ($4::text IS NULL OR actor = $4)
               AND ($5::text IS NULL OR request_id = $5)
               AND ($6::bigint IS NULL OR created_at >= $6)
               AND ($7::bigint IS NULL OR created_at <= $7)
             ORDER BY id DESC LIMIT $8",
        )
        .bind(source)
        .bind(level)
        .bind(query)
        .bind(actor)
        .bind(request_id)
        .bind(since)
        .bind(until)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_journal_entry).collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn list_journal_archive(
        &self,
        source: Option<&str>,
        level: Option<&str>,
        query: Option<&str>,
        actor: Option<&str>,
        request_id: Option<&str>,
        since: Option<u64>,
        until: Option<u64>,
        limit: usize,
        cursor: Option<u64>,
    ) -> Result<(Vec<JournalEntry>, Option<u64>), StoreError> {
        let limit = limit.clamp(1, 500);
        let cursor = cursor.map(id_i64).transpose()?;
        let since = since.map(now_i64).transpose()?;
        let until = until.map(now_i64).transpose()?;
        let rows = sqlx::query(
            "SELECT id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at
             FROM journal_archive
             WHERE ($1::text IS NULL OR source = $1)
               AND ($2::text IS NULL OR level = $2)
               AND ($3::text IS NULL OR message ILIKE '%' || $3 || '%'
                    OR context::text ILIKE '%' || $3 || '%')
               AND ($4::text IS NULL OR actor = $4)
               AND ($5::text IS NULL OR request_id = $5)
               AND ($6::bigint IS NULL OR created_at >= $6)
               AND ($7::bigint IS NULL OR created_at <= $7)
               AND ($8::bigint IS NULL OR id < $8)
             ORDER BY id DESC LIMIT $9",
        )
        .bind(source)
        .bind(level)
        .bind(query)
        .bind(actor)
        .bind(request_id)
        .bind(since)
        .bind(until)
        .bind(cursor)
        .bind((limit + 1) as i64)
        .fetch_all(&self.pool)
        .await?;
        let mut entries = rows
            .iter()
            .map(decode_journal_entry)
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = if entries.len() > limit {
            entries.truncate(limit);
            entries.last().map(|entry| entry.id)
        } else {
            None
        };
        Ok((entries, next_cursor))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn export_journal_archive(
        &self,
        source: Option<&str>,
        level: Option<&str>,
        query: Option<&str>,
        actor: Option<&str>,
        request_id: Option<&str>,
        since: Option<u64>,
        until: Option<u64>,
        limit: usize,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        let limit = limit.clamp(1, 10_000);
        let since = since.map(now_i64).transpose()?;
        let until = until.map(now_i64).transpose()?;
        let rows = sqlx::query(
            "SELECT id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at
             FROM journal_archive
             WHERE ($1::text IS NULL OR source = $1)
               AND ($2::text IS NULL OR level = $2)
               AND ($3::text IS NULL OR message ILIKE '%' || $3 || '%'
                    OR context::text ILIKE '%' || $3 || '%')
               AND ($4::text IS NULL OR actor = $4)
               AND ($5::text IS NULL OR request_id = $5)
               AND ($6::bigint IS NULL OR created_at >= $6)
               AND ($7::bigint IS NULL OR created_at <= $7)
             ORDER BY id DESC LIMIT $8",
        )
        .bind(source)
        .bind(level)
        .bind(query)
        .bind(actor)
        .bind(request_id)
        .bind(since)
        .bind(until)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_journal_entry).collect()
    }

    pub async fn latest_journal_id(&self) -> Result<u64, StoreError> {
        let id: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM journal")
            .fetch_one(&self.pool)
            .await?;
        u64_from_i64(id)
    }

    pub async fn journal_by_ids(
        &self,
        ids: &[u64],
        limit: usize,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        let ids = ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at
             FROM (
                 SELECT id, source, source_id, level, message, context, actor,
                        request_id, actor_ip, user_agent, auth_method, client_type,
                        client_version, status, duration_ms, error_code, prev_hash,
                        entry_hash, hash_version, created_at
                 FROM journal WHERE id = ANY($1)
                 UNION ALL
                 SELECT id, source, source_id, level, message, context, actor,
                        request_id, actor_ip, user_agent, auth_method, client_type,
                        client_version, status, duration_ms, error_code, prev_hash,
                        entry_hash, hash_version, created_at
                 FROM journal_archive WHERE id = ANY($1)
             ) AS entries
             ORDER BY id DESC LIMIT $2",
        )
        .bind(&ids)
        .bind(limit.clamp(1, 10_000) as i64)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_journal_entry).collect()
    }

    pub async fn journal_after(
        &self,
        cursor: u64,
        limit: usize,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        let limit = limit.clamp(1, 1000);
        let rows = sqlx::query(
            "SELECT id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at
             FROM (
                 SELECT id, source, source_id, level, message, context, actor,
                        request_id, actor_ip, user_agent, auth_method, client_type,
                        client_version, status, duration_ms, error_code, prev_hash,
                        entry_hash, hash_version, created_at
                 FROM journal WHERE id > $1
                 UNION ALL
                 SELECT id, source, source_id, level, message, context, actor,
                        request_id, actor_ip, user_agent, auth_method, client_type,
                        client_version, status, duration_ms, error_code, prev_hash,
                        entry_hash, hash_version, created_at
                 FROM journal_archive WHERE id > $1
             ) AS entries
             ORDER BY id LIMIT $2",
        )
        .bind(id_i64(cursor)?)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_journal_entry).collect()
    }

    pub async fn begin_idempotent(
        &self,
        key: &str,
        action_id: &str,
        actor: Option<&str>,
        request_id: Option<&str>,
        now: u64,
    ) -> Result<IdempotencyState, StoreError> {
        let inserted = sqlx::query(
            "INSERT INTO idempotency_keys
                 (key, action_id, actor, request_id, status, created_at, updated_at)
             VALUES ($1, $2, $3, $4, 'in_progress', $5, $5)
             ON CONFLICT (key) DO NOTHING
             RETURNING key",
        )
        .bind(key)
        .bind(action_id)
        .bind(actor)
        .bind(request_id)
        .bind(now_i64(now)?)
        .fetch_optional(&self.pool)
        .await?;
        if inserted.is_some() {
            return Ok(IdempotencyState::Started);
        }
        let row = sqlx::query(
            "SELECT action_id, status, response_status, response_body, error_code, error_message
             FROM idempotency_keys WHERE key = $1",
        )
        .bind(key)
        .fetch_one(&self.pool)
        .await?;
        let existing_action: String = row.try_get("action_id")?;
        if existing_action != action_id {
            return Ok(IdempotencyState::Conflict {
                action_id: existing_action,
            });
        }
        let status: String = row.try_get("status")?;
        if status == "in_progress" {
            return Ok(IdempotencyState::InProgress);
        }
        Ok(IdempotencyState::Completed {
            action_id: existing_action,
            response_status: row.try_get("response_status")?,
            response_body: row.try_get("response_body")?,
            error_code: row.try_get("error_code")?,
            error_message: row.try_get("error_message")?,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn complete_idempotent(
        &self,
        key: &str,
        status: &str,
        response_status: i32,
        response_body: Option<&serde_json::Value>,
        error_code: Option<&str>,
        error_message: Option<&str>,
        now: u64,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE idempotency_keys
             SET status = $2, response_status = $3, response_body = $4,
                 error_code = $5, error_message = $6, updated_at = $7
             WHERE key = $1",
        )
        .bind(key)
        .bind(status)
        .bind(response_status)
        .bind(response_body)
        .bind(error_code)
        .bind(error_message)
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn ensure_journal_partitions(&self, now: u64) -> Result<(), StoreError> {
        sqlx::query(
            "SELECT sheed_ensure_journal_partition(
                 extract(epoch FROM date_trunc('month', to_timestamp($1)) + (i || ' month')::interval)::bigint
             ) FROM generate_series(0, 3) AS i",
        )
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn journal_head(&self) -> Result<Option<(u64, Option<String>)>, StoreError> {
        let row = sqlx::query(
            "SELECT id, entry_hash FROM (
                 SELECT id, entry_hash FROM journal WHERE entry_hash IS NOT NULL
                 UNION ALL
                 SELECT id, entry_hash FROM journal_archive WHERE entry_hash IS NOT NULL
             ) AS entries ORDER BY id DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id: i64 = row.try_get("id")?;
        Ok(Some((u64_from_i64(id)?, row.try_get("entry_hash")?)))
    }

    pub async fn insert_journal_checkpoint(
        &self,
        last_id: u64,
        last_hash: Option<&str>,
        signature: &str,
        now: u64,
    ) -> Result<Checkpoint, StoreError> {
        let row = sqlx::query(
            "INSERT INTO journal_checkpoints (last_id, last_hash, signature, created_at)
             VALUES ($1, $2, $3, $4)
             RETURNING id, last_id, last_hash, signature, created_at",
        )
        .bind(id_i64(last_id)?)
        .bind(last_hash)
        .bind(signature)
        .bind(now_i64(now)?)
        .fetch_one(&self.pool)
        .await?;
        let id: i64 = row.try_get("id")?;
        let last_id: i64 = row.try_get("last_id")?;
        let created_at: i64 = row.try_get("created_at")?;
        Ok(Checkpoint {
            id: u64_from_i64(id)?,
            last_id: u64_from_i64(last_id)?,
            last_hash: row.try_get("last_hash")?,
            signature: row.try_get("signature")?,
            created_at: u64_from_i64(created_at)?,
        })
    }

    pub async fn list_journal_checkpoints(
        &self,
        limit: usize,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, last_id, last_hash, signature, created_at
             FROM journal_checkpoints ORDER BY id DESC LIMIT $1",
        )
        .bind(limit.clamp(1, 500) as i64)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: i64 = row.try_get("id")?;
                let last_id: i64 = row.try_get("last_id")?;
                let created_at: i64 = row.try_get("created_at")?;
                Ok(Checkpoint {
                    id: u64_from_i64(id)?,
                    last_id: u64_from_i64(last_id)?,
                    last_hash: row.try_get("last_hash")?,
                    signature: row.try_get("signature")?,
                    created_at: u64_from_i64(created_at)?,
                })
            })
            .collect()
    }

    pub async fn sink_cursor(&self, name: &str) -> Result<Option<u64>, StoreError> {
        let value: Option<i64> =
            sqlx::query_scalar("SELECT cursor FROM journal_sink_state WHERE name = $1")
                .bind(name)
                .fetch_optional(&self.pool)
                .await?;
        value.map(u64_from_i64).transpose()
    }

    pub async fn set_sink_cursor(&self, name: &str, cursor: u64) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO journal_sink_state (name, cursor) VALUES ($1, $2)
             ON CONFLICT (name) DO UPDATE SET cursor = EXCLUDED.cursor",
        )
        .bind(name)
        .bind(id_i64(cursor)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn query_journal(
        &self,
        filter: &JournalFilter,
        archive: bool,
    ) -> Result<(Vec<JournalEntry>, Option<u64>), StoreError> {
        let table = if archive {
            "journal_archive"
        } else {
            "journal"
        };
        let order = if filter.sort_asc { "ASC" } else { "DESC" };
        let cursor_op = if filter.sort_asc { ">" } else { "<" };
        let limit = filter.limit.clamp(1, 500);
        let cursor = filter.cursor.map(id_i64).transpose()?;
        let since = filter.since.map(now_i64).transpose()?;
        let until = filter.until.map(now_i64).transpose()?;
        let sql = format!(
            "SELECT id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at
             FROM {table}
             WHERE (cardinality($1::text[]) = 0 OR source = ANY($1))
               AND (cardinality($2::text[]) = 0 OR level = ANY($2))
               AND ($3::text IS NULL OR (
                    ($4::bool AND to_tsvector('simple'::regconfig,
                        message || ' ' || coalesce(context::text, ''))
                        @@ plainto_tsquery('simple'::regconfig, $3))
                    OR (NOT $4 AND (message ILIKE '%' || $3 || '%'
                        OR context::text ILIKE '%' || $3 || '%'))
               ))
               AND ($5::text IS NULL OR actor = $5)
               AND ($6::text IS NULL OR actor_ip = $6)
               AND ($7::text IS NULL OR source_id = $7)
               AND ($8::text IS NULL OR request_id = $8)
               AND ($9::jsonb IS NULL OR context @> $9)
               AND ($10::bigint IS NULL OR created_at >= $10)
               AND ($11::bigint IS NULL OR created_at <= $11)
               AND ($12::bigint IS NULL OR id {cursor_op} $12)
             ORDER BY id {order} LIMIT $13"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&filter.sources)
            .bind(&filter.levels)
            .bind(&filter.query)
            .bind(filter.full_text)
            .bind(&filter.actor)
            .bind(&filter.actor_ip)
            .bind(&filter.source_id)
            .bind(&filter.request_id)
            .bind(&filter.context)
            .bind(since)
            .bind(until)
            .bind(cursor)
            .bind((limit + 1) as i64)
            .fetch_all(&self.pool)
            .await?;
        let mut entries = rows
            .iter()
            .map(decode_journal_entry)
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = if entries.len() > limit {
            entries.truncate(limit);
            entries.last().map(|entry| entry.id)
        } else {
            None
        };
        Ok((entries, next_cursor))
    }

    pub async fn export_journal_filtered(
        &self,
        filter: &JournalFilter,
        archive: bool,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        let table = if archive {
            "journal_archive"
        } else {
            "journal"
        };
        let order = if filter.sort_asc { "ASC" } else { "DESC" };
        let limit = filter.limit.clamp(1, 10_000);
        let since = filter.since.map(now_i64).transpose()?;
        let until = filter.until.map(now_i64).transpose()?;
        let sql = format!(
            "SELECT id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at
             FROM {table}
             WHERE (cardinality($1::text[]) = 0 OR source = ANY($1))
               AND (cardinality($2::text[]) = 0 OR level = ANY($2))
               AND ($3::text IS NULL OR (
                    ($4::bool AND to_tsvector('simple'::regconfig,
                        message || ' ' || coalesce(context::text, ''))
                        @@ plainto_tsquery('simple'::regconfig, $3))
                    OR (NOT $4 AND (message ILIKE '%' || $3 || '%'
                        OR context::text ILIKE '%' || $3 || '%'))
               ))
               AND ($5::text IS NULL OR actor = $5)
               AND ($6::text IS NULL OR actor_ip = $6)
               AND ($7::text IS NULL OR source_id = $7)
               AND ($8::text IS NULL OR request_id = $8)
               AND ($9::jsonb IS NULL OR context @> $9)
               AND ($10::bigint IS NULL OR created_at >= $10)
               AND ($11::bigint IS NULL OR created_at <= $11)
             ORDER BY id {order} LIMIT $12"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&filter.sources)
            .bind(&filter.levels)
            .bind(&filter.query)
            .bind(filter.full_text)
            .bind(&filter.actor)
            .bind(&filter.actor_ip)
            .bind(&filter.source_id)
            .bind(&filter.request_id)
            .bind(&filter.context)
            .bind(since)
            .bind(until)
            .bind(limit as i64)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(decode_journal_entry).collect()
    }

    pub async fn journal_archive_counts(
        &self,
    ) -> Result<(std::collections::BTreeMap<String, u64>, u64), StoreError> {
        let rows =
            sqlx::query("SELECT source, COUNT(*) AS count FROM journal_archive GROUP BY source")
                .fetch_all(&self.pool)
                .await?;
        let mut counts = std::collections::BTreeMap::new();
        for row in rows {
            let source: String = row.try_get("source")?;
            let count: i64 = row.try_get("count")?;
            counts.insert(
                source,
                u64::try_from(count).map_err(|_| StoreError::Corrupt("negative archive count"))?,
            );
        }
        let errors: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM journal_archive WHERE level = 'error'")
                .fetch_one(&self.pool)
                .await?;
        Ok((
            counts,
            u64::try_from(errors).map_err(|_| StoreError::Corrupt("negative archive count"))?,
        ))
    }

    pub async fn claim_alert(
        &self,
        rule: &str,
        now: u64,
        reminder_secs: u64,
    ) -> Result<bool, StoreError> {
        let reminder = i64::try_from(reminder_secs)
            .map_err(|_| StoreError::Corrupt("alert reminder overflow"))?;
        let row = sqlx::query(
            "INSERT INTO alert_state (rule, last_fired_at, status)
             VALUES ($1, $2, 'firing')
             ON CONFLICT (rule) DO UPDATE SET
                last_fired_at = EXCLUDED.last_fired_at,
                status = 'firing',
                acknowledged_at = NULL,
                acknowledged_by = NULL
             WHERE alert_state.status = 'resolved'
                OR (alert_state.status = 'firing'
                    AND alert_state.last_fired_at <= $2 - $3)
             RETURNING rule",
        )
        .bind(rule)
        .bind(now_i64(now)?)
        .bind(reminder)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }

    /// Mark a firing alert as resolved after its condition clears.
    pub async fn resolve_alert(&self, rule: &str, _now: u64) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE alert_state SET status = 'resolved'
             WHERE rule = $1 AND status <> 'resolved'",
        )
        .bind(rule)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn acknowledge_alert(
        &self,
        rule: &str,
        actor: &str,
        now: u64,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE alert_state
             SET status = 'acknowledged', acknowledged_at = $2, acknowledged_by = $3
             WHERE rule = $1",
        )
        .bind(rule)
        .bind(now_i64(now)?)
        .bind(actor)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn list_alert_states(&self) -> Result<Vec<AlertState>, StoreError> {
        let rows = sqlx::query(
            "SELECT rule, last_fired_at, status, acknowledged_at, acknowledged_by
             FROM alert_state ORDER BY last_fired_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let last_fired_at: i64 = row.try_get("last_fired_at")?;
                let acknowledged_at: Option<i64> = row.try_get("acknowledged_at")?;
                Ok(AlertState {
                    rule: row.try_get("rule")?,
                    last_fired_at: u64_from_i64(last_fired_at)?,
                    status: row.try_get("status")?,
                    acknowledged_at: acknowledged_at.map(u64_from_i64).transpose()?,
                    acknowledged_by: row.try_get("acknowledged_by")?,
                })
            })
            .collect()
    }

    pub async fn journal_entry(&self, id: u64) -> Result<Option<JournalEntry>, StoreError> {
        let id = id_i64(id)?;
        for table in ["journal", "journal_archive"] {
            let row = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT id, source, source_id, level, message, context, actor,
                        request_id, actor_ip, user_agent, auth_method, client_type,
                        client_version, status, duration_ms, error_code, prev_hash,
                        entry_hash, hash_version, created_at
                 FROM {table} WHERE id = $1"
            )))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
            if let Some(row) = row {
                return Ok(Some(decode_journal_entry(&row)?));
            }
        }
        Ok(None)
    }

    pub async fn panel_admin_ids(&self) -> Result<Vec<u64>, StoreError> {
        let rows: Vec<i64> =
            sqlx::query_scalar("SELECT id FROM panel_users WHERE disabled = FALSE ORDER BY id")
                .fetch_all(&self.pool)
                .await?;
        rows.into_iter().map(u64_from_i64).collect()
    }

    pub async fn create_notification(
        &self,
        input: &NotificationInput,
        user_ids: &[u64],
        subscription_ids: &[u64],
    ) -> Result<Notification, StoreError> {
        let mut tx = self.pool.begin().await?;
        let created_at = now_i64(input.created_at)?;
        let row = sqlx::query(
            "INSERT INTO notifications
                 (scope, kind, severity, title, body, context, source, source_id,
                  subscription_id, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             RETURNING id",
        )
        .bind(&input.scope)
        .bind(&input.kind)
        .bind(&input.severity)
        .bind(&input.title)
        .bind(&input.body)
        .bind(&input.context)
        .bind(&input.source)
        .bind(&input.source_id)
        .bind(input.subscription_id.map(id_i64).transpose()?)
        .bind(created_at)
        .fetch_one(&mut *tx)
        .await?;
        let id: i64 = row.try_get("id")?;
        for user_id in user_ids {
            sqlx::query(
                "INSERT INTO notification_recipients
                     (notification_id, recipient_kind, recipient_id, created_at)
                 VALUES ($1, 'user', $2, $3)
                 ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(user_id.to_string())
            .bind(created_at)
            .execute(&mut *tx)
            .await?;
        }
        for subscription_id in subscription_ids {
            sqlx::query(
                "INSERT INTO notification_recipients
                     (notification_id, recipient_kind, recipient_id, created_at)
                 VALUES ($1, 'subscription', $2, $3)
                 ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(subscription_id.to_string())
            .bind(created_at)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(Notification {
            id: u64_from_i64(id)?,
            scope: input.scope.clone(),
            kind: input.kind.clone(),
            severity: input.severity.clone(),
            title: input.title.clone(),
            body: input.body.clone(),
            context: input.context.clone(),
            source: input.source.clone(),
            source_id: input.source_id.clone(),
            subscription_id: input.subscription_id,
            created_at: input.created_at,
            read_at: None,
            acknowledged_at: None,
        })
    }

    pub async fn list_notifications(
        &self,
        user_id: u64,
        filter: &NotificationFilter,
    ) -> Result<(Vec<Notification>, Option<NotificationCursor>, u64), StoreError> {
        let limit = filter.limit.clamp(1, 200);
        let cursor_unread = filter.cursor.map(|cursor| cursor.unread);
        let cursor_id = filter.cursor.map(|cursor| id_i64(cursor.id)).transpose()?;
        let scope = filter
            .scope
            .as_deref()
            .filter(|value| !value.is_empty() && *value != "all");
        let rows = sqlx::query(
            "WITH visible AS (
                 SELECT n.id, n.scope, n.kind, n.severity, n.title, n.body, n.context,
                        n.source, n.source_id, n.subscription_id, n.created_at,
                        r.read_at, r.acknowledged_at
                 FROM notifications n
                 JOIN notification_recipients r
                   ON r.notification_id = n.id
                  AND r.recipient_kind = 'user'
                  AND r.recipient_id = $1
                 WHERE ($2::text IS NULL OR n.scope = $2)
                 UNION ALL
                 SELECT n.id, n.scope, n.kind, n.severity, n.title, n.body, n.context,
                        n.source, n.source_id, n.subscription_id, n.created_at,
                        r.read_at, r.acknowledged_at
                 FROM notifications n
                 JOIN notification_recipients r
                   ON r.notification_id = n.id
                  AND r.recipient_kind = 'subscription'
                  AND r.recipient_id = n.subscription_id::text
                 WHERE n.scope = 'subscription'
                   AND ($2::text IS NULL OR $2 = 'subscription')
                   AND NOT EXISTS (
                       SELECT 1 FROM notification_recipients ur
                       WHERE ur.notification_id = n.id
                         AND ur.recipient_kind = 'user'
                         AND ur.recipient_id = $1
                   )
             )
             SELECT * FROM visible
             WHERE ($3::text IS NULL OR kind = $3)
               AND ($4::text IS NULL OR severity = $4)
               AND (NOT $5::bool OR read_at IS NULL)
               AND (
                   $6::boolean IS NULL
                   OR ($6::boolean AND ((read_at IS NULL AND id < $7) OR read_at IS NOT NULL))
                   OR (NOT $6::boolean AND read_at IS NOT NULL AND id < $7)
               )
             ORDER BY (read_at IS NULL) DESC, id DESC LIMIT $8",
        )
        .bind(user_id.to_string())
        .bind(scope)
        .bind(filter.kind.as_deref())
        .bind(filter.severity.as_deref())
        .bind(filter.unread)
        .bind(cursor_unread)
        .bind(cursor_id)
        .bind((limit + 1) as i64)
        .fetch_all(&self.pool)
        .await?;
        let mut notifications = rows
            .iter()
            .map(decode_notification)
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = if notifications.len() > limit {
            notifications.truncate(limit);
            notifications.last().map(|notification| NotificationCursor {
                unread: notification.read_at.is_none(),
                id: notification.id,
            })
        } else {
            None
        };
        let unread = self.notification_unread_count(user_id, scope).await?;
        Ok((notifications, next_cursor, unread))
    }

    pub async fn notification_unread_count(
        &self,
        user_id: u64,
        scope: Option<&str>,
    ) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "WITH visible AS (
                 SELECT r.read_at
                 FROM notifications n
                 JOIN notification_recipients r
                   ON r.notification_id = n.id
                  AND r.recipient_kind = 'user'
                  AND r.recipient_id = $1
                 WHERE ($2::text IS NULL OR n.scope = $2)
                 UNION ALL
                 SELECT r.read_at
                 FROM notifications n
                 JOIN notification_recipients r
                   ON r.notification_id = n.id
                  AND r.recipient_kind = 'subscription'
                  AND r.recipient_id = n.subscription_id::text
                 WHERE n.scope = 'subscription'
                   AND ($2::text IS NULL OR $2 = 'subscription')
                   AND NOT EXISTS (
                       SELECT 1 FROM notification_recipients ur
                       WHERE ur.notification_id = n.id
                         AND ur.recipient_kind = 'user'
                         AND ur.recipient_id = $1
                   )
             )
             SELECT COUNT(*) FROM visible WHERE read_at IS NULL",
        )
        .bind(user_id.to_string())
        .bind(scope)
        .fetch_one(&self.pool)
        .await?;
        u64_from_i64(count)
    }

    pub async fn mark_notification_read(
        &self,
        notification_id: u64,
        user_id: u64,
        now: u64,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE notification_recipients r
             SET read_at = COALESCE(r.read_at, $3)
             FROM notifications n
             WHERE r.notification_id = n.id
               AND n.id = $1
               AND ((r.recipient_kind = 'user' AND r.recipient_id = $2)
                    OR (r.recipient_kind = 'subscription'
                        AND r.recipient_id = n.subscription_id::text))",
        )
        .bind(id_i64(notification_id)?)
        .bind(user_id.to_string())
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn acknowledge_notification(
        &self,
        notification_id: u64,
        user_id: u64,
        now: u64,
    ) -> Result<bool, StoreError> {
        let at = now_i64(now)?;
        let result = sqlx::query(
            "UPDATE notification_recipients r
             SET read_at = COALESCE(r.read_at, $3),
                 acknowledged_at = COALESCE(r.acknowledged_at, $3)
             FROM notifications n
             WHERE r.notification_id = n.id
               AND n.id = $1
               AND ((r.recipient_kind = 'user' AND r.recipient_id = $2)
                    OR (r.recipient_kind = 'subscription'
                        AND r.recipient_id = n.subscription_id::text))",
        )
        .bind(id_i64(notification_id)?)
        .bind(user_id.to_string())
        .bind(at)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Read one notification's kind for alert acknowledgement routing.
    pub async fn notification_kind(
        &self,
        notification_id: u64,
    ) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT kind FROM notifications WHERE id = $1")
            .bind(id_i64(notification_id)?)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(row) => Ok(Some(row.try_get("kind")?)),
            None => Ok(None),
        }
    }

    pub async fn mark_all_notifications_read(
        &self,
        user_id: u64,
        now: u64,
    ) -> Result<u64, StoreError> {
        let result = sqlx::query(
            "UPDATE notification_recipients
             SET read_at = COALESCE(read_at, $2)
             WHERE recipient_kind = 'user' AND recipient_id = $1 AND read_at IS NULL",
        )
        .bind(user_id.to_string())
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    pub async fn list_notification_hooks(&self) -> Result<Vec<NotificationHook>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, scope, kind, url, secret, enabled, created_at
             FROM notification_hooks ORDER BY id DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_notification_hook).collect()
    }

    pub async fn enabled_notification_hooks(
        &self,
        scope: &str,
        kind: &str,
    ) -> Result<Vec<NotificationHook>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, scope, kind, url, secret, enabled, created_at
             FROM notification_hooks
             WHERE enabled AND (scope = 'all' OR scope = $1)
               AND (kind IS NULL OR kind = $2)
             ORDER BY id",
        )
        .bind(scope)
        .bind(kind)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_notification_hook).collect()
    }

    pub async fn create_notification_hook(
        &self,
        scope: &str,
        kind: Option<&str>,
        url: &str,
        secret: Option<&str>,
        now: u64,
    ) -> Result<NotificationHook, StoreError> {
        let row = sqlx::query(
            "INSERT INTO notification_hooks (scope, kind, url, secret, enabled, created_at)
             VALUES ($1, $2, $3, $4, TRUE, $5)
             RETURNING id, scope, kind, url, secret, enabled, created_at",
        )
        .bind(scope)
        .bind(kind)
        .bind(url)
        .bind(secret)
        .bind(now_i64(now)?)
        .fetch_one(&self.pool)
        .await?;
        decode_notification_hook(&row)
    }

    pub async fn delete_notification_hook(&self, id: u64) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM notification_hooks WHERE id = $1")
            .bind(id_i64(id)?)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Move rows older than `retention_days` to `journal_archive`, then delete
    /// them from the hot table. Returns the number of archived rows.
    pub async fn prune_journal(&self, retention_days: u64, now: u64) -> Result<u64, StoreError> {
        self.prune_journal_with_limit(retention_days, 0, now).await
    }

    pub async fn prune_journal_with_limit(
        &self,
        retention_days: u64,
        max_rows: u64,
        now: u64,
    ) -> Result<u64, StoreError> {
        let cutoff = now.saturating_sub(retention_days.saturating_mul(86_400));
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT set_config('sheed.journal_maintenance', 'on', true)")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO journal_archive (
                 id, source, source_id, level, message, context, actor, request_id,
                 actor_ip, user_agent, auth_method, client_type, client_version,
                 status, duration_ms, error_code, prev_hash, entry_hash,
                 created_at, archived_at
             )
             SELECT id, source, source_id, level, message, context, actor, request_id,
                    actor_ip, user_agent, auth_method, client_type, client_version,
                    status, duration_ms, error_code, prev_hash, entry_hash,
                    created_at, $2
             FROM journal WHERE created_at < $1",
        )
        .bind(now_i64(cutoff)?)
        .bind(now_i64(now)?)
        .execute(&mut *tx)
        .await?;
        let deleted = sqlx::query("DELETE FROM journal WHERE created_at < $1")
            .bind(now_i64(cutoff)?)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM control_requests WHERE created_at < $1")
            .bind(now_i64(cutoff)?)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM request_contexts WHERE created_at < $1")
            .bind(now_i64(cutoff)?)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM idempotency_keys WHERE created_at < $1")
            .bind(now_i64(cutoff)?)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM notifications WHERE created_at < $1")
            .bind(now_i64(cutoff)?)
            .execute(&mut *tx)
            .await?;
        let mut archived = deleted.rows_affected();
        if max_rows > 0 {
            let cutoff_id: Option<i64> =
                sqlx::query_scalar("SELECT id FROM journal ORDER BY id DESC OFFSET $1 LIMIT 1")
                    .bind(i64::try_from(max_rows).unwrap_or(i64::MAX))
                    .fetch_optional(&mut *tx)
                    .await?;
            if let Some(cutoff_id) = cutoff_id {
                sqlx::query(
                    "INSERT INTO journal_archive (
                         id, source, source_id, level, message, context, actor, request_id,
                         actor_ip, user_agent, auth_method, client_type, client_version,
                         status, duration_ms, error_code, prev_hash, entry_hash,
                         created_at, archived_at
                     )
                     SELECT id, source, source_id, level, message, context, actor, request_id,
                            actor_ip, user_agent, auth_method, client_type, client_version,
                            status, duration_ms, error_code, prev_hash, entry_hash,
                            created_at, $2
                     FROM journal WHERE id <= $1",
                )
                .bind(cutoff_id)
                .bind(now_i64(now)?)
                .execute(&mut *tx)
                .await?;
                let removed = sqlx::query("DELETE FROM journal WHERE id <= $1")
                    .bind(cutoff_id)
                    .execute(&mut *tx)
                    .await?;
                archived += removed.rows_affected();
            }
        }
        tx.commit().await?;
        Ok(archived)
    }

    pub async fn prune_journal_source(
        &self,
        source: &str,
        retention_days: u64,
        now: u64,
    ) -> Result<u64, StoreError> {
        let cutoff = now.saturating_sub(retention_days.saturating_mul(86_400));
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT set_config('sheed.journal_maintenance', 'on', true)")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO journal_archive (
                 id, source, source_id, level, message, context, actor, request_id,
                 actor_ip, user_agent, auth_method, client_type, client_version,
                 status, duration_ms, error_code, prev_hash, entry_hash,
                 created_at, archived_at
             )
             SELECT id, source, source_id, level, message, context, actor, request_id,
                    actor_ip, user_agent, auth_method, client_type, client_version,
                    status, duration_ms, error_code, prev_hash, entry_hash,
                    created_at, $3
             FROM journal WHERE source = $1 AND created_at < $2",
        )
        .bind(source)
        .bind(now_i64(cutoff)?)
        .bind(now_i64(now)?)
        .execute(&mut *tx)
        .await?;
        let deleted = sqlx::query("DELETE FROM journal WHERE source = $1 AND created_at < $2")
            .bind(source)
            .bind(now_i64(cutoff)?)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(deleted.rows_affected())
    }

    /// Recompute the hash chain and return `(checked, first_broken_id)`.
    pub async fn verify_journal_chain(&self) -> Result<(u64, Option<u64>), StoreError> {
        let mut checked = 0u64;
        let mut cursor = None;
        let mut after_hash: Option<String> = None;
        loop {
            let batch = self
                .verify_journal_batch(false, cursor, after_hash.as_deref(), 1000)
                .await?;
            checked += batch.checked;
            if let Some(broken) = batch.first_broken_id {
                return Ok((checked, Some(broken)));
            }
            match batch.next_cursor {
                Some(next) => {
                    cursor = Some(next);
                    after_hash = batch.last_hash;
                }
                None => break,
            }
        }
        Ok((checked, None))
    }

    pub async fn verify_journal_batch(
        &self,
        include_archive: bool,
        cursor: Option<u64>,
        after_hash: Option<&str>,
        limit: usize,
    ) -> Result<JournalVerification, StoreError> {
        let limit = limit.clamp(1, 10_000);
        let cursor_i64 = cursor.map(id_i64).transpose()?;
        let mut entries = sqlx::query(
            "SELECT id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at
             FROM journal
             WHERE entry_hash IS NOT NULL
               AND ($1::bigint IS NULL OR id > $1)
             ORDER BY id LIMIT $2",
        )
        .bind(cursor_i64)
        .bind((limit + 1) as i64)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(decode_journal_entry)
        .collect::<Result<Vec<_>, _>>()?;
        if include_archive {
            let archive = sqlx::query(
                "SELECT id, source, source_id, level, message, context, actor,
                        request_id, actor_ip, user_agent, auth_method, client_type,
                        client_version, status, duration_ms, error_code, prev_hash,
                        entry_hash, hash_version, created_at
                 FROM journal_archive
                 WHERE entry_hash IS NOT NULL
                   AND ($1::bigint IS NULL OR id > $1)
                 ORDER BY id LIMIT $2",
            )
            .bind(cursor_i64)
            .bind((limit + 1) as i64)
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(decode_journal_entry)
            .collect::<Result<Vec<_>, _>>()?;
            entries.extend(archive);
        }
        entries.sort_by_key(|entry| entry.id);
        entries.dedup_by_key(|entry| entry.id);
        let next_cursor = if entries.len() > limit {
            entries.truncate(limit);
            entries.last().map(|entry| entry.id)
        } else {
            None
        };

        let mut checked = 0u64;
        let mut previous = after_hash.map(str::to_owned);
        for (index, entry) in entries.iter().enumerate() {
            let append = JournalAppend {
                source: entry.source.clone(),
                source_id: entry.source_id.clone(),
                level: entry.level.clone(),
                message: entry.message.clone(),
                context: entry.context.clone(),
                actor: entry.actor.clone(),
                request_id: entry.request_id.clone(),
                actor_ip: entry.actor_ip.clone(),
                user_agent: entry.user_agent.clone(),
                auth_method: entry.auth_method.clone(),
                client_type: entry.client_type.clone(),
                client_version: entry.client_version.clone(),
                status: entry.status.clone(),
                duration_ms: entry.duration_ms,
                error_code: entry.error_code.clone(),
                hash_version: entry.hash_version,
                created_at: entry.created_at,
            };
            let expected = journal_hash(entry.prev_hash.as_deref(), &append, entry.hash_version);
            let alternate = journal_hash(
                entry.prev_hash.as_deref(),
                &append,
                if entry.hash_version == 1 { 2 } else { 1 },
            );
            let link_ok = index == 0 && previous.is_none()
                || entry.prev_hash.as_deref() == previous.as_deref();
            let hash_ok = entry.entry_hash.as_deref() == Some(expected.as_str())
                || entry.entry_hash.as_deref() == Some(alternate.as_str());
            if !link_ok || !hash_ok {
                return Ok(JournalVerification {
                    checked,
                    first_broken_id: Some(entry.id),
                    next_cursor: None,
                    last_hash: previous,
                });
            }
            previous = entry.entry_hash.clone();
            checked += 1;
        }
        Ok(JournalVerification {
            checked,
            first_broken_id: None,
            next_cursor,
            last_hash: previous,
        })
    }

    pub async fn journal_failures_since(
        &self,
        source: &str,
        since: u64,
    ) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM journal
             WHERE source = $1 AND (status = 'failure' OR level = 'error') AND created_at >= $2",
        )
        .bind(source)
        .bind(now_i64(since)?)
        .fetch_one(&self.pool)
        .await?;
        u64::try_from(count).map_err(|_| StoreError::Corrupt("negative journal count"))
    }

    /// Try to hold a PostgreSQL advisory lock for the lifetime of the returned
    /// connection. Used to serialize backups across panel processes.
    pub async fn try_advisory_lock(
        &self,
        key: i64,
    ) -> Result<Option<sqlx::pool::PoolConnection<sqlx::Postgres>>, StoreError> {
        let mut connection = self.pool.acquire().await?;
        let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&mut *connection)
            .await?;
        if acquired {
            Ok(Some(connection))
        } else {
            Ok(None)
        }
    }

    /// Timestamp of the most recent successful database backup journal entry.
    pub async fn last_backup_completed_at(&self) -> Result<Option<u64>, StoreError> {
        let value: Option<i64> = sqlx::query_scalar(
            "SELECT MAX(created_at) FROM journal
             WHERE source = 'backup'
               AND message = 'Backup completed'
               AND status = 'success'",
        )
        .fetch_one(&self.pool)
        .await?;
        value.map(u64_from_i64).transpose()
    }

    /// Count journal messages from one source containing a literal needle.
    pub async fn journal_message_count_since(
        &self,
        source: &str,
        needle: &str,
        since: u64,
    ) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM journal
             WHERE source = $1
               AND message ILIKE '%' || $2 || '%'
               AND created_at >= $3",
        )
        .bind(source)
        .bind(needle)
        .bind(now_i64(since)?)
        .fetch_one(&self.pool)
        .await?;
        u64::try_from(count).map_err(|_| StoreError::Corrupt("negative journal count"))
    }

    pub async fn oldest_pending_job_age(&self, now: u64) -> Result<Option<u64>, StoreError> {
        let oldest: Option<i64> =
            sqlx::query_scalar("SELECT MIN(created_at) FROM jobs WHERE status = 'pending'")
                .fetch_one(&self.pool)
                .await?;
        Ok(oldest
            .and_then(|value| u64::try_from(value).ok())
            .map(|value| now.saturating_sub(value)))
    }

    pub async fn failed_jobs_since(&self, since: u64) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM jobs WHERE status = 'failed' AND updated_at >= $1",
        )
        .bind(now_i64(since)?)
        .fetch_one(&self.pool)
        .await?;
        u64::try_from(count).map_err(|_| StoreError::Corrupt("negative job count"))
    }

    pub async fn stuck_jobs_since(&self, since: u64) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM jobs WHERE status = 'pending' AND created_at < $1",
        )
        .bind(now_i64(since)?)
        .fetch_one(&self.pool)
        .await?;
        u64::try_from(count).map_err(|_| StoreError::Corrupt("negative job count"))
    }

    pub async fn offline_nodes(&self, since: u64) -> Result<Vec<Id>, StoreError> {
        let rows = sqlx::query(
            "SELECT id FROM nodes
             WHERE NOT revoked AND (last_seen_at IS NULL OR last_seen_at < $1)
             ORDER BY id",
        )
        .bind(now_i64(since)?)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: String = row.try_get("id")?;
                parse_id(&id)
            })
            .collect()
    }

    pub async fn low_balance_count(&self, threshold_centi: u64) -> Result<u64, StoreError> {
        let rows =
            sqlx::query("SELECT id, control_version, state, next_event_at FROM subscriptions")
                .fetch_all(&self.pool)
                .await?;
        let mut count = 0u64;
        for row in &rows {
            let item = decode_subscription(row)?;
            if item.subscription.balance_centi() < threshold_centi {
                count += 1;
            }
        }
        Ok(count)
    }

    pub async fn node_online_count(&self, since: u64) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM nodes
             WHERE NOT revoked AND last_seen_at IS NOT NULL AND last_seen_at >= $1",
        )
        .bind(now_i64(since)?)
        .fetch_one(&self.pool)
        .await?;
        u64::try_from(count).map_err(|_| StoreError::Corrupt("negative node count"))
    }

    /// Latest request id for each subscription's assignment on a node.
    pub async fn latest_assignment_requests(
        &self,
        node_id: Id,
        subscription_ids: &[u64],
    ) -> Result<BTreeMap<u64, Option<String>>, StoreError> {
        if subscription_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let ids = subscription_ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;
        let rows = sqlx::query(
            "SELECT DISTINCT ON (subscription_id) subscription_id, request_id
             FROM control_requests
             WHERE node_id = $1 AND subscription_id = ANY($2)
             ORDER BY subscription_id, id DESC",
        )
        .bind(node_id.to_string())
        .bind(&ids)
        .fetch_all(&self.pool)
        .await?;
        let mut out = BTreeMap::new();
        for row in &rows {
            let subscription_id: i64 = row.try_get("subscription_id")?;
            let request_id: Option<String> = row.try_get("request_id")?;
            out.insert(u64_from_i64(subscription_id)?, request_id);
        }
        Ok(out)
    }

    /// Persist the HTTP attribution for a request id.
    pub async fn record_request_context(
        &self,
        context: &RequestContext,
        now: u64,
    ) -> Result<(), StoreError> {
        let Some(request_id) = context.request_id.as_deref() else {
            return Ok(());
        };
        sqlx::query(
            "INSERT INTO request_contexts
                 (request_id, actor, actor_ip, user_agent, client_type, client_version, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (request_id) DO NOTHING",
        )
        .bind(request_id)
        .bind(&context.actor)
        .bind(&context.actor_ip)
        .bind(&context.user_agent)
        .bind(&context.client_type)
        .bind(&context.client_version)
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Load the HTTP attribution recorded for a request id.
    pub async fn request_context(
        &self,
        request_id: &str,
    ) -> Result<Option<RequestContext>, StoreError> {
        let row = sqlx::query(
            "SELECT actor, actor_ip, user_agent, client_type, client_version
             FROM request_contexts WHERE request_id = $1",
        )
        .bind(request_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(RequestContext {
            request_id: Some(request_id.to_owned()),
            actor: row.try_get("actor")?,
            actor_ip: row.try_get("actor_ip")?,
            user_agent: row.try_get("user_agent")?,
            client_type: row.try_get("client_type")?,
            client_version: row.try_get("client_version")?,
        }))
    }

    /// Latest request id for a node-level control operation (for example sync).
    pub async fn latest_control_request(
        &self,
        node_id: Id,
        kind: &str,
    ) -> Result<Option<String>, StoreError> {
        let value: Option<Option<String>> = sqlx::query_scalar(
            "SELECT request_id FROM control_requests
             WHERE node_id = $1 AND kind = $2
             ORDER BY id DESC LIMIT 1",
        )
        .bind(node_id.to_string())
        .bind(kind)
        .fetch_optional(&self.pool)
        .await?;
        Ok(value.flatten())
    }

    pub async fn list_jobs(
        &self,
        status: Option<&str>,
        limit: usize,
        cursor: Option<u64>,
    ) -> Result<(Vec<Job>, Option<u64>), StoreError> {
        let limit = limit.clamp(1, 200);
        let cursor = cursor.map(id_i64).transpose()?;
        let rows = sqlx::query(
            "SELECT id, kind, payload, status, attempts, replay_count, error, result,
                    requested_by, request_id, actor_ip, user_agent, client_type, client_version,
                    created_at, started_at, finished_at, updated_at
             FROM jobs
             WHERE ($1::text IS NULL OR status = $1)
               AND ($2::bigint IS NULL OR id < $2)
             ORDER BY id DESC LIMIT $3",
        )
        .bind(status)
        .bind(cursor)
        .bind((limit + 1) as i64)
        .fetch_all(&self.pool)
        .await?;
        let mut jobs = rows.iter().map(decode_job).collect::<Result<Vec<_>, _>>()?;
        let next_cursor = if jobs.len() > limit {
            jobs.truncate(limit);
            jobs.last().map(|job| job.id)
        } else {
            None
        };
        Ok((jobs, next_cursor))
    }

    pub async fn job_counts(&self) -> Result<std::collections::BTreeMap<String, u64>, StoreError> {
        let rows = sqlx::query("SELECT status, COUNT(*) AS count FROM jobs GROUP BY status")
            .fetch_all(&self.pool)
            .await?;
        let mut counts = std::collections::BTreeMap::new();
        for row in rows {
            let status: String = row.try_get("status")?;
            let count: i64 = row.try_get("count")?;
            counts.insert(
                status,
                u64::try_from(count).map_err(|_| StoreError::Corrupt("negative job count"))?,
            );
        }
        Ok(counts)
    }

    /// Reset a finished job to pending so the worker replays it.
    pub async fn replay_job(
        &self,
        job_id: u64,
        requested_by: &str,
        now: u64,
    ) -> Result<Option<Job>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "UPDATE jobs
             SET status = 'pending', error = NULL, result = NULL,
                 started_at = NULL, finished_at = NULL,
                 replay_count = replay_count + 1, updated_at = $2
             WHERE id = $1 AND status IN ('applied', 'failed')
             RETURNING id, kind, payload, status, attempts, replay_count, error, result,
                       requested_by, request_id, actor_ip, user_agent, client_type, client_version,
                    created_at, started_at, finished_at, updated_at",
        )
        .bind(id_i64(job_id)?)
        .bind(now_i64(now)?)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            tx.commit().await?;
            return Ok(None);
        };
        let job = decode_job(&row)?;
        insert_job_log(
            &mut tx,
            job.id,
            "info",
            "Job replayed",
            Some(serde_json::json!({ "requested_by": requested_by })),
            &{
                let mut attribution = current_request_context();
                attribution.actor = Some(requested_by.to_owned());
                if attribution.request_id.is_none() {
                    attribution.request_id = job.request_id.clone();
                }
                attribution
            },
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(Some(job))
    }

    /// Drain pending jobs in id order. Each job kind is dispatched here.
    pub async fn process_jobs(&self, now: u64) -> Result<usize, StoreError> {
        let mut processed = 0;
        while processed < 64 {
            let mut tx = self.pool.begin().await?;
            let row = sqlx::query(
                "SELECT id, kind, payload, requested_by, request_id, actor_ip,
                        user_agent, client_type, client_version FROM jobs
                 WHERE status = 'pending' ORDER BY id LIMIT 1
                 FOR UPDATE SKIP LOCKED",
            )
            .fetch_optional(&mut *tx)
            .await?;
            let Some(row) = row else {
                tx.commit().await?;
                break;
            };
            let job_id: i64 = row.try_get("id")?;
            let kind: String = row.try_get("kind")?;
            let payload: serde_json::Value = row.try_get("payload")?;
            let requested_by: Option<String> = row.try_get("requested_by")?;
            let request_id: Option<String> = row.try_get("request_id")?;
            let actor_ip: Option<String> = row.try_get("actor_ip")?;
            let user_agent: Option<String> = row.try_get("user_agent")?;
            let client_type: Option<String> = row.try_get("client_type")?;
            let client_version: Option<String> = row.try_get("client_version")?;
            let attribution = RequestContext {
                request_id: request_id.clone(),
                actor: requested_by.clone(),
                actor_ip,
                user_agent,
                client_type,
                client_version,
            };

            sqlx::query(
                "UPDATE jobs SET attempts = attempts + 1, started_at = $2, updated_at = $2
                 WHERE id = $1",
            )
            .bind(job_id)
            .bind(now_i64(now)?)
            .execute(&mut *tx)
            .await?;
            insert_job_log(
                &mut tx,
                u64_from_i64(job_id)?,
                "info",
                "Job started",
                None,
                &attribution,
                now,
            )
            .await?;

            let outcome: Result<Option<serde_json::Value>, StoreError> = match kind.as_str() {
                "assignment.set" => match parse_assignment_payload(&payload) {
                    Ok((subscription_id, desired)) => {
                        let result = apply_assignment_diff(
                            &mut tx,
                            subscription_id,
                            &desired,
                            requested_by.as_deref(),
                            request_id.as_deref(),
                            now,
                        )
                        .await?;
                        Ok(Some(result))
                    }
                    Err(error) => {
                        finish_job_failed(&mut tx, job_id, &error, now).await?;
                        Ok(None)
                    }
                },
                "node.sync" => match parse_node_sync_payload(&payload) {
                    Ok(node_id) => {
                        record_control_request(
                            &mut tx,
                            node_id,
                            None,
                            "sync",
                            requested_by.as_deref(),
                            request_id.as_deref(),
                            now,
                        )
                        .await?;
                        notify(&mut tx, NODE_SYNC_CHANNEL, &node_id.to_string()).await?;
                        Ok(Some(serde_json::json!({
                            "node_id": node_id.to_string(),
                            "notified": true,
                        })))
                    }
                    Err(error) => {
                        finish_job_failed(&mut tx, job_id, &error, now).await?;
                        Ok(None)
                    }
                },
                _ => {
                    let error = format!("unsupported job kind `{kind}`");
                    finish_job_failed(&mut tx, job_id, &error, now).await?;
                    Ok(None)
                }
            };

            if let Some(result) = outcome? {
                finish_job_applied(&mut tx, job_id, &result, now).await?;
            }
            tx.commit().await?;
            processed += 1;
        }
        Ok(processed)
    }

    /// Apply usage to one or more subscriptions in a single transaction.
    ///
    /// Rows are locked in ascending id order to avoid deadlocks between
    /// concurrent report batches.
    pub async fn apply_reports(
        &self,
        updates: &[ReportUpdate],
        now: u64,
    ) -> Result<Vec<ReportApply>, StoreError> {
        if updates.is_empty() {
            return Ok(Vec::new());
        }
        let mut ids = updates
            .iter()
            .map(|update| id_i64(update.subscription_id))
            .collect::<Result<Vec<_>, _>>()?;
        ids.sort_unstable();
        ids.dedup();

        let mut tx = self.pool.begin().await?;
        for id in &ids {
            sqlx::query("SELECT id FROM subscriptions WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        }

        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions
             WHERE id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;
        let mut persisted: BTreeMap<u64, PersistedSubscription> = BTreeMap::new();
        for row in &rows {
            let item = decode_subscription(row)?;
            persisted.insert(item.id, item);
        }

        let mut results = Vec::with_capacity(updates.len());
        for update in updates {
            let Some(item) = persisted.get_mut(&update.subscription_id) else {
                results.push(ReportApply::UnknownSubscription(update.subscription_id));
                continue;
            };
            let effective = now.max(item.subscription.last_event_at());
            let charge = item.subscription.advance(effective, update.bytes)?;
            crate::overage::record(&mut tx, item, &charge, now).await?;
            item.control_version = item.control_version.saturating_add(1);
            item.next_event_at = next_event_at(&item.subscription)?;
            upsert_subscription(&mut tx, item, now_i64(effective)?, true).await?;
            if update.bytes > 0 {
                sqlx::query(
                    "UPDATE subscriptions
                     SET last_usage_at = GREATEST(COALESCE(last_usage_at, 0), $2)
                     WHERE id = $1",
                )
                .bind(id_i64(update.subscription_id)?)
                .bind(now_i64(effective)?)
                .execute(&mut *tx)
                .await?;
            }
            results.push(ReportApply::Applied(AppliedReport {
                subscription_id: update.subscription_id,
                subscription: item.subscription.clone(),
                control_version: item.control_version,
                charge,
            }));
        }

        tx.commit().await?;
        Ok(results)
    }

    /// Process subscriptions whose next time event is due.
    ///
    /// `FOR UPDATE SKIP LOCKED` makes two master processes safe: each row is
    /// advanced by exactly one ticker. Only visible changes bump the control
    /// version and emit a notification.
    pub async fn tick_due(
        &self,
        now: u64,
        limit: usize,
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now_i = now_i64(now)?;
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query(
            "SELECT id FROM subscriptions
             WHERE next_event_at IS NOT NULL AND next_event_at <= $1
             ORDER BY next_event_at, id
             LIMIT $2
             FOR UPDATE SKIP LOCKED",
        )
        .bind(now_i)
        .bind(limit as i64)
        .fetch_all(&mut *tx)
        .await?;
        let ids: Vec<i64> = rows.iter().map(|row| row.get("id")).collect();
        if ids.is_empty() {
            tx.commit().await?;
            return Ok(Vec::new());
        }

        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions
             WHERE id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;

        let mut changed = Vec::new();
        for row in &rows {
            let mut item = decode_subscription(row)?;
            let effective = now.max(item.subscription.last_event_at());
            let before = fingerprint(&item.subscription);
            item.subscription.advance(effective, 0)?;
            let visible = before != fingerprint(&item.subscription);
            if visible {
                item.control_version = item.control_version.saturating_add(1);
            }
            item.next_event_at = next_event_at(&item.subscription)?;
            upsert_subscription(&mut tx, &item, now_i64(effective)?, visible).await?;
            if visible {
                changed.push(item);
            }
        }

        tx.commit().await?;
        Ok(changed)
    }

    /// Atomically redeem a voucher and persist the resulting subscription.
    ///
    /// The uniqueness insert, package activation, and state save commit
    /// together. A crash cannot burn a voucher without activating its quota.
    pub async fn redeem(
        &self,
        key: &MasterKey,
        token: &str,
        target: RedeemTarget,
        now: u64,
    ) -> Result<RedeemResult, StoreError> {
        let verified = verify_claim(key, token)?;
        let order = verified.order();
        let now_i = now_i64(now)?;
        let mut tx = self.pool.begin().await?;

        if let Some(existing) = get_redemption_tx(&mut tx, order).await? {
            return finish_existing(tx, existing, target, &verified).await;
        }

        verified.verify_time(now)?;

        let (subscription_id, bootstrap, managed_by) = match target {
            RedeemTarget::Bootstrap | RedeemTarget::BootstrapFor(_) => {
                let id: i64 = sqlx::query_scalar("SELECT nextval('subscription_id_seq')")
                    .fetch_one(&mut *tx)
                    .await?;
                let managed_by = match target {
                    RedeemTarget::BootstrapFor(manager) => Some(manager),
                    _ => None,
                };
                (u64_from_i64(id)?, true, managed_by)
            }
            RedeemTarget::TopUp(id) => {
                let row = sqlx::query("SELECT id FROM subscriptions WHERE id = $1 FOR UPDATE")
                    .bind(id_i64(id)?)
                    .fetch_optional(&mut *tx)
                    .await?;
                if row.is_none() {
                    return Err(StoreError::NoSuchAccount(id));
                }
                (id, false, None)
            }
        };

        let token_bytes = verified.token;
        let inserted = sqlx::query(
            "INSERT INTO redemptions
                (provider_id, order_id, subscription_id, token, redeemed_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (provider_id, order_id) DO NOTHING",
        )
        .bind(i32::from(verified.provider_id))
        .bind(i64::from(verified.order_id))
        .bind(id_i64(subscription_id)?)
        .bind(&token_bytes[..])
        .bind(now_i)
        .execute(&mut *tx)
        .await?;

        if inserted.rows_affected() == 0 {
            // A concurrent writer won. Re-read in a new statement (read
            // committed sees the committed winner).
            let existing = get_redemption_tx(&mut tx, order)
                .await?
                .ok_or(StoreError::Corrupt("redemption disappeared"))?;
            return finish_existing(tx, existing, target, &verified).await;
        }

        let persisted = load_subscription_tx(&mut tx, subscription_id, true).await?;
        let (mut subscription, mut control_version) = match persisted {
            Some(item) => (item.subscription, item.control_version),
            None if bootstrap => (Subscription::new(subscription_id), 1),
            None => return Err(StoreError::NoSuchAccount(subscription_id)),
        };
        let effective = now.max(subscription.last_event_at());
        subscription.advance(effective, 0)?;
        subscription.activate(verified.quota, effective)?;
        control_version = control_version.saturating_add(1);

        let item = PersistedSubscription {
            id: subscription_id,
            next_event_at: next_event_at(&subscription)?,
            subscription,
            control_version,
        };
        upsert_subscription(&mut tx, &item, now_i, true).await?;
        if let Some(manager) = managed_by {
            sqlx::query("UPDATE subscriptions SET managed_by = $2 WHERE id = $1")
                .bind(id_i64(subscription_id)?)
                .bind(id_i64(manager)?)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;

        Ok(RedeemResult {
            outcome: if bootstrap {
                RedeemOutcome::Bootstrapped
            } else {
                RedeemOutcome::ToppedUp
            },
            subscription_id,
            subscription: item.subscription,
            control_version: item.control_version,
        })
    }

    pub async fn get_redemption(
        &self,
        provider_id: u16,
        order_id: u32,
    ) -> Result<Option<RedemptionRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT provider_id, order_id, subscription_id, token, redeemed_at
             FROM redemptions WHERE provider_id = $1 AND order_id = $2",
        )
        .bind(i32::from(provider_id))
        .bind(i64::from(order_id))
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_redemption).transpose()
    }
}

async fn finish_existing(
    mut tx: Transaction<'_, Postgres>,
    existing: RedemptionRecord,
    target: RedeemTarget,
    verified: &sheed_billing::VerifiedVoucher,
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
    let token: [u8; muv::TOKEN_LEN] = token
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
    let snapshot: SubscriptionSnapshot = postcard::from_bytes(&state)?;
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

fn package_from_row(row: &sqlx::postgres::PgRow) -> Result<PackageRecord, StoreError> {
    Ok(PackageRecord {
        package_id: row.try_get("package_id")?,
        subscription_id: u64_from_i64(row.try_get("subscription_id")?)?,
        template_id: row.try_get("template_id")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        quota_gb: u64_from_i64(row.try_get("quota_gb")?)?,
        duration_h: u16::try_from(row.try_get::<i32, _>("duration_h")?)
            .map_err(|_| StoreError::Corrupt("package duration out of range"))?,
        device_limit: u8::try_from(row.try_get::<i32, _>("device_limit")?)
            .map_err(|_| StoreError::Corrupt("package device limit out of range"))?,
        burnable: row.try_get("burnable")?,
        token: row.try_get("token")?,
        created_at: u64_from_i64(row.try_get("created_at")?)?,
        revoked: row.try_get("revoked")?,
        inbound_ids: Vec::new(),
        outbound_ids: Vec::new(),
        quota_ids: Vec::new(),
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

async fn bump_inbound(
    tx: &mut Transaction<'_, Postgres>,
    inbound_id: &str,
    now: u64,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE inbounds SET generation = generation + 1, updated_at = $2 WHERE id = $1")
        .bind(inbound_id)
        .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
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

async fn prune_subscription_routes(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
) -> Result<(), StoreError> {
    sqlx::query(
        "DELETE FROM subscription_routes r
         WHERE r.subscription_id = $1
           AND (
             NOT EXISTS (
               SELECT 1 FROM subscription_outbounds so
               WHERE so.subscription_id = r.subscription_id
                 AND so.outbound_id = r.outbound_id
               UNION ALL
               SELECT 1
               FROM packages p
               JOIN package_outbounds po ON po.package_id = p.package_id
               WHERE p.subscription_id = r.subscription_id
                 AND p.revoked = FALSE
                 AND po.outbound_id = r.outbound_id
             )
             OR (
               r.inbound_id <> ''
               AND NOT EXISTS (
                 SELECT 1 FROM subscription_inbounds si
                 WHERE si.subscription_id = r.subscription_id
                   AND si.inbound_id = r.inbound_id
                 UNION ALL
                 SELECT 1
                 FROM packages p
                 JOIN package_inbounds pi ON pi.package_id = p.package_id
                 WHERE p.subscription_id = r.subscription_id
                   AND p.revoked = FALSE
                   AND pi.inbound_id = r.inbound_id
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
        let id = sheed_id::parse(text)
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
    sheed_id::parse(text).map_err(|_| "node.sync `node_id` is invalid".to_owned())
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

fn fingerprint(subscription: &Subscription) -> (Option<u64>, u64, u64) {
    (
        subscription.active().map(|package| package.id()),
        subscription.estimated_remaining_bytes(),
        subscription.balance_centi(),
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
    sheed_id::parse(value).map_err(|error| StoreError::InvalidId(error.to_string()))
}

fn escape_like(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}
