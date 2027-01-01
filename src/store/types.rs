//! Shared store data types and request-scoped attribution.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use crate::billing::{BillingError, BillingMode, ChargeReport, Subscription};
use crate::id::Id;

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

pub(super) fn current_request_context() -> RequestContext {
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
    #[error("voucher product {provider_id}/{product_id} has no quota plan")]
    VoucherProductPlanMissing { provider_id: u16, product_id: u16 },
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
    #[error("provisioning failed: {0}")]
    Provisioning(String),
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

/// Result of generating credentials for one inbound.
///
/// `NotNeeded` covers intentionally panel-managed or admin-entered credentials
/// (for example OpenVPN user/password mode or protocols the panel cannot
/// derive). `Failed` is a real configuration or resource error that must abort
/// the surrounding provisioning transaction instead of silently skipping the
/// inbound.
#[derive(Debug, Clone, PartialEq)]
pub enum CredentialOutcome {
    Generated(serde_json::Value),
    NotNeeded,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedemptionSummary {
    pub id: u64,
    pub provider_id: u16,
    pub order_id: u32,
    pub subscription_id: u64,
    pub redeemed_at: u64,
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
    pub access_group_id: Option<String>,
    pub subscription_token: Option<String>,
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
    /// Password-change generation observed when the password was verified.
    pub password_changed_at: Option<u64>,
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
    /// Last reported node capability document, when the node has connected.
    pub capabilities: Option<serde_json::Value>,
    /// Raw node software version advertised in Hello.
    pub software_version: Option<String>,
    /// When the software version was last reported.
    pub software_version_at: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct UpdateSettings {
    pub mirror_url: Option<String>,
    pub latest: Option<crate::update::ReleaseInfo>,
    pub checked_at: Option<u64>,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct UpdateJob {
    pub id: u64,
    pub target: String,
    pub node_id: Option<String>,
    pub from_version: Option<String>,
    pub target_version: String,
    pub status: String,
    pub progress: u8,
    pub message: Option<String>,
    pub error: Option<String>,
    pub asset_name: Option<String>,
    pub source_url: Option<String>,
    pub bytes_total: Option<u64>,
    pub bytes_downloaded: u64,
    pub requested_by: Option<String>,
    pub request_id: Option<String>,
    pub created_at: u64,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct NewUpdateJob {
    pub target: String,
    pub node_id: Option<String>,
    pub from_version: Option<String>,
    pub target_version: String,
    pub asset_name: String,
    pub source_url: String,
    pub requested_by: Option<String>,
    pub request_id: Option<String>,
}

pub struct NodeUpdateProgressInput<'a> {
    pub node_id: Id,
    pub job_id: u64,
    pub status: &'a str,
    pub progress: u8,
    pub message: Option<&'a str>,
    pub error: Option<&'a str>,
    pub bytes_downloaded: u64,
    pub bytes_total: Option<u64>,
    pub now: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct UpdateJobPatch<'a> {
    pub status: Option<&'a str>,
    pub progress: Option<u8>,
    pub message: Option<&'a str>,
    pub error: Option<&'a str>,
    pub bytes_total: Option<u64>,
    pub bytes_downloaded: Option<u64>,
    pub started: bool,
    pub finished: bool,
}

impl NodeSummary {
    /// Whether a node's last capability report says it can run `protocol`.
    ///
    /// Nodes that have never reported capabilities keep the historical
    /// behaviour (render them) so old nodes and tests keep working.
    pub fn supports_protocol(&self, protocol: &str) -> bool {
        capabilities_support_protocol(self.capabilities.as_ref(), protocol)
    }

    /// Whether the node can run this inbound definition, including a
    /// `settings.engine = "xray"` override for protocols with multiple cores.
    pub fn supports_inbound(&self, protocol: &str, settings: &serde_json::Value) -> bool {
        capabilities_support_inbound_protocol(self.capabilities.as_ref(), protocol, settings)
    }

    /// Whether the node can run an outbound protocol's egress core. Direct
    /// egress is always available.
    pub fn supports_outbound_protocol(&self, protocol: &str) -> bool {
        capabilities_support_outbound_protocol(self.capabilities.as_ref(), protocol)
    }
}

fn inbound_core(protocol: &str, settings: Option<&serde_json::Value>) -> Option<&'static str> {
    if settings.is_some_and(|settings| crate::xray_config::uses_xray_engine(protocol, settings)) {
        return Some("xray");
    }
    match protocol {
        "wireguard" => Some("wireguard"),
        "amneziawg" => Some("amneziawg"),
        "openvpn" => Some("openvpn"),
        "l2tp" | "l2tp-ipsec" => Some("l2tp"),
        "ikev2" => Some("ikev2"),
        "shadowsocks" => Some("shadowsocks"),
        "hysteria2" => Some("hysteria2"),
        "trojan" => Some("trojan"),
        "vless" | "vmess" => Some("xray"),
        "socks" | "http" | "mixed" => Some("proxy"),
        _ => None,
    }
}

fn core_available(capabilities: &serde_json::Value, core: &str) -> bool {
    capabilities
        .get("cores")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|cores| {
            cores.iter().any(|capability| {
                capability.get("core").and_then(serde_json::Value::as_str) == Some(core)
                    && capability
                        .get("available")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
            })
        })
}

/// Capability check shared by node policy projection and public rendering.
/// Unknown node capabilities preserve legacy rendering for old nodes.
pub fn capabilities_support_protocol(
    capabilities: Option<&serde_json::Value>,
    protocol: &str,
) -> bool {
    let Some(capabilities) = capabilities else {
        return true;
    };
    let Some(core) = inbound_core(protocol, None) else {
        return false;
    };
    core_available(capabilities, core)
}

/// Capability check for one concrete inbound definition, including protocol
/// engine overrides.
pub fn capabilities_support_inbound_protocol(
    capabilities: Option<&serde_json::Value>,
    protocol: &str,
    settings: &serde_json::Value,
) -> bool {
    let Some(capabilities) = capabilities else {
        return true;
    };
    let Some(core) = inbound_core(protocol, Some(settings)) else {
        return false;
    };
    core_available(capabilities, core)
}

/// Capability check for outbound egress protocols. `direct` needs no core.
pub fn capabilities_support_outbound_protocol(
    capabilities: Option<&serde_json::Value>,
    protocol: &str,
) -> bool {
    let Some(capabilities) = capabilities else {
        return true;
    };
    if protocol == "direct" {
        return true;
    }
    let Some(core) = inbound_core(protocol, None) else {
        return false;
    };
    core_available(capabilities, core)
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
    /// Default data allowance in bytes; `None` = access-only, `Some(0)` =
    /// unlimited data.
    pub quota_bytes: Option<u64>,
    /// Default validity from application in seconds; `None` = never expires.
    pub validity_seconds: Option<u64>,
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
    pub quota_bytes: Option<u64>,
    pub validity_seconds: Option<u64>,
    pub burnable: bool,
}

#[derive(Debug, Clone)]
pub struct VoucherProductRecord {
    pub provider_id: u16,
    pub product_id: u16,
    pub access_group_id: String,
    /// Product-plan data allowance in bytes: `None` = not configured,
    /// `Some(0)` = unlimited, `Some(n)` = n bytes.
    pub quota_bytes: Option<u64>,
    /// Product-plan validity from redemption in seconds; `None` = never.
    pub validity_seconds: Option<u64>,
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
    pub access_group_description: String,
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

    /// Effective open outbound for this inbound, if one is routed and allowed.
    ///
    /// Rendering requires the same effective route the node policy uses; a
    /// subscription without a stored route is blocked, not implicitly rendered.
    pub fn open_outbound(&self, inbound_id: &str) -> Option<&str> {
        self.open_routes.get(inbound_id).map(String::as_str)
    }

    /// Compatibility alias for [`Self::open_outbound`].
    ///
    /// Older callers used an outer `Option` to distinguish a legacy
    /// access-only subscription from a routed one. That legacy path is removed
    /// because node policy fails closed without a route.
    pub fn render_outbound(&self, inbound_id: &str) -> Option<Option<&str>> {
        self.open_outbound(inbound_id).map(Some)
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
    pub billing_mode: BillingMode,
    pub control_version: i64,
    pub access_group_id: Option<String>,
    pub active_quota_id: Option<u64>,
    pub remaining_bytes: Option<u64>,
    pub overage_bytes: u64,
    pub net_remaining_bytes: Option<i64>,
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
pub struct NotificationOutboxEntry {
    pub id: u64,
    pub url: String,
    pub secret: Option<String>,
    pub payload: serde_json::Value,
    pub attempts: u32,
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
