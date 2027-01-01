//! The action registry: manifest definitions and execution.
//!
//! The master owns this list. The CLI and web UI only render what the manifest
//! says; adding an action here automatically exposes it (subject to
//! permissions) in both interfaces.

use crate::api::{
    ActionSpec, Confirm, DangerLevel, Field, FieldKind, MANIFEST_VERSION, Manifest, NavItem,
    Principal,
};
use crate::billing::{BillingMode, Quota, Schedule, Subscription};
use crate::control::DrainReason;
use crate::store::{
    InboundInput, InboundUserInput, Job, JobLog, JournalAppend, JournalEntry, JournalFilter,
    NotificationCursor, NotificationFilter, NotificationInput, OutboundInput,
    PersistedSubscription, RedeemOutcome, RedeemTarget, StoreError,
};
use serde_json::{Map, Value, json};

use crate::panel::api::{ApiState, redacted_value};

mod access_groups;
mod account;
mod api_keys;
mod batch;
mod dispatch;
mod inbounds;
mod input;
mod logs;
mod manifest;
mod mfa;
mod nodes;
mod outbounds;
mod overage;
mod overview;
mod panel;
mod preview;
mod subscription_pages;
mod subscriptions;
mod templates;
mod trojan;
mod updates;
pub(crate) mod validate;
pub use self::validate::validate_panel_username;

use self::access_groups::*;
use self::inbounds::*;
pub(super) use self::input::ActionInput;
use self::logs::*;
use self::nodes::*;
use self::outbounds::*;
use self::overview::*;
use self::subscriptions::*;
use self::templates::*;

pub use self::dispatch::execute;
pub use self::manifest::manifest;
pub use self::preview::preview;
pub(crate) use self::subscriptions::generate_group_credentials;

#[derive(Debug, Clone)]
pub struct ActionError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    /// True when a capability or data-range policy check rejected the caller.
    /// The HTTP layer journals these as explicit authorization denials without
    /// treating ordinary missing rows as security events.
    pub denied: bool,
}

impl ActionError {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            denied: false,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, "bad_request", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, "not_found", message)
    }

    /// Hidden not-found used by authorization checks so callers cannot probe
    /// whether a foreign row exists.
    pub fn denied_not_found(message: impl Into<String>) -> Self {
        Self {
            denied: true,
            ..Self::new(404, "not_found", message)
        }
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, "forbidden", message)
    }

    pub fn denied_forbidden(message: impl Into<String>) -> Self {
        Self {
            denied: true,
            ..Self::new(403, "forbidden", message)
        }
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(409, "conflict", message)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(503, "unavailable", message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, "internal", message)
    }
}

fn sub_id() -> Field {
    Field::new("subscription_id", "User ID", FieldKind::Integer)
        .required()
        .min(0)
}

fn multi_sub_id() -> Field {
    Field::new("subscriptions", "Users", FieldKind::Json)
        .required()
        .advanced()
        .description("JSON array of user ids (1–1000).")
}

fn schedule_field() -> Field {
    Field::new("schedule", "Daily window (JSON)", FieldKind::Json)
        .description(
            "Optional: {\"tz_offset_15m\":14,\"days\":127,\"start_slot\":8,\"end_slot\":28}. \
             Omit for an all-day quota.",
        )
        .advanced()
}

fn parse_billing_mode_value(value: &str) -> Result<BillingMode, ActionError> {
    BillingMode::parse(value).map_err(ActionError::bad_request)
}

fn optional_billing_mode(input: &Map<String, Value>) -> Result<BillingMode, ActionError> {
    match input.get("billing_mode") {
        None | Some(Value::Null) => Ok(BillingMode::Stacked),
        Some(Value::String(value)) => parse_billing_mode_value(value),
        Some(_) => Err(ActionError::bad_request("`billing_mode` must be a string")),
    }
}

fn required_billing_mode(input: &Map<String, Value>) -> Result<BillingMode, ActionError> {
    parse_billing_mode_value(input.get_str("billing_mode")?)
}

fn parse_expires_at(input: &Map<String, Value>) -> Result<Option<u64>, ActionError> {
    match input.get("expires_at") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                ActionError::bad_request("`expires_at` must be a non-negative integer")
            })?;
            Ok((raw > 0).then_some(raw))
        }
    }
}

fn data_quota(input: &Map<String, Value>) -> Result<Quota, ActionError> {
    let bytes = input.get_u64("bytes")?;
    build_quota(input, (bytes > 0).then_some(bytes))
}

fn build_quota(input: &Map<String, Value>, bytes: Option<u64>) -> Result<Quota, ActionError> {
    let priority = u8::try_from(input.get_u64("priority")?)
        .map_err(|_| ActionError::bad_request("priority is too large"))?;
    let burnable = input
        .get("burnable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let schedule = match input.get("schedule") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            serde_json::from_value::<Schedule>(value.clone())
                .map_err(|error| ActionError::bad_request(format!("invalid schedule: {error}")))?,
        ),
    };
    Ok(Quota {
        bytes,
        expires_at: parse_expires_at(input)?,
        schedule,
        priority,
        burnable,
    })
}

fn routing_specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "routing.graph",
            "Routing graph",
            "Assignment topology with live user and node counters.",
            "routing",
            vec!["system.read".into()],
            vec![],
        )
        .safe()
        .result("Graph nodes, edges, and summary counters."),
    ]
}

#[derive(Debug, Clone, Copy)]
pub struct PermissionScope {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub group: &'static str,
}

pub fn permission_scopes() -> Vec<PermissionScope> {
    vec![
        PermissionScope {
            id: "subscriptions.read",
            label: "Read users and quotas",
            description: "Read users, access groups, quotas, assignments, and subscription access.",
            group: "Users",
        },
        PermissionScope {
            id: "subscriptions.write",
            label: "Manage users and quotas",
            description: "Create users, add quotas, assign access groups, and edit provisioning templates.",
            group: "Users",
        },
        PermissionScope {
            id: "vouchers.write",
            label: "Redeem vouchers",
            description: "Redeem voucher tokens and bootstrap or top up subscriptions.",
            group: "Users",
        },
        PermissionScope {
            id: "nodes.read",
            label: "Read infrastructure",
            description: "Read nodes, inbounds, outbounds, assignments, and routing topology.",
            group: "Infrastructure",
        },
        PermissionScope {
            id: "nodes.write",
            label: "Manage infrastructure",
            description: "Manage nodes, inbounds, outbounds, assignments, and routing.",
            group: "Infrastructure",
        },
        PermissionScope {
            id: "system.read",
            label: "Read system",
            description: "Read server status and routing graph data.",
            group: "System",
        },
        PermissionScope {
            id: "system.write",
            label: "Manage system",
            description: "Journal checkpoints and pruning, notification hooks and delivery, alerts, and node drain.",
            group: "System",
        },
        PermissionScope {
            id: "backups.write",
            label: "Run backups",
            description: "Run database backups without granting other system mutations.",
            group: "System",
        },
        PermissionScope {
            id: "audit.read",
            label: "Read audit data",
            description: "Read the journal, archives, checkpoints, alerts, and notification history.",
            group: "Audit",
        },
        PermissionScope {
            id: "auth.write",
            label: "Manage own credentials",
            description: "Create and revoke the signed-in account's API tokens and manage MFA.",
            group: "Account",
        },
        PermissionScope {
            id: "api_keys.read",
            label: "Read API keys",
            description: "Read API-key metadata for your own account; the owner may read any admin's keys.",
            group: "Account",
        },
        PermissionScope {
            id: "api_keys.create",
            label: "Create API keys",
            description: "Create API keys for your own account; the owner may create keys for any admin.",
            group: "Account",
        },
        PermissionScope {
            id: "api_keys.update",
            label: "Update API keys",
            description: "Rename, re-scope, expire, or revoke API keys you are allowed to manage.",
            group: "Account",
        },
        PermissionScope {
            id: "api_keys.delete",
            label: "Delete API keys",
            description: "Permanently delete API keys you are allowed to manage.",
            group: "Account",
        },
        PermissionScope {
            id: "panel.admins.read",
            label: "Read panel admins",
            description: "Read panel admin accounts and their API-token metadata.",
            group: "Panel",
        },
        PermissionScope {
            id: "panel.admins.write",
            label: "Manage panel admins",
            description: "Create, scope, disable, reset, and delete panel admin accounts and their tokens.",
            group: "Panel",
        },
        PermissionScope {
            id: "subscriptions.templates.read",
            label: "Read subscription page",
            description: "Read subscription page templates, settings, and per-user overrides.",
            group: "Subscriptions",
        },
        PermissionScope {
            id: "subscriptions.templates.write",
            label: "Manage subscription page",
            description: "Manage page templates, admin-wide defaults, and per-user overrides.",
            group: "Subscriptions",
        },
    ]
}

pub fn known_permission_scope(id: &str) -> bool {
    permission_scopes().iter().any(|scope| scope.id == id)
}

/// Scopes that can be granted with own-data semantics. These currently cover
/// subscription users and their quotas.
pub fn ownable_permission_scopes() -> Vec<PermissionScope> {
    // Page templates and admin-wide settings are shared state, so they stay
    // all-data even though their IDs share the `subscriptions.` prefix.
    const OWNABLE: &[&str] = &["subscriptions.read", "subscriptions.write"];
    permission_scopes()
        .into_iter()
        .filter(|scope| OWNABLE.contains(&scope.id))
        .collect()
}

pub fn known_ownable_permission_scope(id: &str) -> bool {
    ownable_permission_scopes()
        .iter()
        .any(|scope| scope.id == id)
}

pub fn specs() -> Vec<ActionSpec> {
    let mut specs = Vec::new();
    specs.extend(overview_specs());
    specs.extend(updates::specs());
    specs.extend(logs_specs_1());
    specs.extend(logs_specs_2());
    specs.extend(subscriptions_specs_1());
    specs.extend(subscriptions_specs_2());
    specs.extend(subscriptions_specs_3());
    specs.extend(batch::specs());
    specs.extend(vouchers_specs());
    specs.extend(nodes_specs());
    specs.extend(outbounds_specs());
    specs.extend(access_groups_specs());
    specs.extend(provisioning_templates_specs());
    specs.extend(inbounds_specs());
    specs.extend(routing_specs());
    specs.extend(account::specs());
    specs.extend(panel::specs());
    specs.extend(api_keys::specs());
    specs.extend(subscription_pages::specs());
    for spec in &mut specs {
        spec.previewable = matches!(
            spec.id.as_str(),
            "subscriptions.activate_quota"
                | "subscriptions.burn_quota"
                | "subscriptions.void_quota"
                | "subscriptions.assign"
                | "subscriptions.unassign"
                | "subscriptions.set_assignments"
                | "vouchers.redeem"
                | "nodes.provision"
                | "nodes.revoke"
                | "nodes.sync"
                | "jobs.replay"
        );
    }
    specs
}

pub fn find(action_id: &str) -> Option<ActionSpec> {
    specs().into_iter().find(|spec| spec.id == action_id)
}

fn subscription_ids(input: &Map<String, Value>) -> Result<Vec<u64>, ActionError> {
    let value = input
        .get("subscriptions")
        .ok_or_else(|| ActionError::bad_request("`subscriptions` is required"))?;
    let array = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request("`subscriptions` must be an array of ids"))?;
    if array.is_empty() {
        return Err(ActionError::bad_request("select at least one user"));
    }
    if array.len() > 1000 {
        return Err(ActionError::bad_request("at most 1000 users per batch"));
    }
    let mut ids = array
        .iter()
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| ActionError::bad_request("user ids must be integers"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

fn ensure_known(
    ids: &[String],
    known: &std::collections::BTreeSet<String>,
    label: &str,
) -> Result<(), ActionError> {
    for id in ids {
        if !known.contains(id) {
            return Err(ActionError::bad_request(format!(
                "{label} {id} does not exist"
            )));
        }
    }
    Ok(())
}

async fn ensure_subscription(state: &ApiState, id: u64) -> Result<(), ActionError> {
    if state
        .store
        .load_subscription(id)
        .await
        .map_err(store_error)?
        .is_none()
    {
        return Err(ActionError::not_found(format!("user {id} does not exist")));
    }
    Ok(())
}

pub(super) async fn ensure_known_nodes(
    state: &ApiState,
    ids: &[String],
) -> Result<(), ActionError> {
    let known: std::collections::BTreeSet<String> = state
        .store
        .list_nodes()
        .await
        .map_err(store_error)?
        .into_iter()
        .map(|node| node.id.to_string())
        .collect();
    ensure_known(ids, &known, "node")
}

pub(super) async fn ensure_nodes_support_inbound_protocol(
    state: &ApiState,
    ids: &[String],
    protocol: &str,
    settings: &serde_json::Value,
) -> Result<(), ActionError> {
    ensure_node_protocol_support(state, ids, protocol, false, Some(settings)).await
}

pub(super) async fn ensure_nodes_support_outbound_protocol(
    state: &ApiState,
    ids: &[String],
    protocol: &str,
) -> Result<(), ActionError> {
    ensure_node_protocol_support(state, ids, protocol, true, None).await
}

async fn ensure_node_protocol_support(
    state: &ApiState,
    ids: &[String],
    protocol: &str,
    outbound: bool,
    settings: Option<&serde_json::Value>,
) -> Result<(), ActionError> {
    if ids.is_empty() {
        return Ok(());
    }
    let nodes: std::collections::BTreeMap<String, crate::store::NodeSummary> = state
        .store
        .list_nodes()
        .await
        .map_err(store_error)?
        .into_iter()
        .map(|node| (node.id.to_string(), node))
        .collect();
    let kind = if outbound { "outbound" } else { "inbound" };
    for id in ids {
        let Some(node) = nodes.get(id) else {
            return Err(ActionError::bad_request(format!(
                "node {id} does not exist"
            )));
        };
        let supported = if outbound {
            node.supports_outbound_protocol(protocol)
        } else {
            node.supports_inbound(protocol, settings.unwrap_or(&serde_json::Value::Null))
        };
        if !supported {
            return Err(ActionError::bad_request(format!(
                "node {id} does not support {kind} protocol `{protocol}`"
            )));
        }
    }
    Ok(())
}

async fn ensure_assignable_node(
    state: &ApiState,
    node_id: crate::id::Id,
) -> Result<(), ActionError> {
    let revoked = state
        .store
        .node_revoked(node_id)
        .await
        .map_err(store_error)?;
    validate_assignable_node(revoked, node_id)
}

pub(super) fn validate_assignable_node(
    revoked: Option<bool>,
    node_id: crate::id::Id,
) -> Result<(), ActionError> {
    match revoked {
        None => Err(ActionError::not_found(format!(
            "node {node_id} does not exist"
        ))),
        Some(true) => Err(ActionError::bad_request(format!(
            "node {node_id} is revoked"
        ))),
        Some(false) => Ok(()),
    }
}

/// Credentials for a subscription's OpenVPN user. The panel issues the client
/// certificate when the inbound's auth mode needs one and allocates the next
/// free tunnel address.
fn openvpn_credentials(
    state: &ApiState,
    subscription_id: u64,
    settings: &Value,
    used: &[Value],
) -> crate::store::CredentialOutcome {
    use crate::store::CredentialOutcome;
    let mode = crate::panel::openvpn::AuthMode::from_settings(settings);
    if mode == crate::panel::openvpn::AuthMode::None {
        return CredentialOutcome::NotNeeded;
    }
    let username = format!("u{subscription_id}");
    let mut credentials = json!({ "username": username });
    if mode.needs_user_pass() {
        credentials["password"] = json!(format!("{}{}", crate::id::new(), crate::id::new()));
    }
    if mode.needs_client_cert() {
        if !crate::panel::openvpn::ca_is_panel_owned(&state.certs_dir, settings) {
            return CredentialOutcome::Failed(
                "OpenVPN inbound uses a custom CA; add client_cert_pem and client_key_pem manually"
                    .into(),
            );
        }
        let ca = match crate::panel::openvpn::OpenVpnCa::load_or_generate(&state.certs_dir) {
            Ok(ca) => ca,
            Err(error) => {
                return CredentialOutcome::Failed(format!("loading OpenVPN CA: {error}"));
            }
        };
        let cert = match ca.issue_client(&username) {
            Ok(cert) => cert,
            Err(error) => {
                return CredentialOutcome::Failed(format!(
                    "issuing OpenVPN client certificate: {error}"
                ));
            }
        };
        if let Some(object) = credentials.as_object_mut() {
            object.insert("client_cert_pem".into(), json!(cert.cert_pem));
            object.insert("client_key_pem".into(), json!(cert.key_pem));
        }
    }
    let Some(ip) = openvpn_next_ip(settings, used) else {
        return CredentialOutcome::Failed("OpenVPN address pool is exhausted or invalid".into());
    };
    credentials["ip"] = json!(ip);
    CredentialOutcome::Generated(credentials)
}

/// Allocate the next free host in the OpenVPN server's /24 pool.
fn openvpn_next_ip(settings: &Value, used: &[Value]) -> Option<String> {
    let server = settings.get("server")?.as_str()?;
    let mut parts = server.split_whitespace();
    let network: std::net::Ipv4Addr = parts.next()?.parse().ok()?;
    let netmask: std::net::Ipv4Addr = parts.next()?.parse().ok()?;
    if netmask != std::net::Ipv4Addr::new(255, 255, 255, 0) {
        return None;
    }
    let taken: std::collections::BTreeSet<std::net::Ipv4Addr> = used
        .iter()
        .filter_map(|credentials| credentials.get("ip")?.as_str()?.parse().ok())
        .collect();
    let start = u32::from(network).checked_add(2)?;
    let end = u32::from(network).checked_add(254)?;
    (start..=end)
        .map(std::net::Ipv4Addr::from)
        .find(|ip| !taken.contains(ip))
        .map(|ip| ip.to_string())
}

async fn change_password(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let current = input.get_str("current_password")?;
    let new = input.get_str("new_password")?;
    if new.len() < 8 || new.len() > 256 {
        return Err(ActionError::bad_request(
            "new password must be between 8 and 256 characters",
        ));
    }
    state
        .store
        .change_password(principal.user_id, current, new, now)
        .await
        .map_err(|error| match error {
            StoreError::Auth(message) => ActionError::bad_request(message),
            other => store_error(other),
        })?;
    Ok(json!({ "changed": true }))
}

async fn account_settings(state: &ApiState, principal: &Principal) -> Result<Value, ActionError> {
    let password_changed_at = state
        .store
        .password_changed_at(principal.user_id)
        .await
        .map_err(|error| match error {
            StoreError::Auth(message) => ActionError::bad_request(message),
            other => store_error(other),
        })?;
    let mfa_enabled = state
        .store
        .totp_state(principal.user_id)
        .await
        .map_err(store_error)?
        .is_some_and(|state| state.enabled);
    Ok(json!({
        "password_changed_at": password_changed_at,
        "mfa_enabled": mfa_enabled,
    }))
}

pub(crate) fn store_error(error: StoreError) -> ActionError {
    match error {
        StoreError::UnknownSubscription(id) => {
            ActionError::not_found(format!("user {id} does not exist"))
        }
        StoreError::Conflict(message) => ActionError::conflict(message),
        StoreError::VoucherProductUnmapped {
            provider_id,
            product_id,
        } => ActionError::bad_request(format!(
            "voucher product {provider_id}/{product_id} is not mapped to an access group"
        )),
        StoreError::VoucherProductPlanMissing {
            provider_id,
            product_id,
        } => ActionError::bad_request(format!(
            "voucher product {provider_id}/{product_id} has no quota plan configured"
        )),
        StoreError::VoucherAccessGroupMismatch { expected, actual } => {
            ActionError::conflict(format!(
                "voucher requires access group {expected}, but subscription has {}",
                actual.as_deref().unwrap_or("none")
            ))
        }
        StoreError::Billing(error) => billing_action_error(error),
        StoreError::Provisioning(message) => {
            ActionError::conflict(format!("provisioning failed: {message}"))
        }
        other => {
            eprintln!("sheed-api store error: {other}");
            ActionError::internal("internal storage error")
        }
    }
}

fn billing_action_error(error: crate::billing::BillingError) -> ActionError {
    use crate::billing::BillingError;
    match error {
        BillingError::NotBurnable => ActionError::conflict("quota is not burnable"),
        BillingError::FixedBillingNoStacking => {
            ActionError::conflict("fixed billing cannot stack quotas; update quota #0 instead")
        }
        BillingError::FixedQuotaInvariant => {
            ActionError::conflict("fixed billing requires quota #0 only")
        }
        BillingError::FixedQuotaBurned => ActionError::conflict("fixed quota #0 is burned"),
        BillingError::ClockWentBackwards => ActionError::conflict("clock moved backwards"),
        BillingError::Overflow => ActionError::bad_request("arithmetic overflow"),
        other => ActionError::bad_request(format!("billing error: {other}")),
    }
}

fn action_billing_error(error: crate::billing::BillingError) -> ActionError {
    use crate::billing::BillingError;
    match error {
        BillingError::Token(error) => ActionError::bad_request(format!("invalid voucher: {error}")),
        BillingError::TokenMismatch => ActionError::conflict("voucher order mismatch"),
        BillingError::RedeemedElsewhere => {
            ActionError::conflict("voucher already belongs to another user")
        }
        BillingError::ClaimWindowTooLong => {
            ActionError::bad_request("voucher claim window is too long")
        }
        BillingError::AlreadyRedeemed => ActionError::conflict("voucher already redeemed"),
        other => ActionError::bad_request(format!("voucher rejected: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn openvpn_allocates_the_next_free_address() {
        let settings = json!({ "server": "10.8.0.0 255.255.255.0" });
        let used = vec![json!({ "ip": "10.8.0.2" }), json!({ "ip": "10.8.0.3" })];
        assert_eq!(
            openvpn_next_ip(&settings, &used),
            Some("10.8.0.4".to_owned())
        );
        assert_eq!(
            openvpn_next_ip(&json!({ "server": "10.9.0.0 255.255.0.0" }), &[]),
            None
        );
    }
}
