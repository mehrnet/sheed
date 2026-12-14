//! The action registry: manifest definitions and execution.
//!
//! The master owns this list. The CLI and web UI only render what the manifest
//! says; adding an action here automatically exposes it (subject to
//! permissions) in both interfaces.

use crate::api::{
    ActionSpec, Confirm, DangerLevel, Field, FieldKind, MANIFEST_VERSION, Manifest, NavItem,
    Principal,
};
use crate::billing::{Quota, Schedule, Subscription};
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
mod inbounds;
mod logs;
mod mfa;
mod nodes;
mod outbounds;
mod overage;
mod overview;
mod panel;
mod subscription_pages;
mod subscriptions;
mod templates;
mod trojan;

use self::access_groups::*;
use self::inbounds::*;
use self::logs::*;
use self::nodes::*;
use self::outbounds::*;
use self::overview::*;
use self::subscriptions::*;
use self::templates::*;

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

fn data_quota(input: &Map<String, Value>) -> Result<Quota, ActionError> {
    let gb = get_u64(input, "gb")?;
    let gb = u32::try_from(gb).map_err(|_| ActionError::bad_request("gb is too large"))?;
    build_quota(input, gb)
}

fn build_quota(input: &Map<String, Value>, gb: u32) -> Result<Quota, ActionError> {
    let duration_h = u16::try_from(get_u64(input, "duration_h")?)
        .map_err(|_| ActionError::bad_request("duration_h is too large"))?;
    let priority = u8::try_from(get_u64(input, "priority")?)
        .map_err(|_| ActionError::bad_request("priority is too large"))?;
    let device_limit = u8::try_from(get_u64(input, "device_limit")?)
        .map_err(|_| ActionError::bad_request("device_limit is too large"))?;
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
        gb,
        schedule,
        duration_h,
        device_limit,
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
                | "subscriptions.set_devices"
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

pub fn manifest(principal: &Principal, now: u64) -> Manifest {
    let actions: Vec<_> = specs()
        .into_iter()
        .filter(|spec| spec.can(principal))
        .collect();
    let mut navigation = vec![
        NavItem {
            id: "overview".into(),
            label: "Overview".into(),
            icon: "dashboard".into(),
            order: 0,
            actions: Vec::new(),
        },
        NavItem {
            id: "subscriptions".into(),
            label: "Users".into(),
            icon: "users".into(),
            order: 10,
            actions: Vec::new(),
        },
        NavItem {
            id: "subscription".into(),
            label: "Subscription".into(),
            icon: "book".into(),
            order: 15,
            actions: Vec::new(),
        },
        NavItem {
            id: "vouchers".into(),
            label: "Vouchers".into(),
            icon: "ticket".into(),
            order: 20,
            actions: Vec::new(),
        },
        NavItem {
            id: "access_groups".into(),
            label: "Access groups".into(),
            icon: "globe".into(),
            order: 24,
            actions: Vec::new(),
        },
        NavItem {
            id: "provisioning_templates".into(),
            label: "Provisioning templates".into(),
            icon: "package".into(),
            order: 25,
            actions: Vec::new(),
        },
        NavItem {
            id: "fleet".into(),
            label: "Fleet".into(),
            icon: "activity".into(),
            order: 28,
            actions: Vec::new(),
        },
        NavItem {
            id: "nodes".into(),
            label: "Nodes".into(),
            icon: "server".into(),
            order: 30,
            actions: Vec::new(),
        },
        NavItem {
            id: "inbounds".into(),
            label: "Inbounds".into(),
            icon: "globe".into(),
            order: 31,
            actions: Vec::new(),
        },
        NavItem {
            id: "outbounds".into(),
            label: "Outbounds".into(),
            icon: "link".into(),
            order: 32,
            actions: Vec::new(),
        },
        NavItem {
            id: "routing".into(),
            label: "Routing".into(),
            icon: "route".into(),
            order: 33,
            actions: Vec::new(),
        },
        NavItem {
            id: "api_keys".into(),
            label: "API keys".into(),
            icon: "key".into(),
            order: 89,
            actions: Vec::new(),
        },
        NavItem {
            id: "panel".into(),
            label: "Admins".into(),
            icon: "settings".into(),
            order: 90,
            actions: Vec::new(),
        },
        NavItem {
            id: "logs".into(),
            label: "Logs".into(),
            icon: "receipt".into(),
            order: 38,
            actions: Vec::new(),
        },
    ];
    for item in &mut navigation {
        item.actions = actions
            .iter()
            .filter(|action| action.category == item.id)
            .map(|action| action.id.clone())
            .collect();
    }
    navigation.retain(|item| !item.actions.is_empty() || item.id == "fleet");

    Manifest {
        version: MANIFEST_VERSION,
        generated_at: now,
        principal: principal.clone(),
        navigation,
        actions,
    }
}

pub async fn execute(
    state: &ApiState,
    principal: &Principal,
    spec: &ActionSpec,
    input: &Map<String, Value>,
    request_id: Option<&str>,
    now: u64,
) -> Result<Value, ActionError> {
    let action_id = spec.id.as_str();
    crate::panel::policy::authorize(state, principal, spec, input).await?;
    match action_id {
        "server.status" => server_status(state, now).await,
        "jobs.list" => list_jobs(state, input).await,
        "jobs.get" => get_job(state, input).await,
        "jobs.replay" => replay_job(state, principal, input, now).await,
        "journal.list" => list_journal(state, input).await,
        "journal.export" => export_journal(state, input).await,
        "journal.archive" => archive_journal(state, input).await,
        "journal.verify" => verify_journal(state, input).await,
        "journal.checkpoint" => create_checkpoint(state, now).await,
        "journal.checkpoints" => list_checkpoints(state, input).await,
        "journal.prune" => prune_journal(state, input, now).await,
        "system.backup" => backup_database(state, input, now).await,
        "alerts.list" => list_alerts(state, input).await,
        "alerts.ack" => acknowledge_alert(state, principal, input, now).await,
        "notifications.list" => list_notifications(state, principal, input).await,
        "notifications.read" => read_notification(state, principal, input, now).await,
        "notifications.ack" => acknowledge_notification(state, principal, input, now).await,
        "notifications.read_all" => read_all_notifications(state, principal, now).await,
        "notifications.hooks" => list_notification_hooks(state, input).await,
        "notifications.hook.create" => create_notification_hook(state, input, now).await,
        "notifications.hook.delete" => delete_notification_hook(state, input).await,
        "notifications.send" => send_notification(state, input, now).await,
        "journal.get" => get_journal_entry(state, input).await,
        "subscriptions.list" => list_subscriptions(state, principal, input).await,
        "subscriptions.get" => get_subscription(state, input).await,
        "subscriptions.channels" => list_channels(state, input).await,
        "subscriptions.access" => get_subscription_access(state, input).await,
        "subscriptions.devices" => list_subscription_devices(state, input).await,
        "subscriptions.set_access_group" => set_access_group(state, input, now).await,
        "subscriptions.set_route" => set_subscription_route(state, input, now).await,
        "subscriptions.clear_route" => clear_subscription_route(state, input, now).await,
        "subscriptions.create" => create(state, principal, input, now).await,
        "subscriptions.create_empty" => create_empty(state, principal, input, now).await,
        "subscriptions.activate_quota" => activate(state, input, now, data_quota(input)?).await,
        "subscriptions.batch_activate_quota" => {
            batch_activate(state, input, now, data_quota(input)?).await
        }
        "subscriptions.batch_set_devices" => batch_set_devices(state, input, now).await,
        "subscriptions.batch_assign" => batch_assign(state, input).await,
        "subscriptions.batch_unassign" => batch_unassign(state, input).await,
        "subscriptions.batch_create" => batch::create(state, principal, input, now).await,
        "subscriptions.batch_delete" => batch::delete(state, input, now).await,
        "subscriptions.batch_apply_template" => batch::apply_template(state, input, now).await,
        "subscriptions.burn_quota" => burn_quota(state, input, now).await,
        "subscriptions.void_quota" => void_quota(state, input, now).await,
        "subscriptions.set_devices" => set_devices(state, input, now).await,
        "subscriptions.assign" => assign(state, input).await,
        "subscriptions.unassign" => unassign(state, input).await,
        "subscriptions.set_user" => set_subscription_user(state, input).await,
        "subscriptions.apply_template" => apply_template(state, input, now).await,
        "subscriptions.rotate_token" => rotate_token(state, input, now).await,
        "subscriptions.set_assignments" => {
            set_assignments(state, principal, input, request_id, now).await
        }
        "vouchers.products.list" => list_voucher_products(state).await,
        "vouchers.products.set" => set_voucher_product(state, input, now).await,
        "vouchers.products.delete" => delete_voucher_product(state, input).await,
        "vouchers.redeem" => redeem(state, principal, input, now).await,
        "nodes.list" => list_nodes(state).await,
        "nodes.provision" => provision_node(state, input, now).await,
        "nodes.enroll" => enroll_node(state, input, now).await,
        "nodes.sync" => sync_node(state, principal, input, request_id, now).await,
        "nodes.set_address" => set_node_address(state, input).await,
        "nodes.set_location" => set_node_location(state, input).await,
        "nodes.revoke" => revoke_node(state, input).await,
        "nodes.drain" => drain(state, input, now).await,
        "outbounds.list" => list_outbounds(state).await,
        "outbounds.get" => get_outbound(state, input).await,
        "outbounds.import" => import_outbound(state, input, now).await,
        "outbounds.assign" => assign_outbound(state, input, now).await,
        "outbounds.set_enabled" => set_outbound_enabled(state, input, now).await,
        "outbounds.delete" => delete_outbound(state, input).await,
        "access_groups.list" => list_access_groups(state).await,
        "access_groups.get" => get_access_group(state, input).await,
        "access_groups.import" => import_access_group(state, input, now).await,
        "access_groups.set_access" => set_access_group_access(state, input, now).await,
        "access_groups.delete" => delete_access_group(state, input).await,
        "provisioning_templates.list" => list_provisioning_templates(state).await,
        "provisioning_templates.get" => get_provisioning_template(state, input).await,
        "provisioning_templates.import" => import_provisioning_template(state, input, now).await,
        "provisioning_templates.delete" => delete_provisioning_template(state, input).await,
        "inbounds.list" => list_inbounds(state).await,
        "inbounds.get" => get_inbound(state, input).await,
        "inbounds.import" => import_inbound(state, input, now).await,
        "inbounds.assign" => assign_inbound(state, input, now).await,
        "inbounds.set_enabled" => set_inbound_enabled(state, input, now).await,
        "inbounds.delete" => delete_inbound(state, input).await,
        "routing.graph" => routing_graph(state, now).await,
        "api_keys.list" => api_keys::list(state, principal, input).await,
        "api_keys.create" => api_keys::create(state, principal, input, now).await,
        "api_keys.update" => api_keys::update(state, principal, input, now).await,
        "api_keys.delete" => api_keys::delete(state, principal, input).await,
        "account.mfa.enroll" => mfa::enroll(state, principal, input, now).await,
        "account.mfa.enable" => mfa::enable(state, principal, input, now).await,
        "account.mfa.disable" => mfa::disable(state, principal, input, now).await,
        "account.password.change" => change_password(state, principal, input, now).await,
        "account.settings.get" => account_settings(state, principal).await,
        "panel.admins.list" => panel::list_admins(state, principal).await,
        "panel.admins.create" => panel::create_admin(state, principal, input, now).await,
        "panel.admins.update" => panel::update_admin(state, principal, input).await,
        "panel.admins.password.reset" => panel::reset_password(state, principal, input, now).await,
        "panel.admins.delete" => panel::delete_admin(state, principal, input).await,
        "subscription.settings.get" => subscription_pages::settings_get(state).await,
        "subscription.settings.update" => {
            subscription_pages::settings_update(state, input, now).await
        }
        "subscription.templates.create" => {
            subscription_pages::create_template(state, input, now).await
        }
        "subscription.templates.update" => {
            subscription_pages::update_template(state, input, now).await
        }
        "subscription.templates.delete" => subscription_pages::delete_template(state, input).await,
        "subscription.overrides.get" => subscription_pages::get_override(state, input).await,
        "subscription.overrides.update" => {
            subscription_pages::update_override(state, input, now).await
        }
        "subscription.overrides.delete" => subscription_pages::delete_override(state, input).await,
        "subscription.templates.preview" => {
            subscription_pages::preview_template(state, input).await
        }
        _ => Err(ActionError::not_found(format!(
            "unknown action `{action_id}`"
        ))),
    }
}

pub async fn preview(
    state: &ApiState,
    action_id: &str,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    match action_id {
        "subscriptions.activate_quota" => preview_activate(state, input, now).await,
        "subscriptions.burn_quota" => preview_burn(state, input, false).await,
        "subscriptions.void_quota" => preview_burn(state, input, true).await,
        "subscriptions.set_devices" => preview_set_devices(state, input, now).await,
        "subscriptions.assign" => preview_assign(state, input, true).await,
        "subscriptions.unassign" => preview_assign(state, input, false).await,
        "subscriptions.set_assignments" => preview_set_assignments(state, input).await,
        "vouchers.redeem" => preview_redeem(state, input, now).await,
        "nodes.provision" => preview_node_provision(state, input).await,
        "nodes.revoke" => preview_node_revoke(state, input).await,
        "nodes.sync" => preview_node_sync(state, input).await,
        "jobs.replay" => preview_job_replay(state, input).await,
        _ => Err(ActionError::bad_request(format!(
            "action `{action_id}` does not support preview"
        ))),
    }
}

async fn preview_activate(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let quota = data_quota(input)?;
    quota.validate().map_err(billing_action_error)?;
    let persisted = load_preview_subscription(state, id).await?;
    let snapshot = persisted.subscription.snapshot();
    let next_id = snapshot.next_quota_id;
    let expires_at = now.saturating_add(u64::from(quota.duration_h) * 3600);
    Ok(preview_json(
        "subscriptions.activate_quota",
        &format!("A new data quota will be activated as quota #{next_id}."),
        &format!(
            "User #{id} will have {} quota(s) after activation.",
            snapshot.quotas.len() + 1
        ),
        json!([{
            "field": "quotas",
            "before": snapshot.quotas.len(),
            "after": snapshot.quotas.len() + 1,
        }]),
        Vec::new(),
        json!({
            "subscription_id": id,
            "quota_id": next_id,
            "terms": quota,
            "expires_at": expires_at,
        }),
    ))
}

async fn preview_redeem(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let token = get_str(input, "token")?;
    let verified = crate::billing::verify_claim(&state.key, token).map_err(action_billing_error)?;
    verified.verify_time(now).map_err(action_billing_error)?;
    let product = state
        .store
        .voucher_product(verified.provider_id, verified.product_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| {
            ActionError::bad_request(format!(
                "voucher product {}/{} is not mapped to an access group",
                verified.provider_id, verified.product_id
            ))
        })?;
    let subscription_token = get_optional_string(input, "subscription_token")?
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let existing_id = match &subscription_token {
        Some(subscription_token) => Some(
            state
                .store
                .subscription_id_for_token(subscription_token)
                .await
                .map_err(store_error)?
                .ok_or_else(|| ActionError::not_found("unknown subscription token"))?,
        ),
        None => None,
    };
    let mut before_quotas = 0usize;
    let mut before_group = None;
    if let Some(id) = existing_id {
        let group = state
            .store
            .subscription_access_group(id)
            .await
            .map_err(store_error)?;
        if let Some(existing) = &group
            && existing != &product.access_group_id
        {
            return Err(ActionError::conflict(format!(
                "voucher requires access group {}, but subscription has {existing}",
                product.access_group_id
            )));
        }
        let persisted = state
            .store
            .load_subscription(id)
            .await
            .map_err(store_error)?
            .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))?;
        before_quotas = persisted.subscription.quotas().len();
        before_group = group;
    }
    let target = existing_id
        .map(|id| format!("subscription #{id}"))
        .unwrap_or_else(|| format!("a new subscription in {}", product.access_group_id));
    let summary = format!("Voucher will add a quota to {target}.");
    let mut warnings = Vec::new();
    if let Some(existing) = state
        .store
        .get_redemption(verified.provider_id, verified.order_id)
        .await
        .map_err(store_error)?
    {
        warnings.push(format!(
            "Voucher was already redeemed for subscription #{}; apply is idempotent.",
            existing.subscription_id
        ));
    }
    Ok(preview_json(
        "vouchers.redeem",
        &summary,
        &format!(
            "Access Group {} will be used and {} quota(s) will be stacked.",
            product.access_group_id,
            before_quotas + 1
        ),
        json!([
            {
                "field": "quotas",
                "before": before_quotas,
                "after": before_quotas + 1,
            },
            {
                "field": "access_group_id",
                "before": before_group,
                "after": product.access_group_id,
            },
        ]),
        warnings,
        json!({
            "provider_id": verified.provider_id,
            "product_id": verified.product_id,
            "order_id": verified.order_id,
            "access_group_id": product.access_group_id,
            "subscription_id": existing_id,
            "top_up": existing_id.is_some(),
            "quota": verified.quota,
        }),
    ))
}

async fn preview_burn(
    state: &ApiState,
    input: &Map<String, Value>,
    void: bool,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let quota_id = get_u64(input, "quota_id")?;
    let persisted = load_preview_subscription(state, id).await?;
    let quota = persisted.subscription.quota(quota_id).ok_or_else(|| {
        ActionError::not_found(format!("quota {quota_id} on user {id} does not exist"))
    })?;
    let mut warnings = Vec::new();
    if quota.burned() || quota.exhausted() {
        warnings.push("Quota is already spent; the action will be rejected.".into());
    }
    if !void && !quota.terms().burnable {
        warnings.push("Quota is not burnable; the action will be rejected.".into());
    }
    let action_id = if void {
        "subscriptions.void_quota"
    } else {
        "subscriptions.burn_quota"
    };
    Ok(preview_json(
        action_id,
        &format!("Quota #{quota_id} will be marked spent."),
        "Remaining quota or budget will be forfeited.",
        json!([
            {"field": "burned", "before": quota.burned(), "after": true},
            {"field": "remaining_bytes", "before": quota.remaining_bytes(), "after": 0},
        ]),
        warnings,
        json!({
            "subscription_id": id,
            "quota_id": quota_id,
            "remaining_bytes": quota.remaining_bytes(),
            "burnable": quota.terms().burnable,
        }),
    ))
}

async fn preview_set_devices(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let devices = u32::try_from(get_u64(input, "devices")?)
        .map_err(|_| ActionError::bad_request("devices is too large"))?;
    let persisted = load_preview_subscription(state, id).await?;
    let before = persisted.subscription.active_devices();
    let eligible = |value: u32| {
        persisted
            .subscription
            .quotas()
            .iter()
            .filter(|quota| quota.is_eligible(now, value))
            .count()
    };
    let before_eligible = eligible(before);
    let after_eligible = eligible(devices);
    let mut warnings = Vec::new();
    if after_eligible < before_eligible {
        warnings.push(format!(
            "{} quota(s) may become ineligible.",
            before_eligible - after_eligible
        ));
    }
    Ok(preview_json(
        "subscriptions.set_devices",
        &format!("Active devices will change from {before} to {devices}."),
        &format!("{after_eligible} quota(s) will be eligible with the new device count."),
        json!([
            {"field": "active_devices", "before": before, "after": devices},
            {"field": "eligible_quotas", "before": before_eligible, "after": after_eligible},
        ]),
        warnings,
        json!({"subscription_id": id, "devices": devices}),
    ))
}

async fn preview_assign(
    state: &ApiState,
    input: &Map<String, Value>,
    assign: bool,
) -> Result<Value, ActionError> {
    let node_id = get_id(input, "node_id")?;
    let subscription_id = get_u64(input, "subscription_id")?;
    let _ = load_preview_subscription(state, subscription_id).await?;
    if state
        .store
        .node_revoked(node_id)
        .await
        .map_err(store_error)?
        .is_none()
    {
        return Err(ActionError::not_found(format!(
            "node {node_id} does not exist"
        )));
    }
    let current = state
        .store
        .nodes_for(subscription_id)
        .await
        .map_err(store_error)?;
    let is_assigned = current.contains(&node_id);
    let mut warnings = Vec::new();
    if assign && is_assigned {
        warnings.push("Already assigned to this node.".into());
    }
    if !assign && !is_assigned {
        warnings.push("Not assigned to this node.".into());
    }
    let mut after: Vec<String> = current.iter().map(ToString::to_string).collect();
    if assign && !is_assigned {
        after.push(node_id.to_string());
        after.sort();
    }
    if !assign && is_assigned {
        let target = node_id.to_string();
        after.retain(|id| id != &target);
    }
    let action_id = if assign {
        "subscriptions.assign"
    } else {
        "subscriptions.unassign"
    };
    let verb = if assign {
        "be assigned to"
    } else {
        "be unassigned from"
    };
    Ok(preview_json(
        action_id,
        &format!("User #{subscription_id} will {verb} node {node_id}."),
        &format!("Current assignments: {}.", current.len()),
        json!([{
            "field": "assignments",
            "before": current.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "after": after,
        }]),
        warnings,
        json!({
            "subscription_id": subscription_id,
            "node_id": node_id.to_string(),
            "current_assignments": current.iter().map(ToString::to_string).collect::<Vec<_>>(),
        }),
    ))
}

async fn preview_set_assignments(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let subscription_id = get_u64(input, "subscription_id")?;
    let desired = get_node_ids(input)?;
    let _ = load_preview_subscription(state, subscription_id).await?;
    for node_id in &desired {
        if state
            .store
            .node_revoked(*node_id)
            .await
            .map_err(store_error)?
            .is_none()
        {
            return Err(ActionError::not_found(format!(
                "node {node_id} does not exist"
            )));
        }
    }
    let current = state
        .store
        .nodes_for(subscription_id)
        .await
        .map_err(store_error)?;
    let current_set: std::collections::BTreeSet<_> = current.iter().copied().collect();
    let desired_set: std::collections::BTreeSet<_> = desired.iter().copied().collect();
    let added: Vec<String> = desired_set
        .difference(&current_set)
        .map(ToString::to_string)
        .collect();
    let removed: Vec<String> = current_set
        .difference(&desired_set)
        .map(ToString::to_string)
        .collect();
    let mut warnings = Vec::new();
    if added.is_empty() && removed.is_empty() {
        warnings.push("The assignment set is unchanged; the job will be a no-op.".into());
    }
    Ok(preview_json(
        "subscriptions.set_assignments",
        &format!(
            "An assignment job will add {} and remove {} node(s).",
            added.len(),
            removed.len()
        ),
        &format!("Desired node set: {} node(s).", desired.len()),
        json!([{
            "field": "assignments",
            "before": current.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "after": desired.iter().map(ToString::to_string).collect::<Vec<_>>(),
        }]),
        warnings,
        json!({
            "subscription_id": subscription_id,
            "node_ids": desired.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "added": added,
            "removed": removed,
        }),
    ))
}

async fn preview_node_provision(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let node_id = get_id(input, "node_id")?;
    let current = state
        .store
        .node_revoked(node_id)
        .await
        .map_err(store_error)?;
    Ok(preview_json(
        "nodes.provision",
        &format!("Node {node_id} credentials will be rotated."),
        "The node token and certificate fingerprint will be replaced; secrets are never shown in previews.",
        json!([{
            "field": "revoked",
            "before": current.unwrap_or(true),
            "after": false,
        }]),
        Vec::new(),
        json!({"node_id": node_id.to_string(), "existing": current.is_some()}),
    ))
}

async fn preview_node_revoke(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let node_id = get_id(input, "node_id")?;
    let revoked = input
        .get("revoked")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let before = state
        .store
        .node_revoked(node_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("node {node_id} does not exist")))?;
    Ok(preview_json(
        "nodes.revoke",
        &format!(
            "Node {node_id} will be {}.",
            if revoked { "revoked" } else { "restored" }
        ),
        "A revoked node cannot establish a control session.",
        json!([{"field": "revoked", "before": before, "after": revoked}]),
        Vec::new(),
        json!({"node_id": node_id.to_string(), "revoked": revoked}),
    ))
}

async fn preview_node_sync(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let node_id = get_id(input, "node_id")?;
    if state
        .store
        .node_revoked(node_id)
        .await
        .map_err(store_error)?
        .is_none()
    {
        return Err(ActionError::not_found(format!(
            "node {node_id} does not exist"
        )));
    }
    let assignments = state
        .store
        .assignments_for(node_id)
        .await
        .map_err(store_error)?;
    Ok(preview_json(
        "nodes.sync",
        &format!(
            "Node {node_id} will receive a full replay of {} assignment(s).",
            assignments.len()
        ),
        "The master will resend Assign + Snapshot for each assignment and Unassign stale entries.",
        json!([{
            "field": "assignments",
            "before": assignments.len(),
            "after": assignments.len(),
        }]),
        Vec::new(),
        json!({"node_id": node_id.to_string(), "assignment_count": assignments.len()}),
    ))
}

async fn preview_job_replay(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let job_id = get_u64(input, "job_id")?;
    let job = state
        .store
        .get_job(job_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("job {job_id} does not exist")))?;
    let mut warnings = Vec::new();
    if job.status != "applied" && job.status != "failed" {
        warnings.push(format!(
            "Job is {}; replay will be rejected until it is applied or failed.",
            job.status
        ));
    }
    Ok(preview_json(
        "jobs.replay",
        &format!("Job #{job_id} will be reset to pending and run again."),
        &format!("Kind: {}; current status: {}.", job.kind, job.status),
        json!([
            {"field": "status", "before": job.status, "after": "pending"},
            {"field": "replay_count", "before": job.replay_count, "after": job.replay_count + 1},
        ]),
        warnings,
        json!({"job_id": job_id, "kind": job.kind, "payload": job.payload}),
    ))
}

async fn load_preview_subscription(
    state: &ApiState,
    id: u64,
) -> Result<PersistedSubscription, ActionError> {
    state
        .store
        .load_subscription(id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))
}

fn preview_json(
    action_id: &str,
    summary: &str,
    description: &str,
    changes: Value,
    warnings: Vec<String>,
    details: Value,
) -> Value {
    json!({
        "dry_run": true,
        "action_id": action_id,
        "summary": summary,
        "description": description,
        "changes": changes,
        "warnings": warnings,
        "details": details,
    })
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

fn get_string_ids(input: &Map<String, Value>, name: &str) -> Result<Vec<String>, ActionError> {
    let value = input
        .get(name)
        .ok_or_else(|| ActionError::bad_request(format!("`{name}` is required")))?;
    let array = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request(format!("`{name}` must be an array")))?;
    if array.len() > 1000 {
        return Err(ActionError::bad_request(format!(
            "`{name}` may contain at most 1000 entries"
        )));
    }
    let mut ids = std::collections::BTreeSet::new();
    for value in array {
        let text = value
            .as_str()
            .ok_or_else(|| ActionError::bad_request(format!("`{name}` must contain strings")))?
            .trim();
        if text.is_empty() || text.chars().count() > 200 {
            return Err(ActionError::bad_request(format!(
                "`{name}` entries must be 1-200 characters"
            )));
        }
        ids.insert(text.to_owned());
    }
    Ok(ids.into_iter().collect())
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

fn get_node_ids(input: &Map<String, Value>) -> Result<Vec<crate::id::Id>, ActionError> {
    let value = input
        .get("node_ids")
        .ok_or_else(|| ActionError::bad_request("`node_ids` is required"))?;
    let array = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request("`node_ids` must be an array of node ULIDs"))?;
    if array.len() > 1000 {
        return Err(ActionError::bad_request(
            "`node_ids` may contain at most 1000 nodes",
        ));
    }
    let mut ids = std::collections::BTreeSet::new();
    for value in array {
        let text = value
            .as_str()
            .ok_or_else(|| ActionError::bad_request("`node_ids` must contain strings"))?;
        let id = crate::id::parse(text).map_err(|_| {
            ActionError::bad_request(
                "`node_ids` entries must be 26-character machine-appointed ULIDs",
            )
        })?;
        ids.insert(id);
    }
    Ok(ids.into_iter().collect())
}

/// Credentials for a subscription's OpenVPN user. The panel issues the client
/// certificate when the inbound's auth mode needs one and allocates the next
/// free tunnel address.
fn openvpn_credentials(
    state: &ApiState,
    subscription_id: u64,
    settings: &Value,
    used: &[Value],
) -> Option<Value> {
    let mode = crate::panel::openvpn::AuthMode::from_settings(settings);
    if mode == crate::panel::openvpn::AuthMode::None {
        return None;
    }
    let username = format!("u{subscription_id}");
    let mut credentials = json!({ "username": username });
    if mode.needs_user_pass() {
        credentials["password"] = json!(format!("{}{}", crate::id::new(), crate::id::new()));
    }
    if mode.needs_client_cert() {
        let ca = crate::panel::openvpn::OpenVpnCa::load_or_generate(&state.certs_dir).ok()?;
        let cert = ca.issue_client(&username).ok()?;
        if let Some(object) = credentials.as_object_mut() {
            object.insert("client_cert_pem".into(), json!(cert.cert_pem));
            object.insert("client_key_pem".into(), json!(cert.key_pem));
        }
    }
    credentials["ip"] = json!(openvpn_next_ip(settings, used)?);
    Some(credentials)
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
    let current = get_str(input, "current_password")?;
    let new = get_str(input, "new_password")?;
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

fn get_str<'a>(input: &'a Map<String, Value>, name: &str) -> Result<&'a str, ActionError> {
    input
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| ActionError::bad_request(format!("`{name}` is required")))
}

fn get_optional_string(
    input: &Map<String, Value>,
    name: &str,
) -> Result<Option<String>, ActionError> {
    match input.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else if trimmed.chars().count() > 200 {
                Err(ActionError::bad_request(format!(
                    "`{name}` must be at most 200 characters"
                )))
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        Some(_) => Err(ActionError::bad_request(format!(
            "`{name}` must be a string"
        ))),
    }
}

fn get_id(input: &Map<String, Value>, name: &str) -> Result<crate::id::Id, ActionError> {
    let value = input
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| ActionError::bad_request(format!("`{name}` is required")))?;
    crate::id::parse(value).map_err(|_| {
        ActionError::bad_request(format!(
            "`{name}` must be a 26-character machine-appointed ULID"
        ))
    })
}

fn get_u64(input: &Map<String, Value>, name: &str) -> Result<u64, ActionError> {
    let value = input.get(name).and_then(Value::as_u64).ok_or_else(|| {
        ActionError::bad_request(format!("`{name}` must be a non-negative integer"))
    })?;
    Ok(value)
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
        StoreError::VoucherAccessGroupMismatch { expected, actual } => {
            ActionError::conflict(format!(
                "voucher requires access group {expected}, but subscription has {}",
                actual.as_deref().unwrap_or("none")
            ))
        }
        StoreError::Billing(error) => billing_action_error(error),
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
