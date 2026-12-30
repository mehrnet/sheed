//! Central action authorization policy.
//!
//! Capability checks, subscription data-range checks, and target extraction live
//! here so a new action cannot silently bypass own-data filtering. Handlers may
//! still reject malformed input, but they must never be the only place that
//! decides whether a principal may touch a subscription row.

use crate::api::{ActionSpec, Principal};
use serde_json::{Map, Value};

use crate::panel::actions::{ActionError, known_ownable_permission_scope, store_error};
use crate::panel::api::ApiState;

/// Fields that anchor an action to subscription data. Contract tests use this
/// list to prove that every subscription action has a target the policy knows.
pub const SUBSCRIPTION_TARGET_FIELDS: &[&str] = &["subscription_id", "subscriptions", "user_id"];

/// Explicit authorization classification for every manifest action.
///
/// New actions must be added to one of the lists below. The authorization
/// matrix test fails when an action is missing from policy classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionClass {
    /// Actions allowed with no permission scope (account/notifications).
    SelfService,
    /// Shared configuration mutations that require all-data subscription scope.
    SharedConfig,
    /// Actions targeting subscription rows and subject to own-data scoping.
    Subscription,
    /// Other authenticated actions governed by their manifest permissions.
    Global,
}

const SELF_SERVICE_ACTIONS: &[&str] = &[
    "account.password.change",
    "account.settings.get",
    "notifications.ack",
    "notifications.list",
    "notifications.read",
    "notifications.read_all",
];

const SHARED_CONFIG_MUTATIONS: &[&str] = &[
    "access_groups.delete",
    "access_groups.import",
    "access_groups.set_access",
    "provisioning_templates.delete",
    "provisioning_templates.import",
];

const SUBSCRIPTION_ACTIONS: &[&str] = &[
    "subscriptions.access",
    "subscriptions.activate_quota",
    "subscriptions.apply_template",
    "subscriptions.assign",
    "subscriptions.batch_activate_quota",
    "subscriptions.batch_apply_template",
    "subscriptions.batch_assign",
    "subscriptions.batch_create",
    "subscriptions.batch_delete",
    "subscriptions.batch_unassign",
    "subscriptions.burn_quota",
    "subscriptions.channels",
    "subscriptions.clear_route",
    "subscriptions.create",
    "subscriptions.create_empty",
    "subscriptions.get",
    "subscriptions.list",
    "subscriptions.rotate_token",
    "subscriptions.set_access_group",
    "subscriptions.set_assignments",
    "subscriptions.set_billing_mode",
    "subscriptions.set_route",
    "subscriptions.set_user",
    "subscriptions.unassign",
    "subscriptions.update_quota",
    "subscriptions.void_quota",
];

const GLOBAL_ACTIONS: &[&str] = &[
    "access_groups.get",
    "access_groups.list",
    "account.mfa.disable",
    "account.mfa.enable",
    "account.mfa.enroll",
    "alerts.ack",
    "alerts.list",
    "api_keys.create",
    "api_keys.delete",
    "api_keys.list",
    "api_keys.update",
    "inbounds.assign",
    "inbounds.delete",
    "inbounds.get",
    "inbounds.import",
    "inbounds.list",
    "inbounds.set_enabled",
    "jobs.get",
    "jobs.list",
    "jobs.replay",
    "journal.archive",
    "journal.checkpoint",
    "journal.checkpoints",
    "journal.export",
    "journal.get",
    "journal.list",
    "journal.prune",
    "journal.verify",
    "nodes.drain",
    "nodes.enroll",
    "nodes.list",
    "nodes.provision",
    "nodes.revoke",
    "nodes.set_address",
    "nodes.set_location",
    "nodes.sync",
    "nodes.update",
    "notifications.hook.create",
    "notifications.hook.delete",
    "notifications.hooks",
    "notifications.send",
    "outbounds.assign",
    "outbounds.delete",
    "outbounds.get",
    "outbounds.import",
    "outbounds.list",
    "outbounds.set_enabled",
    "panel.admins.create",
    "panel.admins.delete",
    "panel.admins.list",
    "panel.admins.password.reset",
    "panel.admins.update",
    "panel.update.check",
    "panel.update.set_mirror",
    "panel.update.start",
    "provisioning_templates.get",
    "provisioning_templates.list",
    "routing.graph",
    "server.status",
    "subscription.overrides.delete",
    "subscription.overrides.get",
    "subscription.overrides.update",
    "subscription.settings.get",
    "subscription.settings.update",
    "subscription.templates.create",
    "subscription.templates.delete",
    "subscription.templates.preview",
    "subscription.templates.update",
    "system.backup",
    "vouchers.products.delete",
    "vouchers.products.list",
    "vouchers.redemptions.list",
    "vouchers.products.set",
    "vouchers.redeem",
];

pub fn classify_action(action_id: &str) -> Option<ActionClass> {
    if SELF_SERVICE_ACTIONS.contains(&action_id) {
        Some(ActionClass::SelfService)
    } else if SHARED_CONFIG_MUTATIONS.contains(&action_id) {
        Some(ActionClass::SharedConfig)
    } else if SUBSCRIPTION_ACTIONS.contains(&action_id) {
        Some(ActionClass::Subscription)
    } else if GLOBAL_ACTIONS.contains(&action_id) {
        Some(ActionClass::Global)
    } else {
        None
    }
}

/// Explicit metadata for every non-action HTTP route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAuth {
    Public,
    PublicToken,
    /// Public voucher redemption with an optional subscription bearer token.
    PublicVoucher,
    Bearer,
    /// Any authenticated bearer principal may call the route; capability checks
    /// apply to the issued artifact (for example a live-metrics ticket).
    BearerAny,
    /// Bearer principal must hold at least one of the listed permissions.
    BearerAnyPermission(&'static [&'static str]),
    /// One-time event ticket issued by `/api/v1/events/ticket`.
    Ticket,
    /// Event ticket that must carry the live-metrics capability.
    LiveMetricsTicket,
    /// Public endpoint optionally protected by `SHEED_METRICS_TOKEN`.
    Metrics,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpRoutePolicy {
    pub method: &'static str,
    pub path: &'static str,
    pub auth: RouteAuth,
}

pub const LIVE_METRICS_PERMISSIONS: &[&str] = &["nodes.read", "system.read"];

pub const HTTP_ROUTES: &[HttpRoutePolicy] = &[
    HttpRoutePolicy {
        method: "GET",
        path: "/healthz",
        auth: RouteAuth::Public,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/readyz",
        auth: RouteAuth::Public,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/metrics",
        auth: RouteAuth::Metrics,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/docs",
        auth: RouteAuth::Public,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/api/v1/docs",
        auth: RouteAuth::Public,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/api/v1/setup",
        auth: RouteAuth::Public,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/api/v1/auth/login",
        auth: RouteAuth::Public,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/api/v1/me",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/api/v1/manifest",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/api/v1/actions/{id}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/api/v1/actions/{id}/preview",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/api/v1/events/ticket",
        auth: RouteAuth::BearerAny,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/api/v1/events",
        auth: RouteAuth::Ticket,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/api/v1/events/poll",
        auth: RouteAuth::Ticket,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/api/v1/live/metrics",
        auth: RouteAuth::BearerAnyPermission(LIVE_METRICS_PERMISSIONS),
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/api/v1/live/metrics/ws",
        auth: RouteAuth::LiveMetricsTicket,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/sub/{token}",
        auth: RouteAuth::PublicToken,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/api/v1/vouchers/redeem",
        auth: RouteAuth::PublicVoucher,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/admin/token",
        auth: RouteAuth::Public,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/openapi.json",
        auth: RouteAuth::Public,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/admin",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/admins",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/admins/simple",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/admin-roles",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/admin-roles/simple",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/admin-role/{role_id}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/system",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/system/users",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/system/resources",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/inbounds",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/inbounds/details",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/groups",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/groups/simple",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/group/{group_id}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/user",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/user/{username}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "PUT",
        path: "/pg/api/user/{username}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "DELETE",
        path: "/pg/api/user/{username}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/user/by-username/{username}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "PUT",
        path: "/pg/api/user/by-username/{username}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "DELETE",
        path: "/pg/api/user/by-username/{username}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/user/by-id/{user_id}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "PUT",
        path: "/pg/api/user/by-id/{user_id}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "DELETE",
        path: "/pg/api/user/by-id/{user_id}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "PUT",
        path: "/pg/api/user/{username}/disabled",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "PUT",
        path: "/pg/api/user/by-username/{username}/disabled",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "PUT",
        path: "/pg/api/user/by-id/{user_id}/disabled",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/user/{username}/reset",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/user/by-username/{username}/reset",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/user/by-id/{user_id}/reset",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/user/{username}/revoke_sub",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/user/by-username/{username}/revoke_sub",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/user/by-id/{user_id}/revoke_sub",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/user/{username}/active_next",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/user/by-username/{username}/active_next",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/user/by-id/{user_id}/active_next",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "PUT",
        path: "/pg/api/user/{username}/set_owner",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "PUT",
        path: "/pg/api/user/by-username/{username}/set_owner",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "PUT",
        path: "/pg/api/user/by-id/{user_id}/set_owner",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/user/{username}/usage",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/user/by-username/{username}/usage",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/user/by-id/{user_id}/usage",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/user/{username}/sub_update",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/user/by-username/{username}/sub_update",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/user/by-id/{user_id}/sub_update",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/user/{user_id}/subscription/{client_type}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/user/{user_id}/hwids",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/user/{user_id}/hwids/reset",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/users",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/users/simple",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/users/reset",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/users/usage",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/pg/api/users/expired",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "DELETE",
        path: "/pg/api/users/expired",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/users/bulk/delete",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/users/bulk/reset",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/users/bulk/disable",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/users/bulk/enable",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/pg/api/users/bulk/revoke_sub",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "PUT",
        path: "/pg/api/users/bulk/set_owner",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/mb/api/admin/token",
        auth: RouteAuth::Public,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/mb/api/admin",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/mb/api/system",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/mb/api/inbounds",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/mb/api/core",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/mb/api/user",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/mb/api/user/{username}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "PUT",
        path: "/mb/api/user/{username}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "DELETE",
        path: "/mb/api/user/{username}",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/mb/api/user/{username}/reset",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/mb/api/user/{username}/revoke_sub",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/mb/api/user/{username}/active-next",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "PUT",
        path: "/mb/api/user/{username}/set-owner",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/mb/api/user/{username}/usage",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/mb/api/users",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "POST",
        path: "/mb/api/users/reset",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/mb/api/users/usage",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "GET",
        path: "/mb/api/users/expired",
        auth: RouteAuth::Bearer,
    },
    HttpRoutePolicy {
        method: "DELETE",
        path: "/mb/api/users/expired",
        auth: RouteAuth::Bearer,
    },
];

pub fn route_policy(method: &str, path: &str) -> Option<&'static HttpRoutePolicy> {
    HTTP_ROUTES
        .iter()
        .find(|route| route.method == method && route.path == path)
}

impl RouteAuth {
    /// Whether an authenticated principal satisfies the route's capability
    /// check. Authentication itself is handled by the route extractor.
    pub fn allows_principal(self, principal: &Principal) -> bool {
        match self {
            Self::BearerAnyPermission(permissions) => permissions
                .iter()
                .any(|permission| principal.can(permission)),
            _ => true,
        }
    }
}

/// Live fleet metrics require infra or system read permission.
pub fn can_view_live_metrics(principal: &Principal) -> bool {
    route_policy("GET", "/api/v1/live/metrics")
        .is_some_and(|route| route.auth.allows_principal(principal))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetField {
    SubscriptionId,
    Subscriptions,
    UserId,
}

impl TargetField {
    fn name(self) -> &'static str {
        match self {
            Self::SubscriptionId => "subscription_id",
            Self::Subscriptions => "subscriptions",
            Self::UserId => "user_id",
        }
    }
}

fn target_fields(action_id: &str) -> &'static [TargetField] {
    match action_id {
        // The list handler filters rows by manager, and create assigns the
        // creating principal as manager before returning.
        "subscriptions.list" | "subscriptions.create" | "subscriptions.batch_create" => &[],
        // `subscription_id` is the id being created; only the optional parent
        // user is an existing row that must be owned.
        "subscriptions.create_empty" => &[TargetField::UserId],
        // Moving a channel touches both the subscription and the destination
        // public user, so both must belong to the caller.
        "subscriptions.set_user" => &[TargetField::SubscriptionId, TargetField::UserId],
        "subscriptions.access"
        | "subscriptions.activate_quota"
        | "subscriptions.apply_template"
        | "subscriptions.assign"
        | "subscriptions.batch_activate_quota"
        | "subscriptions.batch_apply_template"
        | "subscriptions.batch_assign"
        | "subscriptions.batch_delete"
        | "subscriptions.batch_unassign"
        | "subscriptions.burn_quota"
        | "subscriptions.channels"
        | "subscriptions.clear_route"
        | "subscriptions.get"
        | "subscriptions.rotate_token"
        | "subscriptions.set_access_group"
        | "subscriptions.set_assignments"
        | "subscriptions.set_billing_mode"
        | "subscriptions.set_route"
        | "subscriptions.unassign"
        | "subscriptions.update_quota"
        | "subscriptions.void_quota" => &[TargetField::SubscriptionId, TargetField::Subscriptions],
        _ => &[],
    }
}

/// Recognized target fields for an action. Exposed for authorization contract
/// tests; runtime extraction uses the same table.
pub fn target_field_names(action_id: &str) -> Vec<&'static str> {
    target_fields(action_id)
        .iter()
        .map(|field| field.name())
        .collect()
}

pub fn can(spec: &ActionSpec, principal: &Principal) -> bool {
    spec.can(principal)
}

/// Authorize one action invocation: capability first, then data range.
pub async fn authorize(
    state: &ApiState,
    principal: &Principal,
    spec: &ActionSpec,
    input: &Map<String, Value>,
) -> Result<(), ActionError> {
    if !can(spec, principal) {
        return Err(ActionError::denied_forbidden(format!(
            "permission denied for `{}`",
            spec.id
        )));
    }
    authorize_data_scope(state, principal, spec, input).await
}

/// Shared global configuration uses subscription scopes for capability checks,
/// but own-data subscription admins must not be able to mutate it.
fn requires_all_data(action_id: &str) -> bool {
    matches!(classify_action(action_id), Some(ActionClass::SharedConfig))
}

/// Enforce own-vs-all ranges for actions that target existing subscription data.
///
/// All-data access bypasses the per-row check. Own-data access only matches rows
/// whose `managed_by` is the principal. An unowned row is owner-only: own-scoped
/// admins cannot see or mutate it.
pub async fn authorize_data_scope(
    state: &ApiState,
    principal: &Principal,
    spec: &ActionSpec,
    input: &Map<String, Value>,
) -> Result<(), ActionError> {
    let ownable = spec
        .permissions
        .iter()
        .filter(|permission| known_ownable_permission_scope(permission))
        .map(String::as_str)
        .collect::<Vec<_>>();
    if ownable.is_empty() {
        return Ok(());
    }
    if ownable
        .iter()
        .any(|permission| principal.can_all(permission))
    {
        return Ok(());
    }
    if requires_all_data(&spec.id) {
        return Err(ActionError::denied_forbidden(format!(
            "permission denied for `{}`",
            spec.id
        )));
    }
    if !ownable
        .iter()
        .all(|permission| principal.can_own(permission))
    {
        return Err(ActionError::denied_forbidden(format!(
            "permission denied for `{}`",
            spec.id
        )));
    }
    let fields = target_fields(&spec.id);
    if fields.is_empty() {
        return Ok(());
    }

    let mut targets = Vec::new();
    for field in fields {
        match field {
            TargetField::SubscriptionId => {
                if let Some(id) = input.get("subscription_id").and_then(Value::as_u64) {
                    targets.push(id);
                }
            }
            TargetField::Subscriptions => {
                if let Some(values) = input.get("subscriptions").and_then(Value::as_array) {
                    for value in values {
                        let id = value.as_u64().ok_or_else(|| {
                            ActionError::bad_request("subscription ids must be integers")
                        })?;
                        targets.push(id);
                    }
                }
            }
            TargetField::UserId => {
                if let Some(id) = input.get("user_id").and_then(Value::as_u64) {
                    targets.push(id);
                }
            }
        }
    }
    targets.sort_unstable();
    targets.dedup();
    for id in targets {
        let manager = state
            .store
            .subscription_manager(id)
            .await
            .map_err(store_error)?
            .ok_or_else(|| ActionError::denied_not_found(format!("user {id} does not exist")))?;
        if manager != Some(principal.user_id) {
            return Err(ActionError::denied_not_found(format!(
                "user {id} does not exist"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_subscription_action_has_a_known_target() {
        for action in ["subscriptions.list", "subscriptions.create"] {
            assert!(target_field_names(action).is_empty());
        }
        assert_eq!(
            target_field_names("subscriptions.create_empty"),
            vec!["user_id"]
        );
        assert_eq!(
            target_field_names("subscriptions.set_user"),
            vec!["subscription_id", "user_id"]
        );
        for action in [
            "subscriptions.get",
            "subscriptions.apply_template",
            "subscriptions.rotate_token",
            "subscriptions.set_access_group",
        ] {
            assert!(
                target_field_names(action)
                    .iter()
                    .all(|field| SUBSCRIPTION_TARGET_FIELDS.contains(field)),
                "{action}"
            );
        }
    }
}
