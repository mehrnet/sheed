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
        _ if action_id.starts_with("subscriptions.") => {
            &[TargetField::SubscriptionId, TargetField::Subscriptions]
        }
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
    matches!(
        action_id,
        "access_groups.import"
            | "access_groups.set_access"
            | "access_groups.delete"
            | "provisioning_templates.import"
            | "provisioning_templates.delete"
    )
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
            "subscriptions.set_devices",
            "subscriptions.batch_set_devices",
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
