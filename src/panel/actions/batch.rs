//! Atomic subscription batch actions.

use std::collections::BTreeMap;

use crate::api::{ActionSpec, Confirm, DangerLevel, Field, FieldKind, Principal};
use crate::store::{BatchTemplateEntry, NewSubscriptionInput};
use serde_json::{Map, Value, json};

use super::{
    ActionError, ActionInput, ApiState, multi_sub_id, openvpn_credentials, store_error,
    subscription_ids, subscription_url,
};

pub(super) fn specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "subscriptions.batch_create",
            "Batch create users",
            "Create up to 1000 users atomically from a JSON array. Each item accepts `name`.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                Field::new("users", "Users (JSON)", FieldKind::Json)
                    .required()
                    .description(
                        "JSON array, for example [{\"name\":\"alice\"},{\"name\":\"bob\"}]. Maximum 1000 users per request.",
                    ),
            ],
        )
        .danger(DangerLevel::Warning)
        .confirm(
            Confirm::new(
                "Create these users?",
                "Every user is inserted in one transaction. If any item is invalid, nothing is created.",
            )
            .confirm_label("Create users"),
        )
        .result("Created user ids and names."),
        ActionSpec::new(
            "subscriptions.batch_delete",
            "Batch delete users",
            "Permanently delete selected users and every assignment, credential, route, notification, and page override that depends on them.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![multi_sub_id()],
        )
        .danger(DangerLevel::Danger)
        .confirm(
            Confirm::new(
                "Delete these users?",
                "Assignments, inbound credentials, routes, and page overrides are removed permanently. This cannot be undone.",
            )
            .confirm_label("Delete users")
            .danger(DangerLevel::Danger),
        )
        .result("Deleted user ids."),
        ActionSpec::new(
            "subscriptions.batch_apply_template",
            "Batch apply template",
            "Apply one provisioning template to selected users atomically, including Access Group, default quota, routes, generated credentials, and automatic assignment to the nodes that serve its inbounds.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                multi_sub_id(),
                Field::new("template_id", "Provisioning template", FieldKind::String)
                    .required()
                    .description("Template applied to every selected user."),
            ],
        )
        .danger(DangerLevel::Warning)
        .confirm(
            Confirm::new(
                "Apply this template to the selected users?",
                "Every selected user receives the template's Access Group and quota in one transaction.",
            )
            .confirm_label("Apply template"),
        )
        .result("Updated subscriptions and URLs."),
    ]
}

pub(super) async fn create(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let users = parse_users(input)?;
    let created = state
        .store
        .batch_create_subscriptions(principal.user_id, &users, now)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "created": created.len(),
        "subscriptions": created
            .iter()
            .map(|item| json!({
                "subscription_id": item.subscription_id,
                "name": item.name,
            }))
            .collect::<Vec<_>>(),
    }))
}

pub(super) async fn delete(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let ids = subscription_ids(input)?;
    let deleted = state
        .store
        .batch_delete_subscriptions(&ids, now)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "deleted": deleted.len(),
        "subscription_ids": deleted,
    }))
}

pub(super) async fn apply_template(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let ids = subscription_ids(input)?;
    let template_id = input.get_str("template_id")?.to_owned();
    crate::id::validate_storage_ident(&template_id)
        .map_err(|reason| ActionError::bad_request(format!("invalid template_id: {reason}")))?;
    let template = state
        .store
        .list_provisioning_templates()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|template| template.template_id == template_id)
        .ok_or_else(|| ActionError::not_found("provisioning template not found"))?;
    if !template.enabled {
        return Err(ActionError::bad_request(
            "provisioning template is disabled",
        ));
    }
    let group = state
        .store
        .list_access_groups()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|group| group.access_group_id == template.access_group_id)
        .ok_or_else(|| ActionError::not_found("access group not found"))?;
    if !group.enabled {
        return Err(ActionError::bad_request("access group is disabled"));
    }
    let inbound_ids = group.inbound_ids;

    let inbounds = state.store.list_inbounds().await.map_err(store_error)?;
    let mut by_id = BTreeMap::new();
    for inbound_id in &inbound_ids {
        let inbound = inbounds
            .iter()
            .find(|inbound| &inbound.id == inbound_id)
            .ok_or_else(|| ActionError::not_found(format!("inbound {inbound_id} not found")))?;
        by_id.insert(inbound_id.clone(), inbound);
    }

    let mut used = BTreeMap::new();
    let mut existing = BTreeMap::new();
    for inbound_id in &inbound_ids {
        used.insert(
            inbound_id.clone(),
            state
                .store
                .inbound_user_credentials(inbound_id)
                .await
                .map_err(store_error)?,
        );
        existing.insert(
            inbound_id.clone(),
            state
                .store
                .inbound_user_subscription_ids(inbound_id)
                .await
                .map_err(store_error)?,
        );
    }
    let mut private_keys = state
        .store
        .subscription_wireguard_privates(&ids)
        .await
        .map_err(store_error)?;

    let mut entries = Vec::with_capacity(ids.len());
    for subscription_id in &ids {
        let mut credentials = Vec::new();
        for inbound_id in &inbound_ids {
            if existing
                .get(inbound_id)
                .is_some_and(|set| set.contains(subscription_id))
            {
                continue;
            }
            let Some(inbound) = by_id.get(inbound_id) else {
                continue;
            };
            let Some(used) = used.get_mut(inbound_id) else {
                continue;
            };
            let generated = if inbound.protocol == "openvpn" {
                openvpn_credentials(state, *subscription_id, &inbound.settings, used)
            } else {
                crate::panel::provision::generate_outcome(
                    &inbound.protocol,
                    &inbound.settings,
                    used,
                    private_keys.get(subscription_id).map(String::as_str),
                )
            };
            match generated {
                crate::store::CredentialOutcome::Generated(credentials_value) => {
                    if let Some(private) =
                        credentials_value.get("private_key").and_then(Value::as_str)
                    {
                        private_keys.insert(*subscription_id, private.to_owned());
                    }
                    used.push(credentials_value.clone());
                    credentials.push((inbound_id.clone(), credentials_value));
                }
                crate::store::CredentialOutcome::NotNeeded => {}
                crate::store::CredentialOutcome::Failed(reason) => {
                    return Err(ActionError::conflict(format!(
                        "provisioning failed: {reason}"
                    )));
                }
            }
        }
        entries.push(BatchTemplateEntry {
            subscription_id: *subscription_id,
            token: format!("{}{}", crate::id::new(), crate::id::new()),
            credentials,
        });
    }

    let results = state
        .store
        .batch_apply_provisioning_template(&template_id, &entries, now)
        .await
        .map_err(store_error)?;
    let subscriptions = results
        .iter()
        .map(|result| {
            json!({
                "subscription_id": result.subscription_id,
                "access_group_id": result.access_group_id,
                "quota_id": result.quota_id,
                "control_version": result.control_version,
                "inbound_ids": result.inbound_ids,
                "outbound_ids": result.outbound_ids,
                "subscription_url": subscription_url(state, &result.token),
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "applied": results.len(),
        "template_id": template_id,
        "subscription_ids": ids,
        "subscriptions": subscriptions,
    }))
}

fn parse_users(input: &Map<String, Value>) -> Result<Vec<NewSubscriptionInput>, ActionError> {
    let value = input
        .get("users")
        .ok_or_else(|| ActionError::bad_request("`users` is required"))?;
    let array = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request("`users` must be an array"))?;
    if array.is_empty() {
        return Err(ActionError::bad_request("add at least one user"));
    }
    if array.len() > 1000 {
        return Err(ActionError::bad_request("at most 1000 users per batch"));
    }
    let mut users = Vec::with_capacity(array.len());
    for (index, item) in array.iter().enumerate() {
        let number = index + 1;
        let object = item
            .as_object()
            .ok_or_else(|| ActionError::bad_request(format!("user {number} must be an object")))?;
        for key in object.keys() {
            if key != "name" {
                return Err(ActionError::bad_request(format!(
                    "user {number} has unknown field `{key}`"
                )));
            }
        }
        let name = match object.get("name") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => {
                let value = value.trim();
                (!value.is_empty()).then(|| value.to_owned())
            }
            Some(_) => {
                return Err(ActionError::bad_request(format!(
                    "user {number} `name` must be a string"
                )));
            }
        };
        users.push(NewSubscriptionInput { name });
    }
    Ok(users)
}
