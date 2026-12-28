//! Atomic subscription batch actions.

use crate::api::{ActionSpec, Confirm, DangerLevel, Field, FieldKind, Principal};
use crate::billing::BillingMode;
use crate::store::{BatchTemplateEntry, NewSubscriptionInput};
use serde_json::{Map, Value, json};

use super::{
    ActionError, ActionInput, ApiState, generate_group_credentials, multi_sub_id, store_error,
    subscription_ids, subscription_url,
};

pub(super) fn specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "subscriptions.batch_create",
            "Batch create users",
            "Create up to 1000 users atomically from a JSON array. Each item accepts optional `name` and `billing_mode` (`stacked` default or `fixed`).",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                Field::new("users", "Users (JSON)", FieldKind::Json)
                    .required()
                    .description(
                        "JSON array of objects with optional `name` and `billing_mode` (`stacked` or `fixed`), for example [{\"name\":\"alice\"},{\"name\":\"bob\",\"billing_mode\":\"fixed\"}]. Maximum 1000 users per request.",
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
                "billing_mode": item.billing_mode.as_str(),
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
    let mut snapshot = state.store.read_snapshot().await.map_err(store_error)?;
    let template = snapshot
        .provisioning_template(&template_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("provisioning template not found"))?;
    if !template.enabled {
        return Err(ActionError::bad_request(
            "provisioning template is disabled",
        ));
    }
    match snapshot
        .access_group_enabled(&template.access_group_id)
        .await
        .map_err(store_error)?
    {
        None => return Err(ActionError::not_found("access group not found")),
        Some(false) => return Err(ActionError::bad_request("access group is disabled")),
        Some(true) => {}
    }
    snapshot.finish().await.map_err(store_error)?;
    let entries = ids
        .iter()
        .map(|subscription_id| BatchTemplateEntry {
            subscription_id: *subscription_id,
            token: format!("{}{}", crate::id::new(), crate::id::new()),
            credentials: Vec::new(),
        })
        .collect::<Vec<_>>();
    let generator = |subscription_id: u64,
                     protocol: &str,
                     settings: &Value,
                     used: &[Value],
                     existing_private: Option<&str>| {
        generate_group_credentials(
            state,
            subscription_id,
            protocol,
            settings,
            used,
            existing_private,
        )
    };
    let results = state
        .store
        .batch_apply_provisioning_template_with_generator(
            &template_id,
            &entries,
            now,
            Some(&generator),
        )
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
            if !matches!(key.as_str(), "name" | "billing_mode") {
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
        let billing_mode = match object.get("billing_mode") {
            None | Some(Value::Null) => BillingMode::Stacked,
            Some(Value::String(value)) => BillingMode::parse(value)
                .map_err(|reason| ActionError::bad_request(format!("user {number} {reason}")))?,
            Some(_) => {
                return Err(ActionError::bad_request(format!(
                    "user {number} `billing_mode` must be a string"
                )));
            }
        };
        users.push(NewSubscriptionInput { name, billing_mode });
    }
    Ok(users)
}
