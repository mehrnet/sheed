//! Atomic subscription batch actions.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use sheed_api::{ActionSpec, Confirm, DangerLevel, Field, FieldKind, Principal};
use sheed_store::{BatchPackageEntry, NewSubscriptionInput};

use super::{
    ActionError, ApiState, get_str, multi_sub_id, openvpn_credentials, store_error,
    subscription_ids,
};

pub(super) fn specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "subscriptions.batch_create",
            "Batch create users",
            "Create up to 1000 users atomically from a JSON array. Each item accepts `name` and `balance_centi`.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                Field::new("users", "Users (JSON)", FieldKind::Json)
                    .required()
                    .description(
                        "JSON array, for example [{\"name\":\"alice\",\"balance_centi\":0},{\"name\":\"bob\"}]. Maximum 1000 users per request.",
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
            "Permanently delete selected users and every package, assignment, credential, route, notification, and page override that depends on them.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![multi_sub_id()],
        )
        .danger(DangerLevel::Danger)
        .confirm(
            Confirm::new(
                "Delete these users?",
                "Packages, assignments, inbound credentials, routes, and page overrides are removed permanently. This cannot be undone.",
            )
            .confirm_label("Delete users")
            .danger(DangerLevel::Danger),
        )
        .result("Deleted user ids."),
        ActionSpec::new(
            "subscriptions.batch_add_package",
            "Batch add package",
            "Issue the same user template to selected users atomically, including quota, package access, routes, generated credentials, and automatic assignment to the nodes that serve its inbounds.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                multi_sub_id(),
                Field::new("template_id", "User template", FieldKind::String)
                    .required()
                    .description("Template issued to every selected user."),
            ],
        )
        .danger(DangerLevel::Warning)
        .confirm(
            Confirm::new(
                "Add this package to the selected users?",
                "Every selected user receives the template's access and quota in one transaction.",
            )
            .confirm_label("Add package"),
        )
        .result("Issued packages and subscription URLs."),
        ActionSpec::new(
            "subscriptions.batch_revoke_package",
            "Batch revoke package",
            "Revoke the package issued from one user template for selected users atomically and remove credentials no other package needs.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                multi_sub_id(),
                Field::new("template_id", "User template", FieldKind::String)
                    .required()
                    .description("Package issued from this template is revoked on every selected user."),
            ],
        )
        .danger(DangerLevel::Warning)
        .confirm(
            Confirm::new(
                "Revoke this package from the selected users?",
                "Matching packages are revoked and credentials no other package needs are removed.",
            )
            .confirm_label("Revoke package"),
        )
        .result("Revoked packages."),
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
                "balance_centi": item.balance_centi,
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

pub(super) async fn add_package(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let ids = subscription_ids(input)?;
    let template_id = get_str(input, "template_id")?.to_owned();
    let template = state
        .store
        .list_user_templates()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|template| template.template_id == template_id)
        .ok_or_else(|| ActionError::not_found("user template not found"))?;
    if !template.enabled {
        return Err(ActionError::bad_request("user template is disabled"));
    }

    let inbounds = state.store.list_inbounds().await.map_err(store_error)?;
    let mut by_id = BTreeMap::new();
    for inbound_id in &template.inbound_ids {
        let inbound = inbounds
            .iter()
            .find(|inbound| &inbound.id == inbound_id)
            .ok_or_else(|| ActionError::not_found(format!("inbound {inbound_id} not found")))?;
        by_id.insert(inbound_id.clone(), inbound);
    }

    let mut used = BTreeMap::new();
    let mut existing = BTreeMap::new();
    for inbound_id in &template.inbound_ids {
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
        for inbound_id in &template.inbound_ids {
            if existing
                .get(inbound_id)
                .is_some_and(|set| set.contains(subscription_id))
            {
                continue;
            }
            let Some(inbound) = by_id.get(inbound_id) else {
                continue;
            };
            let used = used
                .get_mut(inbound_id)
                .expect("inbound credential list was initialized");
            let generated = if inbound.protocol == "openvpn" {
                openvpn_credentials(state, *subscription_id, &inbound.settings, used)
            } else {
                crate::provision::generate(
                    &inbound.protocol,
                    &inbound.settings,
                    used,
                    private_keys.get(subscription_id).map(String::as_str),
                )
            };
            if let Some(credentials_value) = generated {
                if let Some(private) = credentials_value.get("private_key").and_then(Value::as_str)
                {
                    private_keys.insert(*subscription_id, private.to_owned());
                }
                used.push(credentials_value.clone());
                credentials.push((inbound_id.clone(), credentials_value));
            }
        }
        entries.push(BatchPackageEntry {
            subscription_id: *subscription_id,
            token: format!("{}{}", sheed_id::new(), sheed_id::new()),
            credentials,
        });
    }

    let results = state
        .store
        .batch_add_packages(&template_id, &entries, now)
        .await
        .map_err(store_error)?;
    let packages = results
        .iter()
        .map(|result| {
            json!({
                "subscription_id": result.subscription_id,
                "package_id": result.package_id,
                "quota_id": result.quota_id,
                "control_version": result.control_version,
                "inbound_ids": result.inbound_ids,
                "outbound_ids": result.outbound_ids,
                "subscription_url": format!(
                    "{}/sub/{}/{}",
                    state.public_url, result.package_id, result.token
                ),
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "applied": results.len(),
        "template_id": template_id,
        "subscription_ids": ids,
        "packages": packages,
    }))
}

pub(super) async fn revoke_package(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let ids = subscription_ids(input)?;
    let template_id = get_str(input, "template_id")?.to_owned();
    let exists = state
        .store
        .list_user_templates()
        .await
        .map_err(store_error)?
        .iter()
        .any(|template| template.template_id == template_id);
    if !exists {
        return Err(ActionError::not_found("user template not found"));
    }
    let revoked = state
        .store
        .batch_revoke_packages_for_template(&ids, &template_id, now)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "revoked": revoked.len(),
        "template_id": template_id,
        "subscription_ids": ids,
        "packages": revoked
            .iter()
            .map(|package| json!({
                "package_id": package.package_id,
                "subscription_id": package.subscription_id,
            }))
            .collect::<Vec<_>>(),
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
            if key != "name" && key != "balance_centi" {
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
        let balance_centi = match object.get("balance_centi") {
            None | Some(Value::Null) => 0,
            Some(value) => value.as_u64().ok_or_else(|| {
                ActionError::bad_request(format!(
                    "user {number} `balance_centi` must be a non-negative integer"
                ))
            })?,
        };
        users.push(NewSubscriptionInput {
            name,
            balance_centi,
        });
    }
    Ok(users)
}
