//! Access group action specs and handlers.

use super::*;

pub(super) fn access_groups_specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "access_groups.list",
            "List access groups",
            "List reusable access definitions of inbounds and outbounds.",
            "access_groups",
            vec!["subscriptions.read".into()],
            vec![],
        )
        .safe()
        .audit_read()
        .result("Access group summaries."),
        ActionSpec::new(
            "access_groups.get",
            "Access group details",
            "Read one access group with its allowed inbounds and outbounds.",
            "access_groups",
            vec!["subscriptions.read".into()],
            vec![Field::new("access_group_id", "Access group ID", FieldKind::String).required()],
        )
        .safe()
        .audit_read()
        .result("Access group definition and access sets."),
        ActionSpec::new(
            "access_groups.import",
            "Import access group",
            "Create or fully replace an access group and its access sets.",
            "access_groups",
            vec!["subscriptions.write".into()],
            vec![
                Field::new("access_group_id", "Access group ID", FieldKind::String).advanced(),
                Field::new("name", "Name", FieldKind::String).required(),
                Field::new("description", "Description", FieldKind::Text),
                Field::new("inbound_ids", "Inbounds (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of inbound IDs."),
                Field::new("outbound_ids", "Outbounds (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of outbound IDs."),
                Field::new("enabled", "Enabled", FieldKind::Boolean).default_value(true),
            ],
        )
        .confirm(
            Confirm::new(
                "Import this access group?",
                "The access group name, description, and access sets are replaced.",
            )
            .confirm_label("Import")
            .danger(DangerLevel::Warning),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "access_groups.set_access",
            "Set access group access",
            "Replace the inbounds and outbounds allowed by an access group.",
            "access_groups",
            vec!["subscriptions.write".into()],
            vec![
                Field::new("access_group_id", "Access group ID", FieldKind::String).required(),
                Field::new("inbound_ids", "Inbounds (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of inbound IDs."),
                Field::new("outbound_ids", "Outbounds (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of outbound IDs."),
            ],
        )
        .result("Updated access group."),
        ActionSpec::new(
            "access_groups.delete",
            "Delete access group",
            "Remove an unused access group.",
            "access_groups",
            vec!["subscriptions.write".into()],
            vec![Field::new("access_group_id", "Access group ID", FieldKind::String).required()],
        )
        .confirm(
            Confirm::new(
                "Delete this access group?",
                "Provisioning templates using this group must be moved or deleted first.",
            )
            .confirm_label("Delete")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
    ]
}

pub(super) fn access_group_json(group: crate::store::AccessGroupRecord) -> Value {
    json!({
        "access_group_id": group.access_group_id,
        "name": group.name,
        "description": group.description,
        "enabled": group.enabled,
        "inbound_ids": group.inbound_ids,
        "outbound_ids": group.outbound_ids,
        "created_at": group.created_at,
        "updated_at": group.updated_at,
    })
}

pub(super) async fn list_access_groups(state: &ApiState) -> Result<Value, ActionError> {
    let groups = state
        .store
        .list_access_groups()
        .await
        .map_err(store_error)?;
    Ok(json!({
        "access_groups": groups.into_iter().map(access_group_json).collect::<Vec<_>>()
    }))
}

pub(super) async fn get_access_group(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_str("access_group_id")?;
    let group = state
        .store
        .list_access_groups()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|group| group.access_group_id == id)
        .ok_or_else(|| ActionError::not_found("access group not found"))?;
    Ok(access_group_json(group))
}

pub(super) async fn import_access_group(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let access_group_id = input.get_optional_string("access_group_id")?;
    if let Some(id) = access_group_id.as_deref() {
        crate::id::validate_storage_ident(id).map_err(|reason| {
            ActionError::bad_request(format!("invalid access_group_id: {reason}"))
        })?;
    }
    let inbound_ids = input.get_string_ids("inbound_ids")?;
    let outbound_ids = input.get_string_ids("outbound_ids")?;
    ensure_known_inbounds(state, &inbound_ids).await?;
    ensure_known_outbounds(state, &outbound_ids).await?;
    let group = state
        .store
        .upsert_access_group(
            crate::store::AccessGroupInput {
                access_group_id,
                name: input.get_str("name")?.to_owned(),
                description: input
                    .get_optional_string("description")?
                    .unwrap_or_default(),
                enabled: input
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                inbound_ids,
                outbound_ids,
            },
            now,
        )
        .await
        .map_err(store_error)?;
    Ok(access_group_json(group))
}

pub(super) async fn set_access_group_access(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_str("access_group_id")?;
    let inbound_ids = input.get_string_ids("inbound_ids")?;
    let outbound_ids = input.get_string_ids("outbound_ids")?;
    ensure_known_inbounds(state, &inbound_ids).await?;
    ensure_known_outbounds(state, &outbound_ids).await?;
    let group = state
        .store
        .set_access_group_access(id, &inbound_ids, &outbound_ids, now)
        .await
        .map_err(store_error)?;
    Ok(access_group_json(group))
}

pub(super) async fn delete_access_group(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_str("access_group_id")?;
    state
        .store
        .delete_access_group(id)
        .await
        .map_err(store_error)?;
    Ok(json!({ "access_group_id": id, "deleted": true }))
}
