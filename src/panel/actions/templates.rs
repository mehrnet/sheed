//! Provisioning template action specs and handlers.

use super::*;

pub(super) fn provisioning_templates_specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "provisioning_templates.list",
            "List provisioning templates",
            "List creation presets: an access group plus default quota terms.",
            "provisioning_templates",
            vec!["subscriptions.read".into()],
            vec![],
        )
        .safe()
        .audit_read()
        .result("Provisioning template summaries."),
        ActionSpec::new(
            "provisioning_templates.get",
            "Provisioning template details",
            "Read one provisioning template.",
            "provisioning_templates",
            vec!["subscriptions.read".into()],
            vec![Field::new("template_id", "Template ID", FieldKind::String).required()],
        )
        .safe()
        .audit_read()
        .result("Provisioning template definition."),
        ActionSpec::new(
            "provisioning_templates.import",
            "Import provisioning template",
            "Create or fully replace a provisioning template.",
            "provisioning_templates",
            vec!["subscriptions.write".into()],
            vec![
                Field::new("template_id", "Template ID", FieldKind::String).advanced(),
                Field::new("access_group_id", "Access group ID", FieldKind::String).required(),
                Field::new("name", "Name", FieldKind::String).required(),
                Field::new("description", "Description", FieldKind::Text),
                Field::new("quota_gb", "Quota (GiB)", FieldKind::Integer)
                    .default_value(0)
                    .description("Data allowance in GiB; 0 means access-only."),
                Field::new("duration_h", "Validity (hours)", FieldKind::Integer)
                    .default_value(0)
                    .description("Default validity in hours; 0 means no default."),
                Field::new("device_limit", "Device limit", FieldKind::Integer)
                    .default_value(0)
                    .description("Concurrent devices; 0 means unlimited."),
                Field::new("burnable", "Burnable", FieldKind::Boolean)
                    .default_value(false)
                    .description("Allow the holder to burn the allowance early."),
                Field::new("enabled", "Enabled", FieldKind::Boolean).default_value(true),
            ],
        )
        .confirm(
            Confirm::new(
                "Import this provisioning template?",
                "The template name, description, access group, and quota defaults are replaced.",
            )
            .confirm_label("Import")
            .danger(DangerLevel::Warning),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "provisioning_templates.delete",
            "Delete provisioning template",
            "Remove a provisioning template. Existing subscriptions keep their Access Group.",
            "provisioning_templates",
            vec!["subscriptions.write".into()],
            vec![Field::new("template_id", "Template ID", FieldKind::String).required()],
        )
        .confirm(
            Confirm::new(
                "Delete this provisioning template?",
                "New subscriptions can no longer be provisioned from this template.",
            )
            .confirm_label("Delete")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
    ]
}

pub(super) fn provisioning_template_json(
    template: crate::store::ProvisioningTemplateRecord,
) -> Value {
    json!({
        "template_id": template.template_id,
        "access_group_id": template.access_group_id,
        "name": template.name,
        "description": template.description,
        "enabled": template.enabled,
        "quota_gb": template.quota_gb,
        "duration_h": template.duration_h,
        "device_limit": template.device_limit,
        "burnable": template.burnable,
        "created_at": template.created_at,
        "updated_at": template.updated_at,
    })
}

pub(super) async fn list_provisioning_templates(state: &ApiState) -> Result<Value, ActionError> {
    let templates = state
        .store
        .list_provisioning_templates()
        .await
        .map_err(store_error)?;
    Ok(json!({
        "templates": templates
            .into_iter()
            .map(provisioning_template_json)
            .collect::<Vec<_>>()
    }))
}

fn validate_provisioning_template_id(id: &str) -> Result<(), ActionError> {
    crate::id::validate_storage_ident(id)
        .map_err(|reason| ActionError::bad_request(format!("invalid template_id: {reason}")))
}

pub(super) async fn get_provisioning_template(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_str("template_id")?;
    validate_provisioning_template_id(id)?;
    let template = state
        .store
        .list_provisioning_templates()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|template| template.template_id == id)
        .ok_or_else(|| ActionError::not_found("provisioning template not found"))?;
    Ok(provisioning_template_json(template))
}

pub(super) async fn import_provisioning_template(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let access_group_id = input.get_str("access_group_id")?.to_owned();
    if state
        .store
        .access_group_enabled(&access_group_id)
        .await
        .map_err(store_error)?
        .is_none()
    {
        return Err(ActionError::not_found("access group not found"));
    }
    let name = input.get_str("name")?.trim();
    if name.is_empty() || name.chars().count() > 128 {
        return Err(ActionError::bad_request(
            "template name must be between 1 and 128 characters",
        ));
    }
    let description = input
        .get_optional_string("description")?
        .unwrap_or_default();
    if description.chars().count() > 1024 {
        return Err(ActionError::bad_request(
            "template description must be at most 1024 characters",
        ));
    }
    let quota_gb = input.get("quota_gb").and_then(Value::as_u64).unwrap_or(0);
    if quota_gb > u64::from(u32::MAX) {
        return Err(ActionError::bad_request(
            "`quota_gb` must be at most 4294967295",
        ));
    }
    let duration_h = u16::try_from(input.get("duration_h").and_then(Value::as_u64).unwrap_or(0))
        .map_err(|_| ActionError::bad_request("duration_h is out of range"))?;
    if duration_h > crate::billing::MAX_DURATION_HOURS {
        return Err(ActionError::bad_request(
            "`duration_h` must be 0 or at most 8760",
        ));
    }
    let device_limit = u8::try_from(
        input
            .get("device_limit")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    )
    .map_err(|_| ActionError::bad_request("device_limit is out of range"))?;
    let template_id = input.get_optional_string("template_id")?;
    if let Some(id) = template_id.as_deref() {
        validate_provisioning_template_id(id)?;
    }
    let template = state
        .store
        .upsert_provisioning_template(
            crate::store::ProvisioningTemplateInput {
                template_id,
                access_group_id,
                name: name.to_owned(),
                description,
                enabled: input
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                quota_gb,
                duration_h,
                device_limit,
                burnable: input
                    .get("burnable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            },
            now,
        )
        .await
        .map_err(store_error)?;
    Ok(provisioning_template_json(template))
}

pub(super) async fn delete_provisioning_template(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_str("template_id")?;
    validate_provisioning_template_id(id)?;
    state
        .store
        .delete_provisioning_template(id)
        .await
        .map_err(store_error)?;
    Ok(json!({ "template_id": id, "deleted": true }))
}
