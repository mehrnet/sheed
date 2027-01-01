//! Subscription page template, settings, and per-user override actions.

use crate::api::{ActionSpec, Confirm, DangerLevel, Field, FieldKind};
use serde_json::{Map, Value, json};

use super::{ActionError, ActionInput, ApiState, store_error};
use crate::panel::subscription_page::{self, MAX_TEMPLATE_BYTES};

fn template_json(template: &crate::store::SubscriptionTemplateRecord) -> Value {
    json!({
        "template_id": template.template_id,
        "name": template.name,
        "description": template.description,
        "content": template.content,
        "enabled": template.enabled,
        "created_at": template.created_at,
        "updated_at": template.updated_at,
    })
}

fn override_json(page: &crate::store::SubscriptionUserPage) -> Value {
    json!({
        "user_id": page.user_id,
        "template_id": page.template_id,
        "settings": page.settings,
        "updated_at": page.updated_at,
    })
}

fn optional_raw_string(
    input: &Map<String, Value>,
    name: &str,
) -> Result<Option<String>, ActionError> {
    match input.get(name) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(ActionError::bad_request(format!(
            "`{name}` must be a string"
        ))),
    }
}

fn optional_object(input: &Map<String, Value>, name: &str) -> Result<Option<Value>, ActionError> {
    match input.get(name) {
        None => Ok(None),
        Some(Value::Object(_)) => Ok(input.get(name).cloned()),
        Some(_) => Err(ActionError::bad_request(format!(
            "`{name}` must be a JSON object"
        ))),
    }
}

fn validate_name(name: &str) -> Result<(), ActionError> {
    if name.is_empty() || name.chars().count() > 128 {
        return Err(ActionError::bad_request(
            "template name must be between 1 and 128 characters",
        ));
    }
    Ok(())
}

fn validate_description(description: &str) -> Result<(), ActionError> {
    if description.chars().count() > 1024 {
        return Err(ActionError::bad_request(
            "template description must be at most 1024 characters",
        ));
    }
    Ok(())
}

fn validate_content(content: &str) -> Result<(), ActionError> {
    if content.trim().is_empty() {
        return Err(ActionError::bad_request("template content is required"));
    }
    if content.len() > MAX_TEMPLATE_BYTES {
        return Err(ActionError::bad_request(format!(
            "template content exceeds {MAX_TEMPLATE_BYTES} bytes"
        )));
    }
    subscription_page::validate_template(content)
        .map_err(|error| ActionError::bad_request(format!("template syntax error: {error}")))
}

fn validate_template_id(template_id: &str) -> Result<(), ActionError> {
    crate::id::validate_storage_ident(template_id)
        .map_err(|reason| ActionError::bad_request(format!("invalid template_id: {reason}")))
}

async fn require_template(
    state: &ApiState,
    template_id: &str,
) -> Result<crate::store::SubscriptionTemplateRecord, ActionError> {
    validate_template_id(template_id)?;
    state
        .store
        .subscription_template(template_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("subscription template not found"))
}

async fn require_user(state: &ApiState, user_id: u64) -> Result<(), ActionError> {
    let channels = state
        .store
        .subscription_ids_for_user(user_id)
        .await
        .map_err(store_error)?;
    if channels.is_empty() {
        return Err(ActionError::not_found(format!(
            "user {user_id} does not exist"
        )));
    }
    Ok(())
}

pub(super) fn specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "subscription.settings.get",
            "Read subscription page settings",
            "Read the default template, page settings, and all custom templates.",
            "subscription",
            vec!["subscriptions.templates.read".into()],
            vec![],
        )
        .safe()
        .result("Subscription page defaults and templates."),
        ActionSpec::new(
            "subscription.settings.update",
            "Update subscription page settings",
            "Set the admin-wide default template and JSON settings. An empty template id restores the built-in page.",
            "subscription",
            vec!["subscriptions.templates.read".into(), "subscriptions.templates.write".into()],
            vec![
                Field::new("default_template_id", "Default template ID", FieldKind::String)
                    .description("Leave empty to use the built-in page."),
                Field::new("settings", "Page settings (JSON)", FieldKind::Json)
                    .description("Arbitrary object passed to templates as `settings`."),
            ],
        )
        .danger(DangerLevel::Warning)
        .result("Updated subscription page defaults."),
        ActionSpec::new(
            "subscription.templates.create",
            "Create subscription template",
            "Create an HTML/Jinja template for the public subscription page.",
            "subscription",
            vec!["subscriptions.templates.read".into(), "subscriptions.templates.write".into()],
            vec![
                Field::new("name", "Name", FieldKind::String).required(),
                Field::new("description", "Description", FieldKind::String),
                Field::new("content", "Template content", FieldKind::Text).required(),
                Field::new("enabled", "Enabled", FieldKind::Boolean).default_value(true),
            ],
        )
        .danger(DangerLevel::Warning)
        .result("The created subscription template."),
        ActionSpec::new(
            "subscription.templates.update",
            "Update subscription template",
            "Change a template's name, description, content, or enabled state.",
            "subscription",
            vec!["subscriptions.templates.read".into(), "subscriptions.templates.write".into()],
            vec![
                Field::new("template_id", "Template ID", FieldKind::String).required(),
                Field::new("name", "Name", FieldKind::String),
                Field::new("description", "Description", FieldKind::String),
                Field::new("content", "Template content", FieldKind::Text),
                Field::new("enabled", "Enabled", FieldKind::Boolean).advanced(),
            ],
        )
        .danger(DangerLevel::Warning)
        .result("The updated subscription template."),
        ActionSpec::new(
            "subscription.templates.delete",
            "Delete subscription template",
            "Delete a template. The default and per-user assignments fall back automatically.",
            "subscription",
            vec!["subscriptions.templates.read".into(), "subscriptions.templates.write".into()],
            vec![Field::new("template_id", "Template ID", FieldKind::String).required()],
        )
        .danger(DangerLevel::Danger)
        .confirm(
            Confirm::new(
                "Delete this template?",
                "Users assigned to it fall back to the default page or the built-in page.",
            )
            .confirm_label("Delete template")
            .danger(DangerLevel::Danger),
        )
        .result("Template deleted."),
        ActionSpec::new(
            "subscription.overrides.get",
            "Read subscription override",
            "Read one user's override and the effective template and settings.",
            "subscription",
            vec!["subscriptions.templates.read".into()],
            vec![
                Field::new("user_id", "User ID", FieldKind::Integer)
                    .required()
                    .min(1),
            ],
        )
        .safe()
        .result("The user's override and effective page."),
        ActionSpec::new(
            "subscription.overrides.update",
            "Update subscription override",
            "Override the template or settings for one user. Empty template id clears the template override.",
            "subscription",
            vec!["subscriptions.templates.read".into(), "subscriptions.templates.write".into()],
            vec![
                Field::new("user_id", "User ID", FieldKind::Integer)
                    .required()
                    .min(1),
                Field::new("template_id", "Template ID", FieldKind::String)
                    .description("Leave empty to inherit the default template."),
                Field::new("settings", "Settings override (JSON)", FieldKind::Json),
            ],
        )
        .danger(DangerLevel::Warning)
        .result("The user's updated override."),
        ActionSpec::new(
            "subscription.overrides.delete",
            "Remove subscription override",
            "Remove one user's template and settings overrides.",
            "subscription",
            vec!["subscriptions.templates.read".into(), "subscriptions.templates.write".into()],
            vec![
                Field::new("user_id", "User ID", FieldKind::Integer)
                    .required()
                    .min(1),
            ],
        )
        .danger(DangerLevel::Warning)
        .result("Override removed."),
        ActionSpec::new(
            "subscription.templates.preview",
            "Preview subscription template",
            "Render a saved or unsaved template with sample subscription data.",
            "subscription",
            vec!["subscriptions.templates.read".into()],
            vec![
                Field::new("template_id", "Template ID", FieldKind::String),
                Field::new("content", "Template content", FieldKind::Text),
                Field::new("settings", "Preview settings (JSON)", FieldKind::Json),
            ],
        )
        .safe()
        .result("Rendered HTML."),
    ]
}

pub(super) async fn settings_get(state: &ApiState) -> Result<Value, ActionError> {
    let defaults = state
        .store
        .subscription_page_settings()
        .await
        .map_err(store_error)?;
    let templates = state
        .store
        .subscription_templates()
        .await
        .map_err(store_error)?;
    Ok(json!({
        "default_template_id": defaults.default_template_id,
        "settings": subscription_page::effective_settings(&defaults.settings),
        "updated_at": defaults.updated_at,
        "templates": templates.iter().map(template_json).collect::<Vec<_>>(),
    }))
}

pub(super) async fn settings_update(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let default_template_id =
        optional_raw_string(input, "default_template_id")?.map(|value| value.trim().to_owned());
    let settings = optional_object(input, "settings")?;
    if default_template_id.is_none() && settings.is_none() {
        return Err(ActionError::bad_request(
            "provide `default_template_id` or `settings` to update",
        ));
    }
    if let Some(template_id) = default_template_id.as_deref()
        && !template_id.is_empty()
    {
        require_template(state, template_id).await?;
    }
    if let Some(settings) = &settings {
        subscription_page::validate_settings(settings).map_err(ActionError::bad_request)?;
    }
    let updated = state
        .store
        .update_subscription_page_settings(default_template_id.as_deref(), settings.as_ref(), now)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "default_template_id": updated.default_template_id,
        "settings": updated.settings,
        "updated_at": updated.updated_at,
    }))
}

pub(super) async fn create_template(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let name = input.get_str("name")?.trim();
    validate_name(name)?;
    let description = optional_raw_string(input, "description")?.unwrap_or_default();
    validate_description(&description)?;
    let content = input.get_str("content")?;
    validate_content(content)?;
    let enabled = input
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let template = state
        .store
        .create_subscription_template(name, &description, content, enabled, now)
        .await
        .map_err(store_error)?;
    Ok(json!({ "template": template_json(&template) }))
}

pub(super) async fn update_template(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let template_id = input.get_str("template_id")?.trim();
    require_template(state, template_id).await?;
    let name = optional_raw_string(input, "name")?;
    if let Some(name) = name.as_deref() {
        validate_name(name.trim())?;
    }
    let description = optional_raw_string(input, "description")?;
    if let Some(description) = description.as_deref() {
        validate_description(description)?;
    }
    let content = optional_raw_string(input, "content")?;
    if let Some(content) = content.as_deref() {
        validate_content(content)?;
    }
    let enabled = input.get("enabled").and_then(Value::as_bool);
    if name.is_none() && description.is_none() && content.is_none() && enabled.is_none() {
        return Err(ActionError::bad_request(
            "provide a field to update: name, description, content, or enabled",
        ));
    }
    let template = state
        .store
        .update_subscription_template(
            template_id,
            name.as_deref().map(str::trim),
            description.as_deref(),
            content.as_deref(),
            enabled,
            now,
        )
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("subscription template not found"))?;
    Ok(json!({ "template": template_json(&template) }))
}

pub(super) async fn delete_template(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let template_id = input.get_str("template_id")?.trim();
    validate_template_id(template_id)?;
    if !state
        .store
        .delete_subscription_template(template_id)
        .await
        .map_err(store_error)?
    {
        return Err(ActionError::not_found("subscription template not found"));
    }
    Ok(json!({ "template_id": template_id, "deleted": true }))
}

pub(super) async fn get_override(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let user_id = input.get_u64("user_id")?;
    require_user(state, user_id).await?;
    let page = state
        .store
        .subscription_user_page(user_id)
        .await
        .map_err(store_error)?;
    let effective = subscription_page::resolve(&state.store, user_id)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "user_id": user_id,
        "override": page.as_ref().map(override_json),
        "effective": {
            "template_id": effective.template.as_ref().map(|template| template.template_id.clone()),
            "template_name": effective.template.as_ref().map(|template| template.name.clone()),
            "settings": effective.settings,
        },
    }))
}

pub(super) async fn update_override(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let user_id = input.get_u64("user_id")?;
    require_user(state, user_id).await?;
    let template_id =
        optional_raw_string(input, "template_id")?.map(|value| value.trim().to_owned());
    let settings = optional_object(input, "settings")?;
    if template_id.is_none() && settings.is_none() {
        return Err(ActionError::bad_request(
            "provide `template_id` or `settings` to update",
        ));
    }
    if let Some(template_id) = template_id.as_deref()
        && !template_id.is_empty()
    {
        require_template(state, template_id).await?;
    }
    if let Some(settings) = &settings {
        subscription_page::validate_settings(settings).map_err(ActionError::bad_request)?;
    }
    let page = state
        .store
        .set_subscription_user_page(user_id, template_id.as_deref(), settings.as_ref(), now)
        .await
        .map_err(store_error)?;
    Ok(json!({ "override": override_json(&page) }))
}

pub(super) async fn delete_override(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let user_id = input.get_u64("user_id")?;
    require_user(state, user_id).await?;
    let deleted = state
        .store
        .delete_subscription_user_page(user_id)
        .await
        .map_err(store_error)?;
    Ok(json!({ "user_id": user_id, "deleted": deleted }))
}

async fn render_preview_template(
    state: &ApiState,
    content: String,
    context: Value,
) -> Result<String, ActionError> {
    let permit = state
        .subscription_render_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ActionError::unavailable("too many concurrent template renders"))?;
    let timeout = state.subscription_render_timeout;
    let rendered = tokio::time::timeout(
        timeout,
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            subscription_page::render_template(&content, &context)
        }),
    )
    .await;
    match rendered {
        Ok(Ok(result)) => result
            .map_err(|error| ActionError::bad_request(format!("template render failed: {error}"))),
        Ok(Err(error)) => Err(ActionError::internal(format!(
            "template render task failed: {error}"
        ))),
        Err(_) => Err(ActionError::internal("template render timed out")),
    }
}

pub(super) async fn preview_template(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let content = optional_raw_string(input, "content")?;
    let template_id = optional_raw_string(input, "template_id")?;
    let override_settings = optional_object(input, "settings")?;
    let mut snapshot = state.store.read_snapshot().await.map_err(store_error)?;
    let content = match content {
        Some(content) => content,
        None => {
            let template_id = template_id.as_deref().ok_or_else(|| {
                ActionError::bad_request("provide `content` or `template_id` to preview")
            })?;
            validate_template_id(template_id)?;
            snapshot
                .subscription_template(template_id)
                .await
                .map_err(store_error)?
                .ok_or_else(|| ActionError::not_found("subscription template not found"))?
                .content
        }
    };
    let stored_settings = snapshot
        .subscription_page_settings()
        .await
        .map_err(store_error)?
        .settings;
    snapshot.finish().await.map_err(store_error)?;
    let mut settings = subscription_page::effective_settings(&stored_settings);
    if let Some(override_settings) = override_settings {
        settings = subscription_page::merge_settings(&settings, &override_settings);
    }
    let context = subscription_page::sample_context(&settings);
    let html = render_preview_template(state, content, context).await?;
    Ok(json!({ "html": html }))
}
