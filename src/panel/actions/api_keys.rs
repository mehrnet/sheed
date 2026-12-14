//! API-key management actions.
//!
//! Keys are bound to one panel admin (or the owner). Their permission scopes
//! may inherit the owner's current scopes or be restricted to a subset. The
//! four management scopes are independent so an admin can be allowed to view,
//! create, modify, or delete keys separately.

use crate::api::{ActionSpec, Choice, Confirm, DangerLevel, Field, FieldKind, Principal};
use crate::store::PanelAdminSummary;
use serde_json::{Map, Value, json};

use super::{ActionError, ApiState, get_str, get_u64, store_error};

fn key_fields(include_key_id: bool, creating: bool) -> Vec<Field> {
    let mut name =
        Field::new("name", "Name", FieldKind::String).description("Human-readable key name.");
    if creating {
        name = name.required();
    }
    let mut fields = vec![
        name,
        Field::new("description", "Description", FieldKind::String),
    ];
    if creating {
        fields.push(
            Field::new(
                "expires_in_days",
                "Expires in days (0 = never)",
                FieldKind::Integer,
            )
            .default_value(90)
            .min(0)
            .max(365),
        );
        fields.push(
            Field::new(
                "inherit_permissions",
                "Inherit admin permissions",
                FieldKind::Boolean,
            )
            .default_value(true)
            .description("When enabled, the key follows the owning admin's current scopes."),
        );
        fields.push(permission_field());
        fields.push(own_permission_field());
    } else {
        fields.push(
            Field::new(
                "expires_in_days",
                "Expires in days (0 = never)",
                FieldKind::Integer,
            )
            .min(0)
            .max(365)
            .description("Leave empty to keep the current expiry."),
        );
        fields.push(
            Field::new("permissions_mode", "Permission mode", FieldKind::Select)
                .choices([
                    ("keep", "Keep current"),
                    ("inherit", "Inherit admin"),
                    ("custom", "Custom scopes"),
                ])
                .default_value("keep"),
        );
        fields.push(permission_field());
        fields.push(own_permission_field());
        fields.push(Field::new("revoked", "Revoked", FieldKind::Boolean).advanced());
    }
    if include_key_id {
        fields.insert(
            0,
            Field::new("key_id", "Key ID", FieldKind::Integer)
                .required()
                .min(1),
        );
    }
    fields
}

fn permission_field() -> Field {
    let mut field = Field::new("permissions", "All-data key scopes", FieldKind::MultiSelect)
        .description("Used when inherit permissions is disabled.");
    field.choices = crate::panel::actions::permission_scopes()
        .into_iter()
        .map(|scope| Choice {
            value: scope.id.to_owned(),
            label: format!("{} — {}", scope.group, scope.label),
        })
        .collect();
    field
}

fn own_permission_field() -> Field {
    let mut field = Field::new("own_permissions", "Own-data scopes", FieldKind::MultiSelect)
        .description("Scopes limited to subscription users this key's admin owns.");
    field.choices = crate::panel::actions::ownable_permission_scopes()
        .into_iter()
        .map(|scope| Choice {
            value: scope.id.to_owned(),
            label: format!("{} — {}", scope.group, scope.label),
        })
        .collect();
    field
}

pub(super) fn specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "api_keys.list",
            "List API keys",
            "List API-key metadata for the signed-in admin or another admin (owner only).",
            "api_keys",
            vec!["api_keys.read".into()],
            vec![
                Field::new("admin_id", "Admin ID", FieldKind::Integer)
                    .min(1)
                    .description("Defaults to the signed-in admin."),
                Field::new("include_revoked", "Include revoked", FieldKind::Boolean)
                    .default_value(false),
            ],
        )
        .safe()
        .result("API-key metadata without raw secrets."),
        ActionSpec::new(
            "api_keys.create",
            "Create API key",
            "Create an API key for yourself or, as the owner, for another admin. The raw key is shown once.",
            "api_keys",
            vec!["api_keys.create".into()],
            {
                let mut fields = key_fields(false, true);
                fields.insert(
                    0,
                    Field::new("admin_id", "Admin ID", FieldKind::Integer)
                        .min(1)
                        .description("Defaults to the signed-in admin. Only the owner can target another admin."),
                );
                fields
            },
        )
        .danger(DangerLevel::Warning)
        .confirm(
            Confirm::new(
                "Create this API key?",
                "The raw key is displayed once. Its scopes can never exceed the owning admin's permissions.",
            )
            .confirm_label("Create key"),
        )
        .result("The created API key and its one-time secret."),
        ActionSpec::new(
            "api_keys.update",
            "Update API key",
            "Change a key's name, description, expiry, permission mode, or revocation state.",
            "api_keys",
            vec!["api_keys.update".into()],
            key_fields(true, false),
        )
        .danger(DangerLevel::Warning)
        .result("The updated API key."),
        ActionSpec::new(
            "api_keys.delete",
            "Delete API key",
            "Permanently delete an API key. Revoked keys can still be listed until deleted.",
            "api_keys",
            vec!["api_keys.delete".into()],
            vec![
                Field::new("key_id", "Key ID", FieldKind::Integer)
                    .required()
                    .min(1),
            ],
        )
        .danger(DangerLevel::Danger)
        .confirm(
            Confirm::new(
                "Delete this API key?",
                "The key record is removed permanently. Use update to revoke it instead.",
            )
            .confirm_label("Delete key")
            .danger(DangerLevel::Danger),
        )
        .result("API key deleted."),
    ]
}

fn key_json(key: &crate::store::ApiKeySummary) -> Value {
    json!({
        "key_id": key.key_id,
        "admin_id": key.user_id,
        "name": key.name,
        "description": key.description,
        "permissions": key.permissions,
        "own_permissions": key.own_permissions,
        "created_at": key.created_at,
        "updated_at": key.updated_at,
        "last_used_at": key.last_used_at,
        "expires_at": key.expires_at,
        "revoked": key.revoked,
    })
}

fn optional_string(input: &Map<String, Value>, name: &str) -> Result<Option<String>, ActionError> {
    match input.get(name) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(ActionError::bad_request(format!(
            "`{name}` must be a string"
        ))),
    }
}

fn optional_bool(input: &Map<String, Value>, name: &str) -> Option<bool> {
    input.get(name).and_then(Value::as_bool)
}

fn parse_scopes(input: &Map<String, Value>) -> Result<Option<Vec<String>>, ActionError> {
    let Some(value) = input.get("permissions") else {
        return Ok(None);
    };
    let array = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request("`permissions` must be an array"))?;
    let mut scopes = Vec::with_capacity(array.len());
    for item in array {
        let scope = item
            .as_str()
            .ok_or_else(|| ActionError::bad_request("permission scopes must be strings"))?;
        if scope == "*" {
            return Err(ActionError::bad_request(
                "`*` is reserved for the owner's inherited permissions",
            ));
        }
        if !crate::panel::actions::known_permission_scope(scope) {
            return Err(ActionError::bad_request(format!(
                "unknown permission scope `{scope}`"
            )));
        }
        if !scopes.contains(&scope.to_owned()) {
            scopes.push(scope.to_owned());
        }
    }
    Ok(Some(scopes))
}

fn validate_scopes(
    principal: &Principal,
    admin: &PanelAdminSummary,
    scopes: &[String],
) -> Result<(), ActionError> {
    if !principal.is_owner() {
        for scope in scopes {
            if !principal.can(scope) {
                return Err(ActionError::bad_request(format!(
                    "you cannot grant key scope `{scope}` that you do not hold"
                )));
            }
        }
    }
    if admin.role == "owner" {
        return Ok(());
    }
    for scope in scopes {
        // A key may request all-data scope that its owning admin only holds as
        // own-data: authentication narrows the key back to the admin's range.
        if !admin
            .permissions
            .iter()
            .chain(admin.own_permissions.iter())
            .any(|permission| permission == "*" || permission == scope)
        {
            return Err(ActionError::bad_request(format!(
                "key scope `{scope}` exceeds the owning admin's permissions"
            )));
        }
    }
    Ok(())
}

fn parse_own_scopes(input: &Map<String, Value>) -> Result<Option<Vec<String>>, ActionError> {
    let Some(value) = input.get("own_permissions") else {
        return Ok(None);
    };
    let array = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request("`own_permissions` must be an array"))?;
    let mut scopes = Vec::with_capacity(array.len());
    for item in array {
        let scope = item
            .as_str()
            .ok_or_else(|| ActionError::bad_request("own permission scopes must be strings"))?;
        if !crate::panel::actions::known_ownable_permission_scope(scope) {
            return Err(ActionError::bad_request(format!(
                "`{scope}` cannot be granted as an own-data key scope"
            )));
        }
        if !scopes.contains(&scope.to_owned()) {
            scopes.push(scope.to_owned());
        }
    }
    Ok(Some(scopes))
}

fn validate_own_scopes(
    principal: &Principal,
    admin: &PanelAdminSummary,
    scopes: &[String],
) -> Result<(), ActionError> {
    if !principal.is_owner() {
        for scope in scopes {
            if !principal.can(scope) {
                return Err(ActionError::bad_request(format!(
                    "you cannot grant own-data key scope `{scope}` that you do not hold"
                )));
            }
        }
    }
    if admin.role == "owner" {
        return Ok(());
    }
    for scope in scopes {
        if !admin
            .own_permissions
            .iter()
            .any(|permission| permission == scope)
            && !admin
                .permissions
                .iter()
                .any(|permission| permission == "*" || permission == scope)
        {
            return Err(ActionError::bad_request(format!(
                "own-data key scope `{scope}` exceeds the owning admin's permissions"
            )));
        }
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<(), ActionError> {
    if name.trim().is_empty() || name.chars().count() > 128 {
        return Err(ActionError::bad_request(
            "key name must be between 1 and 128 characters",
        ));
    }
    Ok(())
}

fn validate_description(description: &str) -> Result<(), ActionError> {
    if description.chars().count() > 1024 {
        return Err(ActionError::bad_request(
            "key description must be at most 1024 characters",
        ));
    }
    Ok(())
}

async fn target_admin(
    state: &ApiState,
    principal: &Principal,
    admin_id: u64,
) -> Result<PanelAdminSummary, ActionError> {
    let admin = state
        .store
        .panel_admin(admin_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("panel admin not found"))?;
    if admin.role == "owner" {
        if principal.user_id == admin_id || principal.is_owner() {
            return Ok(admin);
        }
        return Err(ActionError::not_found("panel admin not found or protected"));
    }
    if principal.is_owner() || principal.user_id == admin_id {
        return Ok(admin);
    }
    Err(ActionError::forbidden(
        "only the owner can manage another admin's API keys",
    ))
}

fn target_id(input: &Map<String, Value>, principal: &Principal) -> Result<u64, ActionError> {
    let admin_id = input
        .get("admin_id")
        .and_then(Value::as_u64)
        .unwrap_or(principal.user_id);
    if admin_id == 0 {
        return Err(ActionError::bad_request("`admin_id` must be positive"));
    }
    Ok(admin_id)
}

pub(super) async fn list(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let admin_id = target_id(input, principal)?;
    target_admin(state, principal, admin_id).await?;
    let include_revoked = optional_bool(input, "include_revoked").unwrap_or(false);
    let keys = state
        .store
        .list_api_keys(admin_id, include_revoked)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "admin_id": admin_id,
        "keys": keys.iter().map(key_json).collect::<Vec<_>>(),
    }))
}

pub(super) async fn create(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let admin_id = target_id(input, principal)?;
    let admin = target_admin(state, principal, admin_id).await?;
    let name = get_str(input, "name")?.trim();
    validate_name(name)?;
    let description = optional_string(input, "description")?.unwrap_or_default();
    validate_description(&description)?;
    let days = input
        .get("expires_in_days")
        .and_then(Value::as_u64)
        .unwrap_or(90);
    if days > 365 {
        return Err(ActionError::bad_request(
            "`expires_in_days` must be 0 or at most 365",
        ));
    }
    let expires_at = (days > 0).then(|| now.saturating_add(days * 86_400));
    let scopes = parse_scopes(input)?;
    let own_scopes = parse_own_scopes(input)?;
    let inherit = optional_bool(input, "inherit_permissions")
        .unwrap_or(scopes.is_none() && own_scopes.is_none());
    if inherit && (scopes.is_some() || own_scopes.is_some()) {
        return Err(ActionError::bad_request(
            "disable `inherit_permissions` before providing key scopes",
        ));
    }
    if !inherit {
        let all = scopes.as_deref().unwrap_or(&[]);
        let own = own_scopes.as_deref().unwrap_or(&[]);
        if all.is_empty() && own.is_empty() {
            return Err(ActionError::bad_request(
                "provide at least one all-data or own-data key scope",
            ));
        }
        validate_scopes(principal, &admin, all)?;
        validate_own_scopes(principal, &admin, own)?;
    }
    let (token, key) = state
        .store
        .create_api_key(
            admin_id,
            name,
            &description,
            if inherit {
                None
            } else {
                Some(scopes.as_deref().unwrap_or(&[]))
            },
            if inherit { None } else { own_scopes.as_deref() },
            now,
            expires_at,
        )
        .await
        .map_err(store_error)?;
    Ok(json!({
        "token": token,
        "key": key_json(&key),
        "shown_once": true,
    }))
}

pub(super) async fn update(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let key_id = get_u64(input, "key_id")?;
    let key = state
        .store
        .api_key(key_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("API key not found"))?;
    let admin = target_admin(state, principal, key.user_id).await?;

    let name = optional_string(input, "name")?;
    if let Some(name) = name.as_deref() {
        validate_name(name)?;
    }
    let description = optional_string(input, "description")?;
    if let Some(description) = description.as_deref() {
        validate_description(description)?;
    }
    let scopes = parse_scopes(input)?;
    let own_scopes = parse_own_scopes(input)?;
    let mode = input
        .get("permissions_mode")
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            if scopes.is_some() || own_scopes.is_some() {
                "custom"
            } else {
                "keep"
            }
        });
    let (permissions_update, own_permissions_update) = match mode {
        "keep" => (None, None),
        "inherit" => (Some(None), Some(None)),
        "custom" => {
            let all = scopes.as_deref().unwrap_or(&[]);
            let own = own_scopes.as_deref().unwrap_or(&[]);
            if all.is_empty() && own.is_empty() {
                return Err(ActionError::bad_request(
                    "provide at least one all-data or own-data key scope",
                ));
            }
            validate_scopes(principal, &admin, all)?;
            validate_own_scopes(principal, &admin, own)?;
            (Some(Some(all.to_vec())), Some(Some(own.to_vec())))
        }
        other => {
            return Err(ActionError::bad_request(format!(
                "invalid permissions mode `{other}`"
            )));
        }
    };
    let expires_at = match input.get("expires_in_days").and_then(Value::as_u64) {
        None => None,
        Some(0) => Some(None),
        Some(days) => {
            if days > 365 {
                return Err(ActionError::bad_request(
                    "`expires_in_days` must be 0 or at most 365",
                ));
            }
            Some(Some(now.saturating_add(days * 86_400)))
        }
    };
    let revoked = optional_bool(input, "revoked");
    if name.is_none()
        && description.is_none()
        && permissions_update.is_none()
        && own_permissions_update.is_none()
        && expires_at.is_none()
        && revoked.is_none()
    {
        return Err(ActionError::bad_request(
            "provide a field to update: name, description, expires_in_days, permissions, inherit_permissions, or revoked",
        ));
    }
    let key = state
        .store
        .update_api_key(
            key_id,
            name.as_deref().map(str::trim),
            description.as_deref(),
            permissions_update.as_ref().map(|scopes| scopes.as_deref()),
            own_permissions_update
                .as_ref()
                .map(|scopes| scopes.as_deref()),
            expires_at,
            revoked,
            now,
        )
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("API key not found"))?;
    Ok(json!({ "key": key_json(&key) }))
}

pub(super) async fn delete(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let key_id = get_u64(input, "key_id")?;
    let key = state
        .store
        .api_key(key_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("API key not found"))?;
    target_admin(state, principal, key.user_id).await?;
    if !state
        .store
        .delete_api_key(key_id)
        .await
        .map_err(store_error)?
    {
        return Err(ActionError::not_found("API key not found"));
    }
    Ok(json!({ "key_id": key_id, "deleted": true }))
}
