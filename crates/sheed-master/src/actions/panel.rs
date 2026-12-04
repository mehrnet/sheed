//! Panel-admin management actions. Access is controlled by permission scopes.

use serde_json::{Map, Value, json};
use sheed_api::{ActionSpec, Choice, Confirm, DangerLevel, Field, FieldKind, Principal};

use super::{ActionError, ApiState, get_str, get_u64, store_error};
use sheed_store::PanelAdminSummary;

fn permission_field(name: &str, required: bool) -> Field {
    let mut field = Field::new(name, "Permission scopes", FieldKind::MultiSelect)
        .description("Select the exact panel actions this admin may use.");
    field.required = required;
    field.choices = crate::actions::permission_scopes()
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
            "panel.admins.list",
            "List panel admins",
            "List panel admin accounts and their exact permission scopes.",
            "panel",
            vec!["panel.admins.read".into()],
            vec![],
        )
        .safe()
        .audit_read()
        .result("Panel admins."),
        ActionSpec::new(
            "panel.admins.create",
            "Create panel admin",
            "Create a scoped admin account that can sign in with a password.",
            "panel",
            vec!["panel.admins.read".into(), "panel.admins.write".into()],
            vec![
                Field::new("username", "Username", FieldKind::String).required(),
                Field::new("password", "Password", FieldKind::Secret).required(),
                permission_field("permissions", true),
            ],
        )
        .danger(DangerLevel::Warning)
        .confirm(
            Confirm::new(
                "Create this panel admin?",
                "The admin receives only the selected permission scopes.",
            )
            .confirm_label("Create admin"),
        )
        .result("The new panel admin and its scopes."),
        ActionSpec::new(
            "panel.admins.update",
            "Update panel admin",
            "Replace an admin's permission scopes or disable the account. The owner is protected.",
            "panel",
            vec!["panel.admins.read".into(), "panel.admins.write".into()],
            vec![
                Field::new("admin_id", "Admin ID", FieldKind::Integer)
                    .required()
                    .min(1),
                permission_field("permissions", false),
                Field::new("disabled", "Disabled", FieldKind::Boolean).advanced(),
            ],
        )
        .danger(DangerLevel::Warning)
        .result("The updated panel admin."),
        ActionSpec::new(
            "panel.admins.password.reset",
            "Reset panel admin password",
            "Set a new password for a scoped admin and revoke every existing token for it.",
            "panel",
            vec!["panel.admins.read".into(), "panel.admins.write".into()],
            vec![
                Field::new("admin_id", "Admin ID", FieldKind::Integer)
                    .required()
                    .min(1),
                Field::new("new_password", "New password", FieldKind::Secret).required(),
            ],
        )
        .danger(DangerLevel::Warning)
        .confirm(
            Confirm::new(
                "Reset this password?",
                "All API tokens and login sessions for the admin are revoked immediately.",
            )
            .confirm_label("Reset password"),
        )
        .result("Password reset and tokens revoked."),
        ActionSpec::new(
            "panel.admins.delete",
            "Delete panel admin",
            "Delete a scoped admin account and all of its tokens. The owner is protected.",
            "panel",
            vec!["panel.admins.read".into(), "panel.admins.write".into()],
            vec![
                Field::new("admin_id", "Admin ID", FieldKind::Integer)
                    .required()
                    .min(1),
            ],
        )
        .danger(DangerLevel::Danger)
        .confirm(
            Confirm::new(
                "Delete this panel admin?",
                "The admin and all of its API tokens are removed. This cannot be undone.",
            )
            .confirm_label("Delete admin")
            .danger(DangerLevel::Danger),
        )
        .result("Admin deleted."),
        ActionSpec::new(
            "panel.tokens.list",
            "List panel tokens",
            "List API tokens for one panel admin, without the raw bearer values.",
            "panel",
            vec!["panel.admins.read".into()],
            vec![
                Field::new("admin_id", "Admin ID", FieldKind::Integer)
                    .required()
                    .min(1),
            ],
        )
        .safe()
        .audit_read()
        .result("Token metadata."),
        ActionSpec::new(
            "panel.tokens.revoke",
            "Revoke panel tokens",
            "Revoke selected API tokens belonging to one panel admin.",
            "panel",
            vec!["panel.admins.read".into(), "panel.admins.write".into()],
            vec![
                Field::new("admin_id", "Admin ID", FieldKind::Integer)
                    .required()
                    .min(1),
                Field::new("token_ids", "Token IDs (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of API token ids."),
            ],
        )
        .danger(DangerLevel::Warning)
        .confirm(
            Confirm::new(
                "Revoke these tokens?",
                "Every selected bearer token stops authenticating immediately.",
            )
            .confirm_label("Revoke tokens"),
        )
        .result("Number of revoked tokens."),
    ]
}

fn admin_json(admin: &PanelAdminSummary) -> Value {
    json!({
        "admin_id": admin.admin_id,
        "username": admin.username,
        "role": admin.role,
        "disabled": admin.disabled,
        "permissions": admin.permissions,
        "created_at": admin.created_at,
        "password_changed_at": admin.password_changed_at,
        "mfa_enabled": admin.mfa_enabled,
    })
}

fn panel_error(error: sheed_store::StoreError) -> ActionError {
    match error {
        sheed_store::StoreError::Conflict(message) => ActionError::conflict(message),
        sheed_store::StoreError::NoSuchAccount(id) => {
            ActionError::not_found(format!("panel admin {id} does not exist"))
        }
        sheed_store::StoreError::Auth(message) => ActionError::bad_request(message),
        other => store_error(other),
    }
}

fn parse_permissions(
    input: &Map<String, Value>,
    required: bool,
) -> Result<Option<Vec<String>>, ActionError> {
    let Some(value) = input.get("permissions") else {
        return if required {
            Err(ActionError::bad_request("`permissions` is required"))
        } else {
            Ok(None)
        };
    };
    let array = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request("`permissions` must be an array"))?;
    let mut permissions = Vec::with_capacity(array.len());
    for item in array {
        let permission = item
            .as_str()
            .ok_or_else(|| ActionError::bad_request("permission scopes must be strings"))?;
        if permission == "*" {
            return Err(ActionError::bad_request(
                "`*` is reserved for the owner account",
            ));
        }
        if !crate::actions::known_permission_scope(permission) {
            return Err(ActionError::bad_request(format!(
                "unknown permission scope `{permission}`"
            )));
        }
        if !permissions.contains(&permission.to_owned()) {
            permissions.push(permission.to_owned());
        }
    }
    Ok(Some(permissions))
}

fn ensure_grantable(principal: &Principal, permissions: &[String]) -> Result<(), ActionError> {
    if principal.is_owner() {
        return Ok(());
    }
    for permission in permissions {
        if !principal.can(permission) {
            return Err(ActionError::bad_request(format!(
                "you cannot grant permission scope `{permission}` that you do not hold"
            )));
        }
    }
    Ok(())
}

fn manageable(principal: &Principal, admin: &PanelAdminSummary) -> bool {
    if admin.role != "admin" {
        return false;
    }
    principal.is_owner()
        || admin
            .permissions
            .iter()
            .all(|permission| principal.can(permission))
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
        .map_err(panel_error)?
        .ok_or_else(|| ActionError::not_found("panel admin not found"))?;
    if !manageable(principal, &admin) {
        return Err(ActionError::not_found("panel admin not found or protected"));
    }
    Ok(admin)
}

pub(super) async fn list_admins(
    state: &ApiState,
    principal: &Principal,
) -> Result<Value, ActionError> {
    let admins = state.store.list_panel_admins().await.map_err(panel_error)?;
    Ok(json!({
        "admins": admins
            .iter()
            .filter(|admin| principal.is_owner() || manageable(principal, admin))
            .map(admin_json)
            .collect::<Vec<_>>()
    }))
}

pub(super) async fn create_admin(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let username = get_str(input, "username")?.trim();
    if !(3..=64).contains(&username.len()) {
        return Err(ActionError::bad_request(
            "username must be between 3 and 64 characters",
        ));
    }
    let password = get_str(input, "password")?;
    if !(8..=256).contains(&password.len()) {
        return Err(ActionError::bad_request(
            "password must be between 8 and 256 characters",
        ));
    }
    let permissions = parse_permissions(input, true)?.unwrap_or_default();
    ensure_grantable(principal, &permissions)?;
    let admin = state
        .store
        .create_panel_admin(username, password, &permissions, now)
        .await
        .map_err(panel_error)?;
    Ok(json!({ "admin": admin_json(&admin) }))
}

pub(super) async fn update_admin(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let admin_id = get_u64(input, "admin_id")?;
    target_admin(state, principal, admin_id).await?;
    let permissions = parse_permissions(input, false)?;
    let disabled = input.get("disabled").and_then(Value::as_bool);
    if permissions.is_none() && disabled.is_none() {
        return Err(ActionError::bad_request(
            "provide `permissions` or `disabled` to update",
        ));
    }
    if let Some(permissions) = &permissions {
        ensure_grantable(principal, permissions)?;
    }
    let admin = state
        .store
        .update_panel_admin(admin_id, permissions.as_deref(), disabled)
        .await
        .map_err(panel_error)?
        .ok_or_else(|| ActionError::not_found("panel admin not found or protected"))?;
    Ok(json!({ "admin": admin_json(&admin) }))
}

pub(super) async fn reset_password(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let admin_id = get_u64(input, "admin_id")?;
    target_admin(state, principal, admin_id).await?;
    let password = get_str(input, "new_password")?;
    if !(8..=256).contains(&password.len()) {
        return Err(ActionError::bad_request(
            "password must be between 8 and 256 characters",
        ));
    }
    if !state
        .store
        .reset_panel_admin_password(admin_id, password, now)
        .await
        .map_err(panel_error)?
    {
        return Err(ActionError::not_found("panel admin not found or protected"));
    }
    Ok(json!({ "admin_id": admin_id, "password_reset": true, "tokens_revoked": true }))
}

pub(super) async fn delete_admin(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let admin_id = get_u64(input, "admin_id")?;
    if admin_id == principal.user_id {
        return Err(ActionError::bad_request(
            "you cannot delete your own panel admin account",
        ));
    }
    target_admin(state, principal, admin_id).await?;
    if !state
        .store
        .delete_panel_admin(admin_id)
        .await
        .map_err(panel_error)?
    {
        return Err(ActionError::not_found("panel admin not found or protected"));
    }
    Ok(json!({ "admin_id": admin_id, "deleted": true }))
}

pub(super) async fn list_tokens(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let admin_id = get_u64(input, "admin_id")?;
    target_admin(state, principal, admin_id).await?;
    let tokens = state
        .store
        .list_api_tokens(admin_id)
        .await
        .map_err(panel_error)?;
    Ok(json!({
        "admin_id": admin_id,
        "tokens": tokens.iter().map(|token| json!({
            "token_id": token.id,
            "name": token.name,
            "created_at": token.created_at,
            "last_used_at": token.last_used_at,
            "expires_at": token.expires_at,
            "revoked": token.revoked,
        })).collect::<Vec<_>>()
    }))
}

pub(super) async fn revoke_tokens(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let admin_id = get_u64(input, "admin_id")?;
    target_admin(state, principal, admin_id).await?;
    let ids = super::token_ids(input)?;
    let revoked = state
        .store
        .revoke_api_tokens(admin_id, &ids)
        .await
        .map_err(panel_error)?;
    Ok(json!({ "admin_id": admin_id, "revoked": revoked, "token_ids": ids }))
}
