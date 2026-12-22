//! Panel-admin management actions. Access is controlled by permission scopes.

use crate::api::{ActionSpec, Choice, Confirm, DangerLevel, Field, FieldKind, Principal};
use serde_json::{Map, Value, json};

use super::{ActionError, ActionInput, ApiState, store_error};
use crate::store::PanelAdminSummary;

fn permission_field(name: &str, required: bool) -> Field {
    let mut field = Field::new(name, "All-data scopes", FieldKind::MultiSelect)
        .description("Select the exact panel actions this admin may use.");
    field.required = required;
    field.choices = crate::panel::actions::permission_scopes()
        .into_iter()
        .map(|scope| Choice {
            value: scope.id.to_owned(),
            label: format!("{} — {}", scope.group, scope.label),
        })
        .collect();
    field
}

fn own_permission_field(required: bool) -> Field {
    let mut field = Field::new("own_permissions", "Own-data scopes", FieldKind::MultiSelect)
        .description("Scopes limited to subscription users this admin owns.");
    field.required = required;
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
                own_permission_field(false),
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
                own_permission_field(false),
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
    ]
}

fn admin_json(admin: &PanelAdminSummary) -> Value {
    json!({
        "admin_id": admin.admin_id,
        "username": admin.username,
        "role": admin.role,
        "disabled": admin.disabled,
        "permissions": admin.permissions,
        "own_permissions": admin.own_permissions,
        "created_at": admin.created_at,
        "password_changed_at": admin.password_changed_at,
        "mfa_enabled": admin.mfa_enabled,
    })
}

fn panel_error(error: crate::store::StoreError) -> ActionError {
    match error {
        crate::store::StoreError::Conflict(message) => ActionError::conflict(message),
        crate::store::StoreError::NoSuchAccount(id) => {
            ActionError::not_found(format!("panel admin {id} does not exist"))
        }
        crate::store::StoreError::Auth(message) => ActionError::bad_request(message),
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
        if !crate::panel::actions::known_permission_scope(permission) {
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

fn parse_own_permissions(input: &Map<String, Value>) -> Result<Option<Vec<String>>, ActionError> {
    let Some(value) = input.get("own_permissions") else {
        return Ok(None);
    };
    let array = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request("`own_permissions` must be an array"))?;
    let mut permissions = Vec::with_capacity(array.len());
    for item in array {
        let permission = item
            .as_str()
            .ok_or_else(|| ActionError::bad_request("own permission scopes must be strings"))?;
        if !crate::panel::actions::known_ownable_permission_scope(permission) {
            return Err(ActionError::bad_request(format!(
                "`{permission}` cannot be granted as an own-data scope"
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
        if !principal.can_all(permission) {
            return Err(ActionError::bad_request(format!(
                "you cannot grant all-data permission scope `{permission}` that you do not hold"
            )));
        }
    }
    Ok(())
}

fn ensure_grantable_own(principal: &Principal, permissions: &[String]) -> Result<(), ActionError> {
    if principal.is_owner() {
        return Ok(());
    }
    for permission in permissions {
        if !principal.can(permission) {
            return Err(ActionError::bad_request(format!(
                "you cannot grant own-data permission scope `{permission}` that you do not hold"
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
        || (admin
            .permissions
            .iter()
            .all(|permission| principal.can_all(permission))
            && admin
                .own_permissions
                .iter()
                .all(|permission| principal.can(permission)))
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
    let username = input.get_str("username")?.trim();
    if !(3..=64).contains(&username.len()) {
        return Err(ActionError::bad_request(
            "username must be between 3 and 64 characters",
        ));
    }
    let password = input.get_str("password")?;
    if !(8..=256).contains(&password.len()) {
        return Err(ActionError::bad_request(
            "password must be between 8 and 256 characters",
        ));
    }
    let permissions = parse_permissions(input, true)?.unwrap_or_default();
    let own_permissions = parse_own_permissions(input)?.unwrap_or_default();
    ensure_grantable(principal, &permissions)?;
    ensure_grantable_own(principal, &own_permissions)?;
    let admin = state
        .store
        .create_panel_admin(username, password, &permissions, &own_permissions, now)
        .await
        .map_err(panel_error)?;
    Ok(json!({ "admin": admin_json(&admin) }))
}

pub(super) async fn update_admin(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let admin_id = input.get_u64("admin_id")?;
    target_admin(state, principal, admin_id).await?;
    let permissions = parse_permissions(input, false)?;
    let own_permissions = parse_own_permissions(input)?;
    let disabled = input.get("disabled").and_then(Value::as_bool);
    if permissions.is_none() && own_permissions.is_none() && disabled.is_none() {
        return Err(ActionError::bad_request(
            "provide `permissions`, `own_permissions`, or `disabled` to update",
        ));
    }
    if let Some(permissions) = &permissions {
        ensure_grantable(principal, permissions)?;
    }
    if let Some(own_permissions) = &own_permissions {
        ensure_grantable_own(principal, own_permissions)?;
    }
    let admin = state
        .store
        .update_panel_admin(
            admin_id,
            permissions.as_deref(),
            own_permissions.as_deref(),
            disabled,
        )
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
    let admin_id = input.get_u64("admin_id")?;
    target_admin(state, principal, admin_id).await?;
    let password = input.get_str("new_password")?;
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
    let admin_id = input.get_u64("admin_id")?;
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
