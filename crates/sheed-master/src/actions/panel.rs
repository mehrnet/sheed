//! Panel-account management actions. Access is controlled by permission scopes.

use serde_json::{Map, Value, json};
use sheed_api::{ActionSpec, Choice, Confirm, DangerLevel, Field, FieldKind, Principal};

use super::{ActionError, ApiState, get_str, get_u64, store_error};
use sheed_store::PanelUserSummary;

fn permission_field(name: &str, required: bool) -> Field {
    let mut field = Field::new(name, "Permission scopes", FieldKind::MultiSelect)
        .description("Select the exact panel actions this account may use.");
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
            "panel.users.list",
            "List panel users",
            "List panel accounts and their exact permission scopes.",
            "panel",
            vec!["panel.users.read".into()],
            vec![],
        )
        .safe()
        .audit_read()
        .result("Panel accounts."),
        ActionSpec::new(
            "panel.users.create",
            "Create panel user",
            "Create a scoped panel account that can sign in with a password.",
            "panel",
            vec!["panel.users.read".into(), "panel.users.write".into()],
            vec![
                Field::new("username", "Username", FieldKind::String).required(),
                Field::new("password", "Password", FieldKind::Secret).required(),
                permission_field("permissions", true),
            ],
        )
        .danger(DangerLevel::Warning)
        .confirm(
            Confirm::new(
                "Create this panel account?",
                "The account receives only the selected permission scopes.",
            )
            .confirm_label("Create account"),
        )
        .result("The new panel account and its scopes."),
        ActionSpec::new(
            "panel.users.update",
            "Update panel user",
            "Replace an account's permission scopes or disable the account. The owner is protected.",
            "panel",
            vec!["panel.users.read".into(), "panel.users.write".into()],
            vec![
                Field::new("user_id", "User ID", FieldKind::Integer)
                    .required()
                    .min(1),
                permission_field("permissions", false),
                Field::new("disabled", "Disabled", FieldKind::Boolean).advanced(),
            ],
        )
        .danger(DangerLevel::Warning)
        .result("The updated panel account."),
        ActionSpec::new(
            "panel.users.password.reset",
            "Reset panel password",
            "Set a new password for a scoped account and revoke every existing token for it.",
            "panel",
            vec!["panel.users.read".into(), "panel.users.write".into()],
            vec![
                Field::new("user_id", "User ID", FieldKind::Integer)
                    .required()
                    .min(1),
                Field::new("new_password", "New password", FieldKind::Secret).required(),
            ],
        )
        .danger(DangerLevel::Warning)
        .confirm(
            Confirm::new(
                "Reset this password?",
                "All API tokens and login sessions for the account are revoked immediately.",
            )
            .confirm_label("Reset password"),
        )
        .result("Password reset and tokens revoked."),
        ActionSpec::new(
            "panel.users.delete",
            "Delete panel user",
            "Delete a scoped account and all of its tokens. The owner is protected.",
            "panel",
            vec!["panel.users.read".into(), "panel.users.write".into()],
            vec![
                Field::new("user_id", "User ID", FieldKind::Integer)
                    .required()
                    .min(1),
            ],
        )
        .danger(DangerLevel::Danger)
        .confirm(
            Confirm::new(
                "Delete this panel account?",
                "The account and all of its API tokens are removed. This cannot be undone.",
            )
            .confirm_label("Delete account")
            .danger(DangerLevel::Danger),
        )
        .result("Account deleted."),
        ActionSpec::new(
            "panel.tokens.list",
            "List panel tokens",
            "List API tokens for one panel account, without the raw bearer values.",
            "panel",
            vec!["panel.users.read".into()],
            vec![
                Field::new("user_id", "User ID", FieldKind::Integer)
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
            "Revoke selected API tokens belonging to one panel account.",
            "panel",
            vec!["panel.users.read".into(), "panel.users.write".into()],
            vec![
                Field::new("user_id", "User ID", FieldKind::Integer)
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

fn user_json(user: &PanelUserSummary) -> Value {
    json!({
        "user_id": user.user_id,
        "username": user.username,
        "role": user.role,
        "disabled": user.disabled,
        "permissions": user.permissions,
        "created_at": user.created_at,
        "password_changed_at": user.password_changed_at,
        "mfa_enabled": user.mfa_enabled,
    })
}

fn panel_error(error: sheed_store::StoreError) -> ActionError {
    match error {
        sheed_store::StoreError::Conflict(message) => ActionError::conflict(message),
        sheed_store::StoreError::NoSuchAccount(id) => {
            ActionError::not_found(format!("panel user {id} does not exist"))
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

fn manageable(principal: &Principal, user: &PanelUserSummary) -> bool {
    if user.role == "owner" {
        return false;
    }
    principal.is_owner()
        || user
            .permissions
            .iter()
            .all(|permission| principal.can(permission))
}

async fn target_user(
    state: &ApiState,
    principal: &Principal,
    user_id: u64,
) -> Result<PanelUserSummary, ActionError> {
    let user = state
        .store
        .panel_user(user_id)
        .await
        .map_err(panel_error)?
        .ok_or_else(|| ActionError::not_found("panel user not found"))?;
    if !manageable(principal, &user) {
        return Err(ActionError::not_found("panel user not found or protected"));
    }
    Ok(user)
}

pub(super) async fn list_users(
    state: &ApiState,
    principal: &Principal,
) -> Result<Value, ActionError> {
    let users = state.store.list_panel_users().await.map_err(panel_error)?;
    Ok(json!({
        "users": users
            .iter()
            .filter(|user| principal.is_owner() || manageable(principal, user))
            .map(user_json)
            .collect::<Vec<_>>()
    }))
}

pub(super) async fn create_user(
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
    let user = state
        .store
        .create_panel_user(username, password, &permissions, now)
        .await
        .map_err(panel_error)?;
    Ok(json!({ "user": user_json(&user) }))
}

pub(super) async fn update_user(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let user_id = get_u64(input, "user_id")?;
    target_user(state, principal, user_id).await?;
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
    let user = state
        .store
        .update_panel_user(user_id, permissions.as_deref(), disabled)
        .await
        .map_err(panel_error)?
        .ok_or_else(|| ActionError::not_found("panel user not found or protected"))?;
    Ok(json!({ "user": user_json(&user) }))
}

pub(super) async fn reset_password(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let user_id = get_u64(input, "user_id")?;
    target_user(state, principal, user_id).await?;
    let password = get_str(input, "new_password")?;
    if !(8..=256).contains(&password.len()) {
        return Err(ActionError::bad_request(
            "password must be between 8 and 256 characters",
        ));
    }
    if !state
        .store
        .reset_panel_user_password(user_id, password, now)
        .await
        .map_err(panel_error)?
    {
        return Err(ActionError::not_found("panel user not found or protected"));
    }
    Ok(json!({ "user_id": user_id, "password_reset": true, "tokens_revoked": true }))
}

pub(super) async fn delete_user(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let user_id = get_u64(input, "user_id")?;
    if user_id == principal.user_id {
        return Err(ActionError::bad_request(
            "you cannot delete your own panel account",
        ));
    }
    target_user(state, principal, user_id).await?;
    if !state
        .store
        .delete_panel_user(user_id)
        .await
        .map_err(panel_error)?
    {
        return Err(ActionError::not_found("panel user not found or protected"));
    }
    Ok(json!({ "user_id": user_id, "deleted": true }))
}

pub(super) async fn list_tokens(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let user_id = get_u64(input, "user_id")?;
    target_user(state, principal, user_id).await?;
    let tokens = state
        .store
        .list_api_tokens(user_id)
        .await
        .map_err(panel_error)?;
    Ok(json!({
        "user_id": user_id,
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
    let user_id = get_u64(input, "user_id")?;
    target_user(state, principal, user_id).await?;
    let ids = super::token_ids(input)?;
    let revoked = state
        .store
        .revoke_api_tokens(user_id, &ids)
        .await
        .map_err(panel_error)?;
    Ok(json!({ "user_id": user_id, "revoked": revoked, "token_ids": ids }))
}
