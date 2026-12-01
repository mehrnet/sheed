//! API-token actions and previews.

use serde_json::{Map, Value, json};
use sheed_api::Principal;

use super::{ActionError, ApiState, preview_json, store_error};

pub(super) async fn create(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let name = input.get("name").and_then(Value::as_str).unwrap_or("cli");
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
    let token = state
        .store
        .create_api_token(principal.user_id, name, now, expires_at)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "token": token,
        "name": name,
        "expires_at": expires_at,
        "shown_once": true
    }))
}

pub(super) fn preview(input: &Map<String, Value>) -> Value {
    let name = input.get("name").and_then(Value::as_str).unwrap_or("cli");
    let days = input
        .get("expires_in_days")
        .and_then(Value::as_u64)
        .unwrap_or(90);
    preview_json(
        "access.token.create",
        &format!("API token `{name}` will be created."),
        "The raw token is shown once and cannot be retrieved later.",
        json!([]),
        vec!["Store the token securely; it will not be shown again.".into()],
        json!({"name": name, "expires_in_days": days}),
    )
}
