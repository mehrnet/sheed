//! Owner TOTP enrollment actions.

use crate::api::Principal;
use serde_json::{Value, json};

use super::{ActionError, ActionInput, ApiState, store_error};

pub(super) async fn enroll(
    state: &ApiState,
    principal: &Principal,
    _input: &serde_json::Map<String, Value>,
    _now: u64,
) -> Result<Value, ActionError> {
    let current = state
        .store
        .totp_state(principal.user_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("account is not available"))?;
    if current.enabled {
        return Err(ActionError::bad_request(
            "disable the current authenticator before enrolling a new one",
        ));
    }
    let secret = crate::panel::totp::generate_secret();
    state
        .store
        .set_totp_secret(principal.user_id, &secret)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "secret": secret,
        "otpauth_url": crate::panel::totp::otpauth_url(&secret, &principal.username),
        "enabled": false,
        "next_step": "call account.mfa.enable with a six-digit code",
    }))
}

pub(super) async fn enable(
    state: &ApiState,
    principal: &Principal,
    input: &serde_json::Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let code = input.get_str("code")?;
    let current = state
        .store
        .totp_state(principal.user_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("account is not available"))?;
    let secret = current
        .secret
        .ok_or_else(|| ActionError::bad_request("call account.mfa.enroll first"))?;
    let Some(step) = crate::panel::totp::verify(&secret, code, now, current.last_step)
        .map_err(|error| ActionError::bad_request(error.to_string()))?
    else {
        return Err(ActionError::bad_request("invalid authenticator code"));
    };
    if !state
        .store
        .accept_totp_step(principal.user_id, step)
        .await
        .map_err(store_error)?
    {
        return Err(ActionError::bad_request(
            "authenticator code was already used",
        ));
    }
    state
        .store
        .enable_totp(principal.user_id)
        .await
        .map_err(store_error)?;
    Ok(json!({ "enabled": true }))
}

pub(super) async fn disable(
    state: &ApiState,
    principal: &Principal,
    input: &serde_json::Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let code = input.get_str("code")?;
    let current = state
        .store
        .totp_state(principal.user_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("account is not available"))?;
    if !current.enabled {
        return Err(ActionError::bad_request("authenticator is not enabled"));
    }
    let secret = current
        .secret
        .ok_or_else(|| ActionError::bad_request("authenticator secret is missing"))?;
    let Some(step) = crate::panel::totp::verify(&secret, code, now, current.last_step)
        .map_err(|error| ActionError::bad_request(error.to_string()))?
    else {
        return Err(ActionError::bad_request("invalid authenticator code"));
    };
    if !state
        .store
        .accept_totp_step(principal.user_id, step)
        .await
        .map_err(store_error)?
    {
        return Err(ActionError::bad_request(
            "authenticator code was already used",
        ));
    }
    state
        .store
        .disable_totp(principal.user_id)
        .await
        .map_err(store_error)?;
    Ok(json!({ "enabled": false }))
}
