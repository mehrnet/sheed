//! Trojan inbound validation.

use crate::store::InboundUserInput;
use serde_json::Value;

use super::ActionError;
use super::validate::{validate_password_text, validate_port, validate_username_field};

pub(super) fn validate_trojan(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    validate_port(settings, "Trojan")?;
    let xray_engine = crate::xray_config::uses_xray_engine("trojan", settings);
    if !xray_engine && settings.get("transport").and_then(Value::as_str) != Some("websocket") {
        return Err(ActionError::bad_request(
            "Trojan settings need `transport` = `websocket`",
        ));
    }
    if !xray_engine {
        let ws_value = settings
            .get("ws")
            .ok_or_else(|| ActionError::bad_request("Trojan settings need a `ws` object"))?;
        let ws_transport: crate::control::WsTransport = serde_json::from_value(ws_value.clone())
            .map_err(|error| {
                ActionError::bad_request(format!("invalid Trojan `ws` settings: {error}"))
            })?;
        ws_transport.validate().map_err(ActionError::bad_request)?;
        let ws = ws_value
            .as_object()
            .ok_or_else(|| ActionError::bad_request("Trojan settings need a `ws` object"))?;
        let host = ws
            .get("host")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| ActionError::bad_request("Trojan ws.host is required"))?;
        if host.chars().any(char::is_whitespace) || host.contains(';') {
            return Err(ActionError::bad_request(
                "Trojan ws.host must not contain whitespace or ';'",
            ));
        }
        let path = ws
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| value.starts_with('/'))
            .ok_or_else(|| ActionError::bad_request("Trojan ws.path must start with '/'"))?;
        if path.chars().any(char::is_whitespace) || path.contains(';') {
            return Err(ActionError::bad_request(
                "Trojan ws.path must not contain whitespace or ';'",
            ));
        }
        if ws
            .get("client_port")
            .and_then(Value::as_u64)
            .is_none_or(|port| !(1..=u16::MAX as u64).contains(&port))
        {
            return Err(ActionError::bad_request(
                "Trojan ws.client_port must be between 1 and 65535",
            ));
        }
        if let Some(listen) = ws.get("listen").and_then(Value::as_str)
            && listen.chars().any(char::is_whitespace)
        {
            return Err(ActionError::bad_request(
                "Trojan ws.listen must not contain whitespace",
            ));
        }
    }
    if let Some(fallback) = settings.get("fallback") {
        let fallback = fallback
            .as_object()
            .ok_or_else(|| ActionError::bad_request("Trojan fallback must be an object"))?;
        let fallback_host = fallback
            .get("host")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request("Trojan fallback.host is required when fallback is set")
            })?;
        if fallback_host.chars().any(char::is_control) {
            return Err(ActionError::bad_request(
                "Trojan fallback.host must not contain control characters",
            ));
        }
        if fallback
            .get("port")
            .and_then(Value::as_u64)
            .is_none_or(|port| !(1..=u16::MAX as u64).contains(&port))
        {
            return Err(ActionError::bad_request(
                "Trojan fallback.port must be between 1 and 65535",
            ));
        }
    }

    let mut usernames = std::collections::BTreeSet::new();
    let mut passwords = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "Trojan user {} needs credentials.username",
                    user.subscription_id
                ))
            })?;
        validate_username_field(username, "Trojan")?;
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "duplicate Trojan username {username}"
            )));
        }
        let password = user
            .credentials
            .get("password")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "Trojan user {username} needs credentials.password"
                ))
            })?;
        validate_password_text(password, "Trojan", username)?;
        if !passwords.insert(password.to_owned()) {
            return Err(ActionError::bad_request(
                "duplicate Trojan password; each user needs a unique password",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn user(password: &str) -> InboundUserInput {
        InboundUserInput {
            subscription_id: 7,
            credentials: json!({"username": "t7", "password": password}),
            enabled: true,
        }
    }

    fn settings() -> Value {
        json!({
            "port": 8443,
            "transport": "websocket",
            "ws": {
                "host": "trojan.example.test",
                "path": "/cdn/trojan",
                "client_port": 443,
                "tls": true
            }
        })
    }

    #[test]
    fn accepts_a_cdn_websocket_inbound() {
        validate_trojan(&settings(), &[user("pw")]).unwrap();
    }

    #[test]
    fn rejects_duplicate_passwords_and_missing_ws() {
        assert!(validate_trojan(&settings(), &[user("pw"), user("pw")]).is_err());
        let mut broken = settings();
        broken.as_object_mut().unwrap().remove("ws");
        assert!(validate_trojan(&broken, &[user("pw")]).is_err());
    }
}
