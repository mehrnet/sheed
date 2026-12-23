//! Shared control-protocol-aligned input validation for protocol inbounds.

use serde_json::Value;

use super::ActionError;

pub(super) fn validate_control_free_text<'a>(
    value: &'a Value,
    label: &str,
) -> Result<&'a str, ActionError> {
    let text = value
        .as_str()
        .ok_or_else(|| ActionError::bad_request(format!("{label} must be a string")))?;
    if text.chars().any(char::is_control) {
        return Err(ActionError::bad_request(format!(
            "{label} must not contain control characters"
        )));
    }
    Ok(text)
}

pub(super) fn validate_optional_text_fields(
    settings: &Value,
    fields: &[&str],
    label: &str,
) -> Result<(), ActionError> {
    for field in fields {
        if let Some(value) = settings.get(field) {
            validate_control_free_text(value, &format!("{label} `{field}`"))?;
        }
    }
    Ok(())
}

pub(super) fn validate_string_list(
    value: Option<&Value>,
    label: &str,
    require_non_empty: bool,
) -> Result<(), ActionError> {
    let Some(value) = value else {
        return Ok(());
    };
    let values = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request(format!("{label} must be an array")))?;
    for entry in values {
        let text = validate_control_free_text(entry, &format!("{label} entry"))?;
        if require_non_empty && text.trim().is_empty() {
            return Err(ActionError::bad_request(format!(
                "{label} entries must not be empty"
            )));
        }
    }
    Ok(())
}

pub(super) fn validate_dns_list(
    settings: &Value,
    label: &str,
    require_ips: bool,
) -> Result<(), ActionError> {
    let Some(dns) = settings.get("dns") else {
        return Ok(());
    };
    let entries = dns
        .as_array()
        .ok_or_else(|| ActionError::bad_request(format!("{label} `dns` must be an array")))?;
    for entry in entries {
        let text = validate_control_free_text(entry, &format!("{label} `dns` entry"))?;
        if text.trim().is_empty() {
            return Err(ActionError::bad_request(format!(
                "{label} `dns` entries must not be empty"
            )));
        }
        if require_ips {
            text.parse::<std::net::IpAddr>().map_err(|_| {
                ActionError::bad_request(format!(
                    "{label} `dns` entry `{text}` must be an IP address"
                ))
            })?;
        }
    }
    Ok(())
}

pub(super) fn validate_port(settings: &Value, label: &str) -> Result<u16, ActionError> {
    settings
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port > 0)
        .ok_or_else(|| {
            ActionError::bad_request(format!("{label} settings need `port` between 1 and 65535"))
        })
}

pub(super) fn validate_username_field(username: &str, label: &str) -> Result<(), ActionError> {
    if username.len() > 64
        || !username
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "_-@.".contains(ch))
    {
        return Err(ActionError::bad_request(format!(
            "{label} username {username} contains unsupported characters"
        )));
    }
    Ok(())
}

pub(super) fn validate_password_text(
    password: &str,
    label: &str,
    username: &str,
) -> Result<(), ActionError> {
    if password.len() > 128 || password.chars().any(char::is_control) {
        return Err(ActionError::bad_request(format!(
            "{label} password for {username} is invalid"
        )));
    }
    Ok(())
}

pub(super) fn validate_password_field(
    password: Option<&Value>,
    label: &str,
    username: &str,
) -> Result<(), ActionError> {
    let password = password.and_then(Value::as_str).ok_or_else(|| {
        ActionError::bad_request(format!("{label} user {username} needs a password"))
    })?;
    validate_password_text(password, label, username)
}
