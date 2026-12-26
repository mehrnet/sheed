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

pub(crate) fn validate_wireguard_key(value: &str, label: &str) -> Result<(), ActionError> {
    crate::validation::wireguard_key(value, label).map_err(ActionError::bad_request)
}

pub(crate) fn validate_wireguard_cidrs(
    value: &str,
    label: &str,
    allow_list: bool,
) -> Result<(), ActionError> {
    crate::validation::wireguard_cidrs(value, label, allow_list).map_err(ActionError::bad_request)
}

/// Shared panel/login username validation. Runs before rate-limit keys or
/// journal attribution so malformed input cannot grow limiter state or logs.
pub fn validate_panel_username(username: &str) -> Result<(), &'static str> {
    if !(3..=64).contains(&username.len()) {
        return Err("username must be between 3 and 64 characters");
    }
    if username.chars().any(char::is_control) {
        return Err("username must not contain control characters");
    }
    Ok(())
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
    if password.is_empty() || password.len() > 128 || password.chars().any(char::is_control) {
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

/// Validate a token that is written verbatim after a directive name in a
/// generated client configuration.
pub(super) fn validate_config_token(
    settings: &Value,
    field: &str,
    label: &str,
) -> Result<(), ActionError> {
    let Some(value) = settings.get(field) else {
        return Ok(());
    };
    let text = validate_control_free_text(value, &format!("{label} `{field}`"))?;
    if text.is_empty() || text.len() > 128 || text.chars().any(char::is_whitespace) {
        return Err(ActionError::bad_request(format!(
            "{label} `{field}` must be a 1-128 character token without whitespace"
        )));
    }
    Ok(())
}

/// Validate an embedded PEM/static-key block so admin-supplied material cannot
/// close an inline tag or inject extra OpenVPN directives.
pub(crate) fn validate_embedded_pem(
    value: &str,
    marker: &str,
    label: &str,
) -> Result<(), ActionError> {
    if value.len() > 128 * 1024
        || value.contains("</")
        || value
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(ActionError::bad_request(format!(
            "{label} contains invalid characters"
        )));
    }
    let begin = format!("-----BEGIN {marker}-----");
    let end = format!("-----END {marker}-----");
    let mut in_body = false;
    let mut saw_block = false;
    let mut ended = false;
    for raw in value.trim().lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if ended {
            return Err(ActionError::bad_request(format!(
                "{label} has trailing content after its PEM block"
            )));
        }
        if !saw_block && line.starts_with('#') {
            continue;
        }
        if line.starts_with("-----BEGIN ") {
            if saw_block || in_body || line != begin {
                return Err(ActionError::bad_request(format!(
                    "{label} is not a valid {marker} PEM block"
                )));
            }
            saw_block = true;
            in_body = true;
            continue;
        }
        if line.starts_with("-----END ") {
            if !in_body || line != end {
                return Err(ActionError::bad_request(format!(
                    "{label} is not a valid {marker} PEM block"
                )));
            }
            in_body = false;
            ended = true;
            continue;
        }
        if !in_body
            || line.len() > 4096
            || !line
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '-' | '_'))
        {
            return Err(ActionError::bad_request(format!(
                "{label} is not a valid {marker} PEM block"
            )));
        }
    }
    if !saw_block || in_body || !ended {
        return Err(ActionError::bad_request(format!(
            "{label} is not a valid {marker} PEM block"
        )));
    }
    Ok(())
}

/// Validate AmneziaWG obfuscation fields wherever they can be supplied.
pub(crate) fn validate_amneziawg_fields(
    container: &serde_json::Map<String, Value>,
    label: &str,
) -> Result<(), ActionError> {
    for (lower, upper) in [
        ("jc", "Jc"),
        ("jmin", "Jmin"),
        ("jmax", "Jmax"),
        ("s1", "S1"),
        ("s2", "S2"),
    ] {
        if container.contains_key(lower) && container.contains_key(upper) {
            return Err(ActionError::bad_request(format!(
                "{label} must not supply both `{lower}` and `{upper}`"
            )));
        }
        for field in [lower, upper] {
            let Some(value) = container.get(field) else {
                continue;
            };
            let number = value.as_u64().filter(|value| *value <= u64::from(u32::MAX));
            if number.is_none() {
                return Err(ActionError::bad_request(format!(
                    "{label} `{field}` must be an integer between 0 and {}",
                    u32::MAX
                )));
            }
        }
    }
    for (lower, upper) in [("h1", "H1"), ("h2", "H2"), ("h3", "H3"), ("h4", "H4")] {
        if container.contains_key(lower) && container.contains_key(upper) {
            return Err(ActionError::bad_request(format!(
                "{label} must not supply both `{lower}` and `{upper}`"
            )));
        }
        for field in [lower, upper] {
            let Some(value) = container.get(field) else {
                continue;
            };
            let valid = match value {
                Value::Number(number) => number
                    .as_u64()
                    .is_some_and(|value| value <= u64::from(u32::MAX)),
                Value::String(text) => {
                    !text.trim().is_empty()
                        && text.len() <= 64
                        && !text.chars().any(|ch| ch.is_control() || ch.is_whitespace())
                }
                _ => false,
            };
            if !valid {
                return Err(ActionError::bad_request(format!(
                    "{label} `{field}` must be an integer or a non-empty control-free string"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_password_text;

    #[test]
    fn empty_passwords_are_rejected() {
        assert!(validate_password_text("", "OpenVPN", "alice").is_err());
        assert!(validate_password_text("secret", "OpenVPN", "alice").is_ok());
    }
}

#[cfg(test)]
mod username_tests {
    use super::*;

    #[test]
    fn panel_usernames_reject_short_long_and_control_input() {
        assert!(validate_panel_username("root").is_ok());
        assert!(validate_panel_username("alice-ops_1@example").is_ok());
        assert!(validate_panel_username("ab").is_err());
        assert!(validate_panel_username(&"a".repeat(65)).is_err());
        assert!(validate_panel_username("alice\ninjected").is_err());
        assert!(validate_panel_username("alice\u{7f}").is_err());
    }
}
