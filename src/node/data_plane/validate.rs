//! Node-side validation for policies received from the panel.
//!
//! The panel validates imports before writing them, but a node must still fail
//! closed on legacy or corrupted rows instead of rendering unsafe configs.

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::Value;

use super::{DataPlaneKind, Projection};
use crate::control::{InboundSpec, OutboundSpec};

const MAX_PEM_BYTES: usize = 128 * 1024;

fn check_strings(value: &Value, label: &str, key: &str) -> Result<()> {
    match value {
        Value::String(text) => {
            let multiline = matches!(
                key,
                "ca_pem"
                    | "cert_pem"
                    | "key_pem"
                    | "client_cert_pem"
                    | "client_key_pem"
                    | "tls_crypt_key"
                    | "config"
            );
            let invalid = text
                .chars()
                .any(|ch| ch.is_control() && !(multiline && matches!(ch, '\n' | '\r' | '\t')));
            if invalid {
                bail!("{label} field `{key}` must not contain control characters");
            }
        }
        Value::Object(map) => {
            for (name, child) in map {
                check_strings(child, label, name)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                check_strings(item, label, key)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn object<'a>(settings: &'a Value, label: &str) -> Result<&'a serde_json::Map<String, Value>> {
    settings
        .as_object()
        .with_context(|| format!("{label} settings must be a JSON object"))
}

fn nonempty_string<'a>(settings: &'a Value, field: &str, label: &str) -> Result<&'a str> {
    settings
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .with_context(|| format!("{label} needs `{field}`"))
}

fn optional_string<'a>(settings: &'a Value, field: &str, label: &str) -> Result<Option<&'a str>> {
    match settings.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.as_str())),
        Some(_) => bail!("{label} `{field}` must be a string"),
    }
}

fn port(settings: &Value, label: &str) -> Result<u16> {
    let value = settings
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .filter(|value| *value > 0)
        .with_context(|| format!("{label} needs `port` between 1 and 65535"))?;
    Ok(value)
}

fn optional_u16_range(
    settings: &Value,
    field: &str,
    label: &str,
    min: u16,
    max: u16,
) -> Result<()> {
    let Some(value) = settings.get(field) else {
        return Ok(());
    };
    let valid = value
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
        .is_some_and(|value| (min..=max).contains(&value));
    if !valid {
        bail!("{label} `{field}` must be between {min} and {max}");
    }
    Ok(())
}

fn no_whitespace(value: &str, label: &str) -> Result<()> {
    if value.trim().is_empty() || value.chars().any(char::is_whitespace) || value.len() > 128 {
        bail!("{label} must be a 1-128 character token without whitespace");
    }
    Ok(())
}

fn username(value: &str, label: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "_-@.".contains(ch))
    {
        bail!("{label} username {value} contains unsupported characters");
    }
    Ok(())
}

fn token_string<'a>(settings: &'a Value, field: &str, label: &str) -> Result<Option<&'a str>> {
    let Some(value) = optional_string(settings, field, label)? else {
        return Ok(None);
    };
    no_whitespace(value, &format!("{label} `{field}`"))?;
    Ok(Some(value))
}

fn validate_pem(value: &str, marker: &str, label: &str) -> Result<()> {
    if value.len() > MAX_PEM_BYTES
        || value.contains("</")
        || value
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        bail!("{label} contains invalid characters");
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
            bail!("{label} has trailing content after its PEM block");
        }
        if !saw_block && line.starts_with('#') {
            continue;
        }
        if line.starts_with("-----BEGIN ") {
            if saw_block || in_body || line != begin {
                bail!("{label} is not a valid {marker} PEM block");
            }
            saw_block = true;
            in_body = true;
            continue;
        }
        if line.starts_with("-----END ") {
            if !in_body || line != end {
                bail!("{label} is not a valid {marker} PEM block");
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
            bail!("{label} is not a valid {marker} PEM block");
        }
    }
    if !saw_block || in_body || !ended {
        bail!("{label} is not a valid {marker} PEM block");
    }
    Ok(())
}

fn optional_pem(settings: &Value, field: &str, marker: &str, label: &str) -> Result<bool> {
    let Some(value) = settings.get(field) else {
        return Ok(false);
    };
    let text = value
        .as_str()
        .with_context(|| format!("{label} `{field}` must be a string"))?;
    if text.trim().is_empty() {
        return Ok(false);
    }
    validate_pem(text, marker, &format!("{label} `{field}`"))?;
    Ok(true)
}

fn validate_amnezia(container: &serde_json::Map<String, Value>, label: &str) -> Result<()> {
    for (lower, upper) in [
        ("jc", "Jc"),
        ("jmin", "Jmin"),
        ("jmax", "Jmax"),
        ("s1", "S1"),
        ("s2", "S2"),
    ] {
        if container.contains_key(lower) && container.contains_key(upper) {
            bail!("{label} must not supply both `{lower}` and `{upper}`");
        }
        for field in [lower, upper] {
            if let Some(value) = container.get(field)
                && value
                    .as_u64()
                    .is_none_or(|value| value > u64::from(u32::MAX))
            {
                bail!(
                    "{label} `{field}` must be an integer between 0 and {}",
                    u32::MAX
                );
            }
        }
    }
    for (lower, upper) in [("h1", "H1"), ("h2", "H2"), ("h3", "H3"), ("h4", "H4")] {
        if container.contains_key(lower) && container.contains_key(upper) {
            bail!("{label} must not supply both `{lower}` and `{upper}`");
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
                bail!("{label} `{field}` must be an integer or a control-free string");
            }
        }
    }
    Ok(())
}

fn wireguard_key(value: &str, label: &str) -> Result<()> {
    crate::validation::wireguard_key(value, label).map_err(anyhow::Error::msg)
}

fn wireguard_cidrs(value: &str, label: &str, allow_list: bool) -> Result<()> {
    crate::validation::wireguard_cidrs(value, label, allow_list).map_err(anyhow::Error::msg)
}

fn credentials(user: &crate::control::InboundUser, label: &str) -> Result<Value> {
    let value: Value = serde_json::from_str(&user.credentials).with_context(|| {
        format!(
            "{label} credentials for {} are not JSON",
            user.subscription_id
        )
    })?;
    object(&value, label)?;
    check_strings(&value, label, "credentials")?;
    Ok(value)
}

fn validate_wireguard(
    settings: &Value,
    label: &str,
    users: &[crate::control::InboundUser],
) -> Result<()> {
    object(settings, label)?;
    let interface = settings
        .get("interface")
        .and_then(Value::as_object)
        .with_context(|| format!("{label} needs an `interface` object"))?;
    let private_key = interface
        .get("private_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .with_context(|| format!("{label} needs interface.private_key"))?;
    if private_key.chars().any(char::is_control) {
        bail!("{label} interface.private_key must not contain control characters");
    }
    wireguard_key(private_key, &format!("{label} interface.private_key"))?;
    let address = interface
        .get("address")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .with_context(|| format!("{label} needs interface.address"))?;
    if address.chars().any(char::is_control) {
        bail!("{label} interface.address must not contain control characters");
    }
    wireguard_cidrs(address, &format!("{label} interface.address"), false)?;
    if let Some(port_value) = interface.get("listen_port")
        && port_value
            .as_u64()
            .is_none_or(|value| !(1..=u64::from(u16::MAX)).contains(&value))
    {
        bail!("{label} interface.listen_port is out of range");
    }
    if let Some(mtu) = interface.get("mtu")
        && mtu
            .as_u64()
            .is_none_or(|value| !(1..=u64::from(u16::MAX)).contains(&value))
    {
        bail!("{label} interface.mtu is out of range");
    }
    for field in ["dns", "post_up", "post_down"] {
        if let Some(value) = interface.get(field)
            && value
                .as_str()
                .is_none_or(|text| text.chars().any(char::is_control))
        {
            bail!("{label} interface.{field} must be a control-free string");
        }
    }
    validate_amnezia(interface, &format!("{label} interface"))?;
    for user in users {
        let value = credentials(user, label)?;
        let public_key = value
            .get("public_key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .with_context(|| {
                format!(
                    "{label} user {} needs credentials.public_key",
                    user.subscription_id
                )
            })?;
        wireguard_key(
            public_key,
            &format!("{label} user {} public_key", user.subscription_id),
        )?;
        if let Some(private_key) = value
            .get("private_key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
        {
            wireguard_key(
                private_key,
                &format!("{label} user {} private_key", user.subscription_id),
            )?;
        }
        let allowed_ips = value
            .get("allowed_ips")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .with_context(|| {
                format!(
                    "{label} user {} needs credentials.allowed_ips",
                    user.subscription_id
                )
            })?;
        wireguard_cidrs(
            allowed_ips,
            &format!("{label} user {} allowed_ips", user.subscription_id),
            true,
        )?;
        if let Some(value) = value.get("preshared_key") {
            if !value.is_null() && value.as_str().is_none() {
                bail!(
                    "{label} user {} credentials.preshared_key must be a string",
                    user.subscription_id
                );
            }
            if let Some(preshared) = value
                .as_str()
                .map(str::trim)
                .filter(|text| !text.is_empty())
            {
                wireguard_key(
                    preshared,
                    &format!("{label} user {} preshared_key", user.subscription_id),
                )?;
            }
        }
    }
    Ok(())
}

fn validate_shadowsocks(
    settings: &Value,
    label: &str,
    users: &[crate::control::InboundUser],
) -> Result<()> {
    object(settings, label)?;
    let method = settings
        .get("method")
        .and_then(Value::as_str)
        .with_context(|| format!("{label} needs `method`"))?;
    let key_len = match method {
        "2022-blake3-aes-128-gcm" => 16,
        "2022-blake3-aes-256-gcm" => 32,
        _ => bail!("{label} has unsupported Shadowsocks method"),
    };
    port(settings, label)?;
    let server_psk = nonempty_string(settings, "server_psk", label)?;
    if BASE64
        .decode(server_psk.trim())
        .map_or(true, |bytes| bytes.len() != key_len)
    {
        bail!("{label} server_psk must be base64 of {key_len} bytes");
    }
    optional_u16_range(settings, "mtu", label, 576, 9000)?;
    if let Some(listen) = optional_string(settings, "listen", label)?
        && listen.chars().any(char::is_whitespace)
    {
        bail!("{label} listen must not contain whitespace");
    }
    if let Some(transport) = optional_string(settings, "transport", label)?
        && matches!(transport, "websocket" | "ws" | "v2ray-plugin")
    {
        let ws: crate::control::WsTransport = serde_json::from_value(
            settings
                .get("ws")
                .cloned()
                .with_context(|| format!("{label} websocket settings need `ws`"))?,
        )
        .with_context(|| format!("{label} has invalid ws settings"))?;
        ws.validate().map_err(anyhow::Error::msg)?;
    }
    let mut names = BTreeSet::new();
    for user in users {
        let value = credentials(user, label)?;
        let name = value
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .with_context(|| format!("{label} user {} needs a username", user.subscription_id))?;
        username(name, label)?;
        if !names.insert(name.to_owned()) {
            bail!("{label} repeats username {name}");
        }
        let psk = value
            .get("u_psk")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .with_context(|| format!("{label} user {name} needs u_psk"))?;
        if BASE64
            .decode(psk)
            .map_or(true, |bytes| bytes.len() != key_len)
        {
            bail!("{label} user {name} u_psk must be base64 of {key_len} bytes");
        }
    }
    Ok(())
}

fn validate_hysteria2(
    settings: &Value,
    label: &str,
    users: &[crate::control::InboundUser],
) -> Result<()> {
    object(settings, label)?;
    port(settings, label)?;
    let present = |field: &str| {
        settings
            .get(field)
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty())
    };
    if (present("cert_pem") || present("key_pem")) && !(present("cert_pem") && present("key_pem")) {
        bail!("{label} cert_pem and key_pem must be set together");
    }
    if (present("cert") || present("key")) && !(present("cert") && present("key")) {
        bail!("{label} cert and key must be set together");
    }
    if !(present("cert_pem") && present("key_pem")) && !(present("cert") && present("key")) {
        bail!("{label} needs cert_pem/key_pem or cert/key");
    }
    for (field, field_label) in [("cert_pem", "certificate"), ("key_pem", "private key")] {
        if let Some(value) = settings.get(field).and_then(Value::as_str)
            && !value.trim().is_empty()
        {
            if value.contains("-----BEGIN") || value.contains("-----END") {
                let marker = if field == "key_pem" {
                    "PRIVATE KEY"
                } else {
                    "CERTIFICATE"
                };
                validate_pem(value, marker, &format!("{label} {field_label}"))?;
            } else if value.chars().any(char::is_control) {
                bail!("{label} {field} contains invalid characters");
            }
        }
    }
    if let Some(insecure) = settings.get("insecure")
        && !insecure.is_boolean()
    {
        bail!("{label} insecure must be a boolean");
    }
    if let Some(pin) = settings.get("pin_sha256") {
        let pin = pin
            .as_str()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .with_context(|| format!("{label} pin_sha256 must be a string"))?;
        if pin.len() != 64 || !pin.chars().all(|ch| ch.is_ascii_hexdigit()) {
            bail!("{label} pin_sha256 must be 64 hexadecimal characters");
        }
    }
    if let Some(obfs) = optional_string(settings, "obfs", label)? {
        if !obfs.eq_ignore_ascii_case("salamander") {
            bail!("{label} obfs must be salamander");
        }
        if settings
            .get("obfs_password")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_none_or(|value| value.is_empty())
        {
            bail!("{label} salamander obfs needs obfs_password");
        }
    } else if settings
        .get("obfs_password")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty())
    {
        bail!("{label} obfs_password requires obfs");
    }
    let mut names = BTreeSet::new();
    for user in users {
        let value = credentials(user, label)?;
        let name = value
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .with_context(|| format!("{label} user {} needs a username", user.subscription_id))?;
        username(name, label)?;
        if !names.insert(name.to_owned()) {
            bail!("{label} repeats username {name}");
        }
        if value
            .get("password")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_none_or(|password| password.is_empty())
        {
            bail!("{label} user {name} needs a password");
        }
    }
    Ok(())
}

fn validate_trojan(
    settings: &Value,
    label: &str,
    users: &[crate::control::InboundUser],
) -> Result<()> {
    object(settings, label)?;
    port(settings, label)?;
    if settings.get("transport").and_then(Value::as_str) != Some("websocket") {
        bail!("{label} needs `transport` = `websocket`");
    }
    let ws = settings
        .get("ws")
        .and_then(Value::as_object)
        .with_context(|| format!("{label} needs a `ws` object"))?;
    let host = ws
        .get("host")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|host| {
            !host.is_empty() && !host.chars().any(char::is_whitespace) && !host.contains(';')
        })
        .with_context(|| format!("{label} needs a valid ws.host"))?;
    let _ = host;
    let path = ws
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|path| {
            path.starts_with('/') && !path.chars().any(char::is_whitespace) && !path.contains(';')
        })
        .with_context(|| format!("{label} needs a valid ws.path"))?;
    let _ = path;
    let client_port = ws
        .get("client_port")
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .filter(|value| *value > 0)
        .with_context(|| format!("{label} needs a valid ws.client_port"))?;
    let _ = client_port;
    if let Some(listen) = ws.get("listen").and_then(Value::as_str)
        && listen.chars().any(char::is_whitespace)
    {
        bail!("{label} ws.listen must not contain whitespace");
    }
    if let Some(fallback) = settings.get("fallback") {
        let fallback = fallback
            .as_object()
            .with_context(|| format!("{label} fallback must be an object"))?;
        if fallback
            .get("host")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_none_or(|value| value.is_empty())
        {
            bail!("{label} fallback.host is required");
        }
        if fallback
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|value| u16::try_from(value).ok())
            .is_none_or(|value| value == 0)
        {
            bail!("{label} fallback.port is invalid");
        }
    }
    let mut names = BTreeSet::new();
    let mut passwords = BTreeSet::new();
    for user in users {
        let value = credentials(user, label)?;
        let name = value
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .with_context(|| format!("{label} user {} needs a username", user.subscription_id))?;
        username(name, label)?;
        if !names.insert(name.to_owned()) {
            bail!("{label} repeats username {name}");
        }
        let password = value
            .get("password")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|password| !password.is_empty())
            .with_context(|| format!("{label} user {name} needs a password"))?;
        if !passwords.insert(password.to_owned()) {
            bail!("{label} repeats password for {name}");
        }
    }
    Ok(())
}

fn validate_proxy(
    settings: &Value,
    label: &str,
    users: &[crate::control::InboundUser],
) -> Result<()> {
    object(settings, label)?;
    port(settings, label)?;
    if let Some(listen) = optional_string(settings, "listen", label)?
        && listen.chars().any(char::is_whitespace)
    {
        bail!("{label} listen must not contain whitespace");
    }
    let auth = optional_string(settings, "auth", label)?.unwrap_or("none");
    if !matches!(auth, "none" | "userpass") {
        bail!("{label} auth must be none or userpass");
    }
    if auth == "userpass" {
        let mut names = BTreeSet::new();
        for user in users {
            let value = credentials(user, label)?;
            let name = value
                .get("username")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .with_context(|| {
                    format!("{label} user {} needs a username", user.subscription_id)
                })?;
            username(name, label)?;
            if !names.insert(name.to_owned()) {
                bail!("{label} repeats username {name}");
            }
            if value
                .get("password")
                .and_then(Value::as_str)
                .is_none_or(|password| password.is_empty())
            {
                bail!("{label} user {name} needs a password");
            }
        }
    }
    Ok(())
}

fn validate_openvpn(
    settings: &Value,
    label: &str,
    users: &[crate::control::InboundUser],
) -> Result<()> {
    object(settings, label)?;
    port(settings, label)?;
    nonempty_string(settings, "server", label)?;
    let has_ca = optional_string(settings, "ca", label)?
        .is_some_and(|value| !value.trim().is_empty())
        || optional_pem(settings, "ca_pem", "CERTIFICATE", label)?;
    let cert_path =
        optional_string(settings, "cert", label)?.is_some_and(|value| !value.trim().is_empty());
    let cert_pem = optional_pem(settings, "cert_pem", "CERTIFICATE", label)?;
    let key_path =
        optional_string(settings, "key", label)?.is_some_and(|value| !value.trim().is_empty());
    let key_pem = optional_pem(settings, "key_pem", "PRIVATE KEY", label)?;
    if !(has_ca && (cert_path || cert_pem) && (key_path || key_pem)) {
        bail!("{label} needs ca/cert/key paths or embedded PEM material");
    }
    if let Some(value) = settings.get("tls_crypt_key") {
        let key = value
            .as_str()
            .with_context(|| format!("{label} tls_crypt_key must be a string"))?;
        if !key.trim().is_empty() {
            validate_pem(
                key,
                "OpenVPN Static key V1",
                &format!("{label} tls_crypt_key"),
            )?;
        }
    }
    for field in ["proto", "dev", "client_dev", "cipher", "auth"] {
        token_string(settings, field, label)?;
    }
    for field in ["keepalive", "ccd_netmask", "dh", "tls_crypt"] {
        if let Some(value) = optional_string(settings, field, label)?
            && value.chars().any(char::is_control)
        {
            bail!("{label} `{field}` contains control characters");
        }
    }
    for field in ["client_cert", "redirect_gateway"] {
        if let Some(value) = settings.get(field)
            && !value.is_boolean()
        {
            bail!("{label} `{field}` must be a boolean");
        }
    }
    if let Some(extra) = settings.get("extra") {
        let values = extra
            .as_array()
            .with_context(|| format!("{label} extra must be an array"))?;
        for value in values {
            if value.as_str().is_none() {
                bail!("{label} extra entries must be strings");
            }
        }
    }
    if let Some(dns) = settings.get("dns") {
        let values = dns
            .as_array()
            .with_context(|| format!("{label} dns must be an array"))?;
        if values.iter().any(|value| value.as_str().is_none()) {
            bail!("{label} dns entries must be strings");
        }
    }
    let mode = optional_string(settings, "auth_mode", label)?.unwrap_or_else(|| {
        if settings
            .get("client_cert")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "both"
        } else {
            "user_pass"
        }
    });
    if !matches!(mode, "user_pass" | "cert" | "both" | "none") {
        bail!("{label} auth_mode is invalid");
    }
    let needs_user_pass = matches!(mode, "user_pass" | "both");
    let needs_cert = matches!(mode, "cert" | "both");
    if needs_cert
        && !settings
            .get("client_cert")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        bail!("{label} auth_mode `{mode}` requires client_cert");
    }
    if mode == "none" {
        return Ok(());
    }
    let mut names = BTreeSet::new();
    for user in users {
        let value = credentials(user, label)?;
        let name = value
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .with_context(|| format!("{label} user {} needs a username", user.subscription_id))?;
        username(name, label)?;
        if !names.insert(name.to_owned()) {
            bail!("{label} repeats username {name}");
        }
        if value
            .get("ip")
            .and_then(Value::as_str)
            .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
            .is_none()
        {
            bail!("{label} user {name} needs a valid IPv4 ip");
        }
        if needs_user_pass {
            let password_ok =
                value
                    .get("password")
                    .and_then(Value::as_str)
                    .is_some_and(|password| {
                        !password.is_empty() && !password.chars().any(char::is_control)
                    });
            let hash_ok = value
                .get("password_sha256")
                .and_then(Value::as_str)
                .is_some_and(|hash| {
                    hash.len() == 64 && hash.chars().all(|ch| ch.is_ascii_hexdigit())
                });
            if !password_ok && !hash_ok {
                bail!("{label} user {name} needs password or password_sha256");
            }
        }
        if needs_cert {
            for (field, marker) in [
                ("client_cert_pem", "CERTIFICATE"),
                ("client_key_pem", "PRIVATE KEY"),
            ] {
                if let Some(pem) = value
                    .get(field)
                    .and_then(Value::as_str)
                    .filter(|value| !value.trim().is_empty())
                {
                    validate_pem(pem, marker, &format!("{label} user {name} {field}"))?;
                }
            }
        }
    }
    Ok(())
}

fn validate_l2tp(
    settings: &Value,
    label: &str,
    users: &[crate::control::InboundUser],
) -> Result<()> {
    object(settings, label)?;
    port(settings, label)?;
    let gateway = nonempty_string(settings, "gateway", label)?;
    if gateway.parse::<std::net::Ipv4Addr>().is_err() {
        bail!("{label} gateway must be a valid IPv4 address");
    }
    nonempty_string(settings, "pool", label)?;
    for field in ["bind", "ifname"] {
        if optional_string(settings, field, label)?.is_some_and(|value| value.trim().is_empty()) {
            bail!("{label} `{field}` must not be empty");
        }
    }
    if let Some(dns) = settings.get("dns") {
        let values = dns
            .as_array()
            .with_context(|| format!("{label} dns must be an array"))?;
        for value in values {
            let text = value
                .as_str()
                .with_context(|| format!("{label} dns entries must be strings"))?;
            if text.parse::<std::net::IpAddr>().is_err() {
                bail!("{label} dns entry {text} is invalid");
            }
        }
    }
    if let Some(extra) = settings.get("extra") {
        let values = extra
            .as_array()
            .with_context(|| format!("{label} extra must be an array"))?;
        if values.iter().any(|value| value.as_str().is_none()) {
            bail!("{label} extra entries must be strings");
        }
    }
    for field in ["min_mtu", "mtu", "mru", "lcp_echo_interval", "thread_count"] {
        optional_u16_range(settings, field, label, 0, u16::MAX)?;
    }
    if let Some(value) = settings.get("max_sessions")
        && value
            .as_u64()
            .is_none_or(|value| value > u64::from(u32::MAX))
    {
        bail!("{label} max_sessions is out of range");
    }
    let mut names = BTreeSet::new();
    let mut ips = BTreeSet::new();
    for user in users {
        let value = credentials(user, label)?;
        let name = value
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .with_context(|| format!("{label} user {} needs a username", user.subscription_id))?;
        username(name, label)?;
        if !names.insert(name.to_owned()) {
            bail!("{label} repeats username {name}");
        }
        if value
            .get("password")
            .and_then(Value::as_str)
            .is_none_or(|password| password.is_empty())
        {
            bail!("{label} user {name} needs a password");
        }
        let ip = value
            .get("ip")
            .and_then(Value::as_str)
            .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
            .with_context(|| format!("{label} user {name} needs a valid IPv4 ip"))?;
        if !ips.insert(ip) {
            bail!("{label} repeats IP address {ip}");
        }
    }
    Ok(())
}

fn validate_l2tp_ipsec(
    settings: &Value,
    label: &str,
    users: &[crate::control::InboundUser],
) -> Result<()> {
    validate_l2tp(settings, label, users)?;
    let ipsec = settings
        .get("ipsec")
        .and_then(Value::as_object)
        .with_context(|| format!("{label} needs an `ipsec` object"))?;
    for field in ["server_id", "psk"] {
        let value = ipsec
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .with_context(|| format!("{label} needs ipsec.{field}"))?;
        if value.chars().any(char::is_control) {
            bail!("{label} ipsec.{field} contains control characters");
        }
    }
    for field in ["proposals", "esp_proposals"] {
        if let Some(value) = ipsec.get(field) {
            let values = value
                .as_array()
                .with_context(|| format!("{label} ipsec.{field} must be an array"))?;
            if values.is_empty() {
                bail!("{label} ipsec.{field} must not be empty");
            }
            for entry in values {
                let text = entry
                    .as_str()
                    .with_context(|| format!("{label} ipsec.{field} entries must be strings"))?;
                if text.trim().is_empty() || text.chars().any(char::is_control) {
                    bail!("{label} ipsec.{field} has an invalid entry");
                }
            }
        }
    }
    Ok(())
}

fn validate_ikev2(
    settings: &Value,
    label: &str,
    users: &[crate::control::InboundUser],
) -> Result<()> {
    object(settings, label)?;
    for field in ["server_id", "pool", "cert", "key", "ca"] {
        nonempty_string(settings, field, label)?;
    }
    if let Some(dns) = settings.get("dns") {
        let values = dns
            .as_array()
            .with_context(|| format!("{label} dns must be an array"))?;
        if values.iter().any(|value| value.as_str().is_none()) {
            bail!("{label} dns entries must be strings");
        }
    }
    for field in ["proposals", "esp_proposals"] {
        if let Some(value) = settings.get(field) {
            let values = value
                .as_array()
                .with_context(|| format!("{label} {field} must be an array"))?;
            if values.is_empty() {
                bail!("{label} {field} must not be empty");
            }
            for entry in values {
                let text = entry
                    .as_str()
                    .with_context(|| format!("{label} {field} entries must be strings"))?;
                if text.trim().is_empty() || text.chars().any(char::is_control) {
                    bail!("{label} {field} has an invalid entry");
                }
            }
        }
    }
    let mut names = BTreeSet::new();
    for user in users {
        let value = credentials(user, label)?;
        let name = value
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .with_context(|| format!("{label} user {} needs a username", user.subscription_id))?;
        username(name, label)?;
        if !names.insert(name.to_owned()) {
            bail!("{label} repeats username {name}");
        }
        if value
            .get("password")
            .and_then(Value::as_str)
            .is_none_or(|password| password.is_empty())
        {
            bail!("{label} user {name} needs a password");
        }
        if let Some(address) = value
            .get("address")
            .or_else(|| value.get("ip"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|address| !address.is_empty())
        {
            let bare = address.split('/').next().unwrap_or(address);
            if bare.parse::<std::net::IpAddr>().is_err() {
                bail!("{label} user {name} has an invalid address");
            }
        }
    }
    Ok(())
}

fn validate_inbound(inbound: &InboundSpec) -> Result<()> {
    let label = format!("inbound {} ({})", inbound.id, inbound.protocol);
    if inbound.id.len() > crate::control::MAX_STRING_BYTES
        || inbound.name.len() > crate::control::MAX_STRING_BYTES
        || inbound.protocol.len() > crate::control::MAX_STRING_BYTES
        || inbound.settings.len() > crate::control::MAX_INBOUND_SETTINGS_BYTES
        || inbound.users.len() > crate::control::MAX_USERS_PER_INBOUND
    {
        bail!("{label} exceeds protocol limits");
    }
    if inbound.name.chars().any(char::is_control) {
        bail!("{label} name contains control characters");
    }
    let settings: Value = serde_json::from_str(&inbound.settings)
        .with_context(|| format!("{label} settings are not JSON"))?;
    object(&settings, &label)?;
    check_strings(&settings, &label, "")?;
    let users = &inbound.users;
    if crate::xray_config::uses_xray_engine(&inbound.protocol, &settings) {
        validate_xray(&inbound.protocol, &settings, &label, users)?;
    } else {
        match inbound.protocol.as_str() {
            "wireguard" | "amneziawg" => validate_wireguard(&settings, &label, users)?,
            "shadowsocks" => validate_shadowsocks(&settings, &label, users)?,
            "hysteria2" => validate_hysteria2(&settings, &label, users)?,
            "trojan" => validate_trojan(&settings, &label, users)?,
            "socks" | "http" | "mixed" => validate_proxy(&settings, &label, users)?,
            "openvpn" => validate_openvpn(&settings, &label, users)?,
            "l2tp" => validate_l2tp(&settings, &label, users)?,
            "l2tp-ipsec" => validate_l2tp_ipsec(&settings, &label, users)?,
            "ikev2" => validate_ikev2(&settings, &label, users)?,
            "vless" | "vmess" => validate_xray(&inbound.protocol, &settings, &label, users)?,
            other => bail!("{label} uses unsupported protocol {other}"),
        }
    }
    for user in users {
        if user.credentials.len() > crate::control::MAX_INBOUND_CREDENTIALS_BYTES {
            bail!(
                "{label} user {} credentials are too large",
                user.subscription_id
            );
        }
    }
    Ok(())
}

fn validate_xray(
    protocol: &str,
    settings: &Value,
    label: &str,
    users: &[crate::control::InboundUser],
) -> Result<()> {
    let parsed = crate::xray_config::parse_settings(protocol, settings)
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("{label} has invalid Xray settings"))?;
    let mut identities = BTreeSet::new();
    for user in users {
        let credentials: Value = serde_json::from_str(&user.credentials).with_context(|| {
            format!(
                "{label} user {} credentials are not JSON",
                user.subscription_id
            )
        })?;
        let identity = match protocol {
            "vless" | "vmess" => {
                let uuid =
                    crate::xray_config::validate_user(&credentials).map_err(anyhow::Error::msg)?;
                uuid.to_ascii_lowercase()
            }
            "trojan" => {
                credential_field(&credentials, "password", label, user)?.to_ascii_lowercase()
            }
            "shadowsocks" => credential_field(&credentials, "u_psk", label, user)?,
            "socks" | "http" | "mixed" => {
                if parsed.proxy_auth_userpass {
                    let username = credential_field(&credentials, "username", label, user)?;
                    let _ = credential_field(&credentials, "password", label, user)?;
                    username
                } else {
                    continue;
                }
            }
            other => bail!("{label} uses unsupported Xray protocol {other}"),
        };
        if !identities.insert(identity.clone()) {
            bail!("{label} repeats Xray credential {identity}");
        }
    }
    Ok(())
}

fn credential_field(
    credentials: &Value,
    field: &str,
    label: &str,
    user: &crate::control::InboundUser,
) -> Result<String> {
    credentials
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "{label} user {} needs credentials.{field}",
                user.subscription_id
            )
        })
}

fn validate_outbound(outbound: &OutboundSpec) -> Result<()> {
    let label = format!("outbound {} ({})", outbound.id, outbound.protocol);
    if outbound.settings.len() > crate::control::MAX_OUTBOUND_SETTINGS_BYTES {
        bail!("{label} settings are too large");
    }
    let settings: Value = serde_json::from_str(&outbound.settings)
        .with_context(|| format!("{label} settings are not JSON"))?;
    let map = object(&settings, &label)?;
    check_strings(&settings, &label, "")?;
    match outbound.protocol.as_str() {
        "direct" => {}
        "wireguard" | "amneziawg" => {
            let device = nonempty_string(&settings, "device", &label)?;
            if device.len() > 15
                || !device
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
            {
                bail!("{label} device is not a safe interface name");
            }
            if let Some(gateway) = optional_string(&settings, "gateway", &label)?
                && gateway.chars().any(char::is_control)
            {
                bail!("{label} gateway contains control characters");
            }
            let private = map
                .get("private_key")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .or_else(|| {
                    map.get("interface")
                        .and_then(Value::as_object)
                        .and_then(|interface| interface.get("private_key"))
                        .and_then(Value::as_str)
                        .filter(|value| !value.trim().is_empty())
                })
                .with_context(|| format!("{label} needs private_key"))?;
            wireguard_key(private, &format!("{label} private_key"))?;
            let validate_interface = |value: &Value, prefix: &str| -> Result<()> {
                if let Some(interface) = value.as_object() {
                    if let Some(address) = interface.get("address") {
                        match address {
                            Value::String(text) => {
                                wireguard_cidrs(text, &format!("{prefix} address"), true)?;
                            }
                            Value::Array(items) => {
                                for item in items {
                                    let text = item.as_str().with_context(|| {
                                        format!("{prefix} address entries must be strings")
                                    })?;
                                    wireguard_cidrs(text, &format!("{prefix} address"), false)?;
                                }
                            }
                            _ => bail!("{prefix} address must be a CIDR string or array"),
                        }
                    }
                    if let Some(private) = interface
                        .get("private_key")
                        .and_then(Value::as_str)
                        .filter(|value| !value.trim().is_empty())
                    {
                        wireguard_key(private, &format!("{prefix} private_key"))?;
                    }
                }
                Ok(())
            };
            validate_interface(&settings, &label)?;
            validate_amnezia(map, &label)?;
            if let Some(interface) = map.get("interface").and_then(Value::as_object) {
                validate_amnezia(interface, &format!("{label} interface"))?;
            }
            if let Some(peers) = map.get("peers") {
                let peers = peers
                    .as_array()
                    .with_context(|| format!("{label} peers must be an array"))?;
                for peer in peers {
                    let peer = peer
                        .as_object()
                        .with_context(|| format!("{label} peer entries must be objects"))?;
                    let public_key = peer
                        .get("public_key")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .with_context(|| format!("{label} peer needs public_key"))?;
                    wireguard_key(public_key, &format!("{label} peer public_key"))?;
                    if let Some(endpoint) = peer.get("endpoint").and_then(Value::as_str)
                        && endpoint.chars().any(char::is_control)
                    {
                        bail!("{label} peer `endpoint` is invalid");
                    }
                    if let Some(allowed) = peer.get("allowed_ips").and_then(Value::as_str) {
                        wireguard_cidrs(allowed, &format!("{label} peer allowed_ips"), true)?;
                    }
                    if let Some(preshared) = peer
                        .get("preshared_key")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                    {
                        wireguard_key(preshared, &format!("{label} peer preshared_key"))?;
                    }
                    if let Some(keepalive) = peer.get("persistent_keepalive")
                        && keepalive
                            .as_u64()
                            .is_none_or(|value| value > u64::from(u16::MAX))
                    {
                        bail!("{label} peer persistent_keepalive is out of range");
                    }
                }
            }
            optional_u16_range(&settings, "listen_port", &label, 1, u16::MAX)?;
            optional_u16_range(&settings, "mtu", &label, 1, u16::MAX)?;
        }
        "openvpn" => {
            let device = nonempty_string(&settings, "device", &label)?;
            if device.len() > 15
                || !device
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
            {
                bail!("{label} device is not a safe interface name");
            }
            nonempty_string(&settings, "config", &label)?;
            for field in ["username", "password"] {
                if let Some(value) = optional_string(&settings, field, &label)?
                    && value.chars().any(char::is_control)
                {
                    bail!("{label} `{field}` contains control characters");
                }
            }
        }
        "l2tp" => {
            let device = nonempty_string(&settings, "device", &label)?;
            if device.len() > 15
                || !device
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
            {
                bail!("{label} device is not a safe interface name");
            }
        }
        other => bail!("{label} uses unsupported protocol {other}"),
    }
    Ok(())
}

pub(super) fn inbound_matches_kind(kind: DataPlaneKind, protocol: &str, settings: &str) -> bool {
    let xray_engine = crate::xray_config::uses_xray_engine_str(protocol, settings);
    match kind {
        DataPlaneKind::None => false,
        DataPlaneKind::Wireguard => protocol == "wireguard",
        DataPlaneKind::Amneziawg => protocol == "amneziawg",
        DataPlaneKind::Openvpn => protocol == "openvpn",
        DataPlaneKind::L2tp => matches!(protocol, "l2tp" | "l2tp-ipsec"),
        DataPlaneKind::Ikev2 => protocol == "ikev2",
        DataPlaneKind::Shadowsocks => protocol == "shadowsocks" && !xray_engine,
        DataPlaneKind::Hysteria2 => protocol == "hysteria2",
        DataPlaneKind::Trojan => protocol == "trojan" && !xray_engine,
        DataPlaneKind::Xray => xray_engine,
        DataPlaneKind::Proxy => matches!(protocol, "socks" | "http" | "mixed") && !xray_engine,
    }
}

/// Validate only the inbounds consumed by one configured core, so an invalid
/// protocol cannot prevent unrelated cores from refreshing during an apply.
pub(super) fn validate_kind(projection: &Projection, kind: DataPlaneKind) -> Result<()> {
    let Some(set) = projection.inbounds.as_ref() else {
        return Ok(());
    };
    if set.inbounds.len() > crate::control::MAX_INBOUNDS_PER_SET {
        bail!("inbound set exceeds protocol limit");
    }
    let mut ids = BTreeSet::new();
    let mut singleton = BTreeSet::new();
    for inbound in &set.inbounds {
        if !ids.insert(inbound.id.as_str()) {
            bail!("duplicate inbound id {}", inbound.id);
        }
        if !matches!(
            inbound.protocol.as_str(),
            "wireguard"
                | "amneziawg"
                | "openvpn"
                | "l2tp"
                | "l2tp-ipsec"
                | "ikev2"
                | "shadowsocks"
                | "hysteria2"
                | "trojan"
                | "socks"
                | "http"
                | "mixed"
                | "vless"
                | "vmess"
        ) {
            bail!(
                "inbound {} uses unsupported protocol {}",
                inbound.id,
                inbound.protocol
            );
        }
        if inbound_matches_kind(kind, &inbound.protocol, &inbound.settings) {
            validate_inbound(inbound)?;
            let settings: Value = serde_json::from_str(&inbound.settings)
                .with_context(|| format!("parsing inbound {} settings", inbound.id))?;
            let group = match inbound.protocol.as_str() {
                "wireguard" => Some("wireguard"),
                "amneziawg" => Some("amneziawg"),
                "openvpn" => Some("openvpn"),
                "l2tp" | "l2tp-ipsec" => Some("l2tp"),
                "ikev2" => Some("ikev2"),
                "shadowsocks" if crate::control::ws_transport(&settings).is_none() => {
                    Some("shadowsocks")
                }
                _ => None,
            };
            if let Some(group) = group
                && !singleton.insert(group)
            {
                bail!("node policy has more than one {group} inbound");
            }
        }
    }
    Ok(())
}

/// Validate all outbounds before the outbound renderers run.
pub(super) fn validate_outbounds(outbounds: &[OutboundSpec]) -> Result<()> {
    if outbounds.len() > crate::control::MAX_OUTBOUNDS_PER_SET {
        bail!("outbound set exceeds protocol limit");
    }
    let mut ids = BTreeSet::new();
    for outbound in outbounds {
        if !ids.insert(outbound.id.as_str()) {
            bail!("duplicate outbound id {}", outbound.id);
        }
        validate_outbound(outbound)?;
    }
    Ok(())
}
