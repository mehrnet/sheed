//! Inbounds action specs and handlers.

use super::*;
use crate::control::{
    MAX_INBOUND_CREDENTIALS_BYTES, MAX_INBOUND_SETTINGS_BYTES, MAX_INBOUNDS_PER_SET,
    MAX_STRING_BYTES, MAX_USERS_PER_INBOUND,
};

pub(super) fn inbounds_specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "inbounds.list",
            "List inbounds",
            "List panel-owned data-plane inbounds and their node/user counts.",
            "inbounds",
            vec!["nodes.read".into()],
            vec![],
        )
        .safe()
        .audit_read()
        .result("Inbound summaries."),
        ActionSpec::new(
            "inbounds.get",
            "Inbound details",
            "Read one inbound with its settings, assigned nodes, and credentials.",
            "inbounds",
            vec!["nodes.write".into()],
            vec![Field::new("inbound_id", "Inbound ID", FieldKind::String).required()],
        )
        .safe()
        .audit_read()
        .result("Inbound definition, assigned nodes, and user credentials."),
        ActionSpec::new(
            "inbounds.import",
            "Import inbound",
            "Create or fully replace a protocol inbound and its user credentials.",
            "inbounds",
            vec!["nodes.write".into()],
            vec![
                Field::new("inbound_id", "Inbound ID", FieldKind::String)
                    .advanced()
                    .description("Existing inbound to replace; omit to create a new one."),
                Field::new("name", "Name", FieldKind::String).required(),
                Field::new("protocol", "Protocol", FieldKind::Select)
                    .choices([
                        ("wireguard", "WireGuard"),
                        ("amneziawg", "AmneziaWG"),
                        ("openvpn", "OpenVPN"),
                        ("l2tp", "L2TP"),
                        ("l2tp-ipsec", "L2TP/IPsec (Apple)"),
                        ("ikev2", "IKEv2"),
                        ("shadowsocks", "Shadowsocks"),
                        ("hysteria2", "Hysteria 2"),
                        ("trojan", "Trojan / WebSocket"),
                        ("socks", "SOCKS5 proxy"),
                        ("http", "HTTP proxy"),
                        ("mixed", "Mixed SOCKS5/HTTP"),
                    ])
                    .default_value("wireguard"),
                Field::new("settings", "Settings (JSON)", FieldKind::Json).required(),
                Field::new("node_ids", "Nodes (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of node ULIDs."),
                Field::new("users", "Users (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of {subscription_id, credentials, enabled}."),
                Field::new("enabled", "Enabled", FieldKind::Boolean).default_value(true),
            ],
        )
        .confirm(
            Confirm::new(
                "Import this inbound?",
                "The full inbound definition, node assignments, and user credentials are replaced.",
            )
            .confirm_label("Import")
            .danger(DangerLevel::Warning),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "inbounds.assign",
            "Assign inbound",
            "Replace the nodes that receive an inbound.",
            "inbounds",
            vec!["nodes.write".into()],
            vec![
                Field::new("inbound_id", "Inbound ID", FieldKind::String).required(),
                Field::new("node_ids", "Nodes (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of node ULIDs."),
            ],
        )
        .result("Updated inbound."),
        ActionSpec::new(
            "inbounds.set_enabled",
            "Enable or disable inbound",
            "Turn an inbound on or off on all assigned nodes.",
            "inbounds",
            vec!["nodes.write".into()],
            vec![
                Field::new("inbound_id", "Inbound ID", FieldKind::String).required(),
                Field::new("enabled", "Enabled", FieldKind::Boolean).required(),
            ],
        )
        .result("Updated inbound."),
        ActionSpec::new(
            "inbounds.delete",
            "Delete inbound",
            "Remove an inbound and its credentials from every assigned node.",
            "inbounds",
            vec!["nodes.write".into()],
            vec![Field::new("inbound_id", "Inbound ID", FieldKind::String).required()],
        )
        .confirm(
            Confirm::new(
                "Delete this inbound?",
                "Assigned nodes remove the inbound at their next sync.",
            )
            .confirm_label("Delete")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
    ]
}
pub(super) async fn ensure_known_inbounds(
    state: &ApiState,
    ids: &[String],
) -> Result<(), ActionError> {
    let known: std::collections::BTreeSet<String> = state
        .store
        .list_inbounds()
        .await
        .map_err(store_error)?
        .into_iter()
        .map(|inbound| inbound.id)
        .collect();
    ensure_known(ids, &known, "inbound")
}
pub(super) async fn list_inbounds(state: &ApiState) -> Result<Value, ActionError> {
    let inbounds = state.store.list_inbounds().await.map_err(store_error)?;
    let mut outbounds: std::collections::BTreeMap<String, Vec<(String, bool)>> =
        std::collections::BTreeMap::new();
    for (inbound_id, outbound_id, enabled) in state
        .store
        .inbound_route_outbounds()
        .await
        .map_err(store_error)?
    {
        outbounds
            .entry(inbound_id)
            .or_default()
            .push((outbound_id, enabled));
    }
    Ok(json!({
        "inbounds": inbounds.into_iter().map(|inbound| {
            let routes = outbounds.remove(&inbound.id).unwrap_or_default();
            inbound_json_with_outbounds(inbound, &routes)
        }).collect::<Vec<_>>()
    }))
}
pub(super) async fn get_inbound(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_str("inbound_id")?;
    let inbound = state
        .store
        .list_inbounds()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|inbound| inbound.id == id)
        .ok_or_else(|| ActionError::not_found("inbound not found"))?;
    Ok(inbound_detail_json(inbound))
}
pub(super) async fn import_inbound(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let name = input.get_str("name")?.trim().to_owned();
    validate_inbound_name(&name)?;
    let settings = input
        .get("settings")
        .cloned()
        .ok_or_else(|| ActionError::bad_request("`settings` is required"))?;
    if !settings.is_object() {
        return Err(ActionError::bad_request("`settings` must be a JSON object"));
    }
    validate_inbound_settings_size(&settings)?;
    let nodes: Vec<String> = input
        .get_node_ids()?
        .into_iter()
        .map(|id| id.to_string())
        .collect();
    ensure_known_nodes(state, &nodes).await?;
    let inbound_id = input.get_optional_string("inbound_id")?;
    ensure_node_inbound_capacity(state, &nodes, inbound_id.as_deref()).await?;
    let users = parse_inbound_users(input)?;
    if users.len() > MAX_USERS_PER_INBOUND {
        return Err(ActionError::bad_request(format!(
            "an inbound may contain at most {MAX_USERS_PER_INBOUND} users"
        )));
    }
    validate_inbound_users_size(&users)?;
    let mut seen_subscriptions = std::collections::BTreeSet::new();
    for user in &users {
        if !seen_subscriptions.insert(user.subscription_id) {
            return Err(ActionError::bad_request(format!(
                "duplicate inbound user for subscription {}",
                user.subscription_id
            )));
        }
        if state
            .store
            .load_subscription(user.subscription_id)
            .await
            .map_err(store_error)?
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "inbound user subscription {} does not exist",
                user.subscription_id
            )));
        }
    }
    let protocol = input.get_str("protocol")?;
    // The panel owns the OpenVPN trust domain: create the CA on first use,
    // issue the server certificate, and issue any missing client certificates.
    let (settings, users) = if protocol == "openvpn" {
        let settings = ensure_openvpn_certificates(state, settings, &name)?;
        let users = ensure_openvpn_user_certificates(state, &settings, users)?;
        (settings, users)
    } else if protocol == "shadowsocks" {
        (ensure_shadowsocks_server_key(settings), users)
    } else {
        (settings, users)
    };
    validate_inbound_settings_size(&settings)?;
    validate_inbound_users_size(&users)?;
    validate_inbound(protocol, &settings, &users)?;
    let inbound = state
        .store
        .upsert_inbound(
            InboundInput {
                id: inbound_id,
                name,
                protocol: protocol.to_owned(),
                settings,
                enabled: input
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                nodes,
                users,
            },
            now,
        )
        .await
        .map_err(store_error)?;
    Ok(inbound_json(inbound))
}
fn validate_inbound_name(name: &str) -> Result<(), ActionError> {
    if name.trim().is_empty() || name.len() > MAX_STRING_BYTES {
        return Err(ActionError::bad_request(format!(
            "inbound name must be 1-{MAX_STRING_BYTES} bytes"
        )));
    }
    if name.chars().any(char::is_control) {
        return Err(ActionError::bad_request(
            "inbound name must not contain control characters",
        ));
    }
    Ok(())
}
fn validate_inbound_settings_size(settings: &Value) -> Result<(), ActionError> {
    let bytes = serde_json::to_vec(settings)
        .map_err(|_| ActionError::bad_request("inbound settings are not serializable"))?
        .len();
    if bytes > MAX_INBOUND_SETTINGS_BYTES {
        return Err(ActionError::bad_request(format!(
            "inbound settings exceed {MAX_INBOUND_SETTINGS_BYTES} bytes"
        )));
    }
    Ok(())
}
fn validate_inbound_users_size(users: &[InboundUserInput]) -> Result<(), ActionError> {
    for user in users {
        let credentials_len = serde_json::to_vec(&user.credentials)
            .map_err(|_| ActionError::bad_request("user credentials are not serializable"))?
            .len();
        if credentials_len > MAX_INBOUND_CREDENTIALS_BYTES {
            return Err(ActionError::bad_request(format!(
                "inbound user {} credentials exceed {MAX_INBOUND_CREDENTIALS_BYTES} bytes",
                user.subscription_id
            )));
        }
    }
    Ok(())
}
async fn ensure_node_inbound_capacity(
    state: &ApiState,
    nodes: &[String],
    replacing: Option<&str>,
) -> Result<(), ActionError> {
    if nodes.is_empty() {
        return Ok(());
    }
    let inbounds = state.store.list_inbounds().await.map_err(store_error)?;
    for node_id in nodes {
        let count = inbounds
            .iter()
            .filter(|inbound| {
                Some(inbound.id.as_str()) != replacing
                    && inbound.nodes.iter().any(|node| node == node_id)
            })
            .count();
        if count >= MAX_INBOUNDS_PER_SET {
            return Err(ActionError::bad_request(format!(
                "node {node_id} already has {MAX_INBOUNDS_PER_SET} inbounds"
            )));
        }
    }
    Ok(())
}
pub(super) async fn assign_inbound(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_str("inbound_id")?.to_owned();
    let nodes: Vec<String> = input
        .get_node_ids()?
        .into_iter()
        .map(|id| id.to_string())
        .collect();
    ensure_known_nodes(state, &nodes).await?;
    ensure_node_inbound_capacity(state, &nodes, Some(&id)).await?;
    let inbound = state
        .store
        .set_inbound_nodes(&id, &nodes, now)
        .await
        .map_err(store_error)?;
    Ok(inbound_json(inbound))
}
pub(super) async fn set_inbound_enabled(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_str("inbound_id")?.to_owned();
    let enabled = input
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| ActionError::bad_request("`enabled` is required"))?;
    let inbound = state
        .store
        .set_inbound_enabled(&id, enabled, now)
        .await
        .map_err(store_error)?;
    Ok(inbound_json(inbound))
}
pub(super) async fn delete_inbound(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_str("inbound_id")?;
    state.store.delete_inbound(id).await.map_err(store_error)?;
    Ok(json!({ "inbound_id": id, "deleted": true }))
}
pub(super) fn parse_inbound_users(
    input: &Map<String, Value>,
) -> Result<Vec<InboundUserInput>, ActionError> {
    let value = input
        .get("users")
        .ok_or_else(|| ActionError::bad_request("`users` is required"))?;
    let array = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request("`users` must be an array"))?;
    let mut users = Vec::with_capacity(array.len());
    for item in array {
        let object = item
            .as_object()
            .ok_or_else(|| ActionError::bad_request("`users` entries must be objects"))?;
        let subscription_id = object
            .get("subscription_id")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                ActionError::bad_request("each user needs an integer `subscription_id`")
            })?;
        let credentials = object
            .get("credentials")
            .cloned()
            .ok_or_else(|| ActionError::bad_request("each user needs `credentials` JSON"))?;
        if !credentials.is_object() {
            return Err(ActionError::bad_request(
                "each user's `credentials` must be a JSON object",
            ));
        }
        users.push(InboundUserInput {
            subscription_id,
            credentials,
            enabled: object
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        });
    }
    Ok(users)
}
/// Create a Shadowsocks identity key when the admin left `server_psk` empty.
pub(super) fn ensure_shadowsocks_server_key(mut settings: Value) -> Value {
    let method = settings
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Some(key_len) = crate::panel::provision::shadowsocks_key_len(method) else {
        return settings;
    };
    let present = settings
        .get("server_psk")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|value| !value.is_empty());
    if !present && let Some(object) = settings.as_object_mut() {
        object.insert(
            "server_psk".into(),
            json!(crate::panel::provision::random_key(key_len)),
        );
    }
    settings
}
pub(super) fn ensure_openvpn_certificates(
    state: &ApiState,
    mut settings: Value,
    name: &str,
) -> Result<Value, ActionError> {
    let mode = crate::panel::openvpn::AuthMode::from_settings(&settings);
    let object = settings
        .as_object_mut()
        .ok_or_else(|| ActionError::bad_request("`settings` must be a JSON object"))?;
    if object.contains_key("auth_mode") {
        object.insert("client_cert".into(), json!(mode.needs_client_cert()));
    } else {
        // Backward compatible default for inbounds that predate auth_mode.
        object.entry("client_cert").or_insert(json!(true));
    }
    if object
        .get("tls_crypt_key")
        .and_then(Value::as_str)
        .is_none_or(|value| value.trim().is_empty())
    {
        object.insert(
            "tls_crypt_key".into(),
            json!(crate::panel::openvpn::generate_tls_crypt_key()),
        );
    }
    if object
        .get("ca_pem")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty())
    {
        return Ok(settings);
    }
    let ca = crate::panel::openvpn::OpenVpnCa::load_or_generate(&state.certs_dir)
        .map_err(|error| ActionError::unavailable(format!("loading the OpenVPN CA: {error:#}")))?;
    let server = ca.issue_server(name).map_err(|error| {
        ActionError::unavailable(format!("issuing the OpenVPN server certificate: {error:#}"))
    })?;
    object.insert("ca_pem".into(), json!(ca.cert_pem()));
    object.insert("cert_pem".into(), json!(server.cert_pem));
    object.insert("key_pem".into(), json!(server.key_pem));
    Ok(settings)
}
/// Issue panel-owned client certificates for OpenVPN users that need one.
pub(super) fn ensure_openvpn_user_certificates(
    state: &ApiState,
    settings: &Value,
    users: Vec<InboundUserInput>,
) -> Result<Vec<InboundUserInput>, ActionError> {
    let mode = crate::panel::openvpn::AuthMode::from_settings(settings);
    if !mode.needs_client_cert() {
        return Ok(users);
    }
    let ca = crate::panel::openvpn::OpenVpnCa::load_or_generate(&state.certs_dir)
        .map_err(|error| ActionError::unavailable(format!("loading the OpenVPN CA: {error:#}")))?;
    let mut out = Vec::with_capacity(users.len());
    for mut user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "OpenVPN user {} needs a username",
                    user.subscription_id
                ))
            })?
            .to_owned();
        let has_cert = user
            .credentials
            .get("client_cert_pem")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty());
        let has_key = user
            .credentials
            .get("client_key_pem")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty());
        if !(has_cert && has_key) {
            let cert = ca.issue_client(&username).map_err(|error| {
                ActionError::unavailable(format!(
                    "issuing the OpenVPN client certificate for {username}: {error:#}"
                ))
            })?;
            let object = user.credentials.as_object_mut().ok_or_else(|| {
                ActionError::bad_request("OpenVPN user credentials must be an object")
            })?;
            object.insert("client_cert_pem".into(), json!(cert.cert_pem));
            object.insert("client_key_pem".into(), json!(cert.key_pem));
        }
        out.push(user);
    }
    Ok(out)
}
pub(super) fn validate_inbound(
    protocol: &str,
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    match protocol {
        "wireguard" | "amneziawg" => validate_wireguard(settings, users),
        "openvpn" => validate_openvpn(settings, users),
        "shadowsocks" => validate_shadowsocks(settings, users),
        "hysteria2" => validate_hysteria2(settings, users),
        "trojan" => trojan::validate_trojan(settings, users),
        "socks" | "http" | "mixed" => validate_proxy(settings, users),
        "l2tp" => validate_l2tp(settings, users),
        "l2tp-ipsec" => validate_l2tp_ipsec(settings, users),
        "ikev2" => validate_ikev2(settings, users),
        _ => Err(ActionError::bad_request(
            "`protocol` must be wireguard, amneziawg, shadowsocks, hysteria2, trojan, socks, http, mixed, openvpn, l2tp, l2tp-ipsec, or ikev2",
        )),
    }?;
    crate::panel::xray::validate_settings(settings).map_err(ActionError::bad_request)
}
fn validate_control_free_text<'a>(value: &'a Value, label: &str) -> Result<&'a str, ActionError> {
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
fn validate_optional_text_fields(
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
fn validate_string_list(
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
fn validate_dns_list(settings: &Value, label: &str, require_ips: bool) -> Result<(), ActionError> {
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
fn validate_username_field(username: &str, label: &str) -> Result<(), ActionError> {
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
fn validate_password_field(
    password: Option<&Value>,
    label: &str,
    username: &str,
) -> Result<(), ActionError> {
    let password = password.and_then(Value::as_str).ok_or_else(|| {
        ActionError::bad_request(format!("{label} user {username} needs a password"))
    })?;
    if password.len() > 128 || password.chars().any(char::is_control) {
        return Err(ActionError::bad_request(format!(
            "{label} password for {username} is invalid"
        )));
    }
    Ok(())
}
pub(super) fn validate_wireguard(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    let interface = settings
        .get("interface")
        .and_then(Value::as_object)
        .ok_or_else(|| ActionError::bad_request("WireGuard settings need an `interface` object"))?;
    for field in ["private_key", "address"] {
        let value = interface
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!("WireGuard settings need interface.{field}"))
            })?;
        if value.chars().any(char::is_control) {
            return Err(ActionError::bad_request(format!(
                "WireGuard interface.{field} must not contain control characters"
            )));
        }
    }
    if let Some(port) = interface.get("listen_port") {
        port.as_u64()
            .filter(|port| (1..=u64::from(u16::MAX)).contains(port))
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "WireGuard interface.listen_port must be between 1 and {}",
                    u16::MAX
                ))
            })?;
    }
    if let Some(mtu) = interface.get("mtu") {
        mtu.as_u64()
            .filter(|mtu| (1..=u64::from(u16::MAX)).contains(mtu))
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "WireGuard interface.mtu must be between 1 and {}",
                    u16::MAX
                ))
            })?;
    }
    for field in ["post_up", "post_down", "dns"] {
        if let Some(value) = interface.get(field)
            && value
                .as_str()
                .is_none_or(|value| value.chars().any(char::is_control))
        {
            return Err(ActionError::bad_request(format!(
                "WireGuard interface.{field} must not contain control characters"
            )));
        }
    }
    for user in users {
        for field in ["public_key", "allowed_ips", "preshared_key"] {
            let Some(value) = user.credentials.get(field) else {
                continue;
            };
            if value.is_null() && field == "preshared_key" {
                continue;
            }
            let value = value.as_str().ok_or_else(|| {
                ActionError::bad_request(format!(
                    "WireGuard user {} credentials.{field} must be a string",
                    user.subscription_id
                ))
            })?;
            if value.chars().any(char::is_control)
                || (field != "preshared_key" && value.trim().is_empty())
            {
                return Err(ActionError::bad_request(format!(
                    "WireGuard user {} credentials.{field} is invalid",
                    user.subscription_id
                )));
            }
        }
        for field in ["public_key", "allowed_ips"] {
            if user
                .credentials
                .get(field)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                return Err(ActionError::bad_request(format!(
                    "WireGuard user {} needs credentials.{field}",
                    user.subscription_id
                )));
            }
        }
    }
    Ok(())
}
pub(super) fn validate_openvpn(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    if settings
        .get("port")
        .and_then(Value::as_u64)
        .is_none_or(|port| !(1..=u16::MAX as u64).contains(&port))
    {
        return Err(ActionError::bad_request(
            "OpenVPN settings need `port` between 1 and 65535",
        ));
    }
    if settings
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .is_none()
    {
        return Err(ActionError::bad_request("OpenVPN settings need `server`"));
    }
    validate_optional_text_fields(
        settings,
        &[
            "server",
            "proto",
            "dev",
            "client_dev",
            "cipher",
            "auth",
            "ccd_netmask",
            "verify_x509_name",
        ],
        "OpenVPN",
    )?;
    validate_string_list(settings.get("extra"), "OpenVPN `extra`", false)?;
    // Material can be a path on the node (`ca`) or PEM issued by the panel
    // (`ca_pem`); at least one is required for each.
    for field in ["ca", "cert", "key"] {
        let path = settings
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|value| !value.is_empty());
        let pem = settings
            .get(format!("{field}_pem"))
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|value| !value.is_empty());
        if !path && !pem {
            return Err(ActionError::bad_request(format!(
                "OpenVPN settings need `{field}` or `{field}_pem`"
            )));
        }
    }
    let mode = crate::panel::openvpn::AuthMode::from_settings(settings);
    if mode.needs_client_cert()
        && !settings
            .get("client_cert")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return Err(ActionError::bad_request(
            "OpenVPN auth_mode `cert`/`both` needs `client_cert: true`",
        ));
    }
    if mode == crate::panel::openvpn::AuthMode::None {
        return Ok(());
    }
    let mut usernames = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "OpenVPN user {} needs a username",
                    user.subscription_id
                ))
            })?;
        if username.len() > 64
            || !username
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || "_-@.".contains(ch))
        {
            return Err(ActionError::bad_request(format!(
                "OpenVPN username {username} contains unsupported characters"
            )));
        }
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "OpenVPN repeats username {username}"
            )));
        }
        if user
            .credentials
            .get("ip")
            .and_then(Value::as_str)
            .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "OpenVPN user {username} needs a valid IPv4 `ip`"
            )));
        }
        if mode.needs_user_pass() {
            let has_hash = user
                .credentials
                .get("password_sha256")
                .and_then(Value::as_str)
                .is_some_and(|hash| {
                    hash.len() == 64 && hash.chars().all(|ch| ch.is_ascii_hexdigit())
                });
            let has_password = user
                .credentials
                .get("password")
                .and_then(Value::as_str)
                .is_some_and(|password| {
                    password.len() <= 128 && !password.chars().any(char::is_control)
                });
            if !has_hash && !has_password {
                return Err(ActionError::bad_request(format!(
                    "OpenVPN user {username} needs password or password_sha256"
                )));
            }
        }
        if mode.needs_client_cert() {
            let has_cert = user
                .credentials
                .get("client_cert_pem")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty());
            let has_key = user
                .credentials
                .get("client_key_pem")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty());
            if !(has_cert && has_key) {
                return Err(ActionError::bad_request(format!(
                    "OpenVPN user {username} needs a client certificate"
                )));
            }
        }
    }
    Ok(())
}
pub(super) fn validate_l2tp(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    if settings
        .get("port")
        .and_then(Value::as_u64)
        .is_none_or(|port| !(1..=u16::MAX as u64).contains(&port))
    {
        return Err(ActionError::bad_request(
            "L2TP settings need `port` between 1 and 65535",
        ));
    }
    for field in ["gateway", "pool"] {
        if settings
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "L2TP settings need `{field}`"
            )));
        }
    }
    if settings
        .get("gateway")
        .and_then(Value::as_str)
        .and_then(|gateway| gateway.parse::<std::net::Ipv4Addr>().ok())
        .is_none()
    {
        return Err(ActionError::bad_request(
            "L2TP settings need a valid IPv4 `gateway`",
        ));
    }
    validate_optional_text_fields(settings, &["pool", "bind", "ifname"], "L2TP")?;
    validate_dns_list(settings, "L2TP", true)?;
    validate_string_list(settings.get("extra"), "L2TP `extra`", false)?;
    let mut usernames = std::collections::BTreeSet::new();
    let mut ips = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "L2TP user {} needs a username",
                    user.subscription_id
                ))
            })?;
        validate_username_field(username, "L2TP")?;
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "L2TP repeats username {username}"
            )));
        }
        validate_password_field(user.credentials.get("password"), "L2TP", username)?;
        let ip = user
            .credentials
            .get("ip")
            .and_then(Value::as_str)
            .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
            .ok_or_else(|| {
                ActionError::bad_request(format!("L2TP user {username} needs a valid IPv4 `ip`"))
            })?;
        if !ips.insert(ip) {
            return Err(ActionError::bad_request(format!(
                "L2TP repeats IP address {ip}"
            )));
        }
    }
    Ok(())
}
pub(super) fn validate_l2tp_ipsec(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    validate_l2tp(settings, users)?;
    let ipsec = settings
        .get("ipsec")
        .ok_or_else(|| ActionError::bad_request("L2TP/IPsec settings need an `ipsec` object"))?;
    if !ipsec.is_object() {
        return Err(ActionError::bad_request(
            "L2TP/IPsec settings need an `ipsec` object",
        ));
    }
    for field in ["server_id", "psk"] {
        if ipsec
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "L2TP/IPsec settings need ipsec.{field}"
            )));
        }
    }
    validate_optional_text_fields(ipsec, &["server_id", "psk"], "L2TP/IPsec `ipsec`")?;
    validate_string_list(ipsec.get("proposals"), "L2TP/IPsec `ipsec.proposals`", true)?;
    validate_string_list(
        ipsec.get("esp_proposals"),
        "L2TP/IPsec `ipsec.esp_proposals`",
        true,
    )?;
    Ok(())
}
pub(super) fn validate_ikev2(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    for field in ["server_id", "pool", "cert", "key", "ca"] {
        if settings
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "IKEv2 settings need `{field}`"
            )));
        }
    }
    validate_optional_text_fields(
        settings,
        &["server_id", "pool", "cert", "key", "ca", "local_addrs"],
        "IKEv2",
    )?;
    validate_dns_list(settings, "IKEv2", false)?;
    validate_string_list(settings.get("proposals"), "IKEv2 `proposals`", true)?;
    validate_string_list(settings.get("esp_proposals"), "IKEv2 `esp_proposals`", true)?;
    let mut usernames = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "IKEv2 user {} needs a username",
                    user.subscription_id
                ))
            })?;
        validate_username_field(username, "IKEv2")?;
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "IKEv2 repeats username {username}"
            )));
        }
        validate_password_field(user.credentials.get("password"), "IKEv2", username)?;
    }
    Ok(())
}
pub(super) fn validate_shadowsocks(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    let method = settings
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| ActionError::bad_request("Shadowsocks settings need `method`"))?;
    let key_len = crate::panel::provision::shadowsocks_key_len(method).ok_or_else(|| {
        ActionError::bad_request(
            "Shadowsocks `method` must be 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm",
        )
    })?;
    let port = settings
        .get("port")
        .and_then(Value::as_u64)
        .filter(|port| (1..=u16::MAX as u64).contains(port))
        .ok_or_else(|| {
            ActionError::bad_request("Shadowsocks settings need `port` between 1 and 65535")
        })?;
    if let Some(transport) = settings.get("transport") {
        let transport = transport
            .as_str()
            .ok_or_else(|| ActionError::bad_request("Shadowsocks `transport` must be a string"))?;
        if matches!(transport, "websocket" | "ws" | "v2ray-plugin") {
            let ws = settings
                .get("ws")
                .ok_or_else(|| ActionError::bad_request("Shadowsocks WS settings need `ws`"))?;
            let ws: crate::control::WsTransport =
                serde_json::from_value(ws.clone()).map_err(|error| {
                    ActionError::bad_request(format!("invalid Shadowsocks `ws` settings: {error}"))
                })?;
            ws.validate()
                .map_err(|error| ActionError::bad_request(error.to_string()))?;
            if ws.upstream_port == Some(u16::try_from(port).unwrap_or(0)) {
                return Err(ActionError::bad_request(
                    "Shadowsocks `ws.upstream_port` must differ from `port`",
                ));
            }
        } else if transport != "tcp" {
            return Err(ActionError::bad_request(
                "Shadowsocks `transport` must be tcp or websocket",
            ));
        }
    }
    let server_psk = settings
        .get("server_psk")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ActionError::bad_request("Shadowsocks settings need `server_psk`"))?;
    if !crate::panel::provision::shadowsocks_key_valid(server_psk, key_len) {
        return Err(ActionError::bad_request(format!(
            "Shadowsocks `server_psk` must be base64 of {key_len} bytes"
        )));
    }
    if let Some(mtu) = settings.get("mtu") {
        let mtu = mtu
            .as_u64()
            .ok_or_else(|| ActionError::bad_request("Shadowsocks `mtu` must be an integer"))?;
        if !(576..=9000).contains(&mtu) {
            return Err(ActionError::bad_request(
                "Shadowsocks `mtu` must be between 576 and 9000",
            ));
        }
    }
    if let Some(listen) = settings.get("listen") {
        let listen = listen
            .as_str()
            .ok_or_else(|| ActionError::bad_request("Shadowsocks `listen` must be a string"))?;
        if listen.chars().any(char::is_whitespace) {
            return Err(ActionError::bad_request(
                "Shadowsocks `listen` must not contain whitespace",
            ));
        }
    }
    let mut usernames = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "Shadowsocks user {} needs credentials.username",
                    user.subscription_id
                ))
            })?;
        if username.len() > 64
            || !username
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || "_-@.".contains(ch))
        {
            return Err(ActionError::bad_request(format!(
                "Shadowsocks username {username} contains unsupported characters"
            )));
        }
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "duplicate Shadowsocks username {username}"
            )));
        }
        let u_psk = user
            .credentials
            .get("u_psk")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "Shadowsocks user {username} needs credentials.u_psk"
                ))
            })?;
        if !crate::panel::provision::shadowsocks_key_valid(u_psk, key_len) {
            return Err(ActionError::bad_request(format!(
                "Shadowsocks user {username} u_psk must be base64 of {key_len} bytes"
            )));
        }
    }
    Ok(())
}
pub(super) fn validate_proxy(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    if settings
        .get("port")
        .and_then(Value::as_u64)
        .is_none_or(|port| !(1..=u16::MAX as u64).contains(&port))
    {
        return Err(ActionError::bad_request(
            "SOCKS/HTTP settings need `port` between 1 and 65535",
        ));
    }
    if let Some(listen) = settings.get("listen") {
        let listen = listen
            .as_str()
            .ok_or_else(|| ActionError::bad_request("proxy `listen` must be a string"))?;
        if listen.chars().any(char::is_whitespace) {
            return Err(ActionError::bad_request(
                "proxy `listen` must not contain whitespace",
            ));
        }
    }
    let auth = settings
        .get("auth")
        .and_then(Value::as_str)
        .unwrap_or("none");
    if !matches!(auth, "none" | "userpass") {
        return Err(ActionError::bad_request(
            "proxy `auth` must be `none` or `userpass`",
        ));
    }
    if auth == "userpass" {
        let mut usernames = std::collections::BTreeSet::new();
        for user in users {
            let username = user
                .credentials
                .get("username")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    ActionError::bad_request(format!(
                        "proxy user {} needs credentials.username",
                        user.subscription_id
                    ))
                })?;
            if username.len() > 64
                || !username
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || "_-@.".contains(ch))
            {
                return Err(ActionError::bad_request(format!(
                    "proxy username {username} contains unsupported characters"
                )));
            }
            if !usernames.insert(username.to_owned()) {
                return Err(ActionError::bad_request(format!(
                    "duplicate proxy username {username}"
                )));
            }
            if user
                .credentials
                .get("password")
                .and_then(Value::as_str)
                .is_none_or(|value| value.is_empty())
            {
                return Err(ActionError::bad_request(format!(
                    "proxy user {username} needs credentials.password"
                )));
            }
        }
    }
    Ok(())
}
pub(super) fn validate_hysteria2(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    if settings
        .get("port")
        .and_then(Value::as_u64)
        .is_none_or(|port| !(1..=u16::MAX as u64).contains(&port))
    {
        return Err(ActionError::bad_request(
            "Hysteria 2 settings need `port` between 1 and 65535",
        ));
    }
    let present = |field: &str| {
        settings
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|value| !value.is_empty())
    };
    let has_pem = present("cert_pem") && present("key_pem");
    let has_path = present("cert") && present("key");
    if !has_pem && !has_path {
        return Err(ActionError::bad_request(
            "Hysteria 2 settings need cert_pem/key_pem or cert/key",
        ));
    }
    validate_optional_text_fields(
        settings,
        &["cert", "key", "sni", "obfs_password", "up", "down"],
        "Hysteria 2",
    )?;
    if let Some(obfs) = settings.get("obfs") {
        let obfs = obfs
            .as_str()
            .ok_or_else(|| ActionError::bad_request("Hysteria 2 `obfs` must be a string"))?;
        if !obfs.eq_ignore_ascii_case("salamander") {
            return Err(ActionError::bad_request(
                "Hysteria 2 `obfs` must be `salamander`",
            ));
        }
        if settings
            .get("obfs_password")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_none_or(|value| value.is_empty())
        {
            return Err(ActionError::bad_request(
                "Hysteria 2 salamander needs `obfs_password`",
            ));
        }
    }
    let mut usernames = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "Hysteria 2 user {} needs credentials.username",
                    user.subscription_id
                ))
            })?;
        if username.len() > 64
            || !username
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || "_-@.".contains(ch))
        {
            return Err(ActionError::bad_request(format!(
                "Hysteria 2 username {username} contains unsupported characters"
            )));
        }
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "duplicate Hysteria 2 username {username}"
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
                    "Hysteria 2 user {username} needs credentials.password"
                ))
            })?;
        if password.len() > 128 || password.chars().any(char::is_control) {
            return Err(ActionError::bad_request(format!(
                "Hysteria 2 password for {username} is invalid"
            )));
        }
    }
    Ok(())
}
pub(super) fn inbound_detail_json(inbound: crate::store::InboundRecord) -> Value {
    json!({
        "inbound_id": inbound.id,
        "name": inbound.name,
        "protocol": inbound.protocol,
        "enabled": inbound.enabled,
        "generation": inbound.generation,
        "settings": inbound.settings,
        "nodes": inbound.nodes,
        "users": inbound.users.into_iter().map(|user| json!({
            "subscription_id": user.subscription_id,
            "credentials": user.credentials,
            "enabled": user.enabled,
        })).collect::<Vec<_>>(),
        "created_at": inbound.created_at,
        "updated_at": inbound.updated_at,
    })
}
pub(super) fn inbound_json(inbound: crate::store::InboundRecord) -> Value {
    inbound_json_with_outbounds(inbound, &[])
}
pub(super) fn inbound_json_with_outbounds(
    inbound: crate::store::InboundRecord,
    outbounds: &[(String, bool)],
) -> Value {
    json!({
        "outbounds": outbounds.iter().map(|(id, enabled)| json!({
            "outbound_id": id,
            "enabled": enabled,
        })).collect::<Vec<_>>(),
        "inbound_id": inbound.id,
        "name": inbound.name,
        "protocol": inbound.protocol,
        "enabled": inbound.enabled,
        "generation": inbound.generation,
        "nodes": inbound.nodes,
        "users": inbound.users.len(),
        "enabled_users": inbound.users.iter().filter(|user| user.enabled).count(),
        "created_at": inbound.created_at,
        "updated_at": inbound.updated_at,
    })
}
