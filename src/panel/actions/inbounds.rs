//! Inbounds action specs and handlers.

use super::validate::{
    validate_dns_list, validate_optional_text_fields, validate_password_field,
    validate_password_text, validate_port, validate_string_list, validate_username_field,
};
use super::*;
use crate::control::{
    MAX_INBOUND_CREDENTIALS_BYTES, MAX_INBOUND_SETTINGS_BYTES, MAX_INBOUNDS_PER_SET,
    MAX_STRING_BYTES, MAX_USERS_PER_INBOUND,
};

mod validate;
use self::validate::validate_inbound;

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
                        ("vless", "VLESS (Xray)"),
                        ("vmess", "VMess (Xray)"),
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
    let mut snapshot = state.store.read_snapshot().await.map_err(store_error)?;
    let inbounds = snapshot.list_inbounds().await.map_err(store_error)?;
    let routes = snapshot
        .inbound_route_outbounds()
        .await
        .map_err(store_error)?;
    snapshot.finish().await.map_err(store_error)?;
    let mut outbounds: std::collections::BTreeMap<String, Vec<(String, bool)>> =
        std::collections::BTreeMap::new();
    for (inbound_id, outbound_id, enabled) in routes {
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
    let mut snapshot = state.store.read_snapshot().await.map_err(store_error)?;
    let inbound = snapshot
        .list_inbounds()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|inbound| inbound.id == id)
        .ok_or_else(|| ActionError::not_found("inbound not found"))?;
    snapshot.finish().await.map_err(store_error)?;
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
    if let Some(id) = &inbound_id {
        validate_inbound_id(id)?;
    }
    let protocol = input.get_str("protocol")?;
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
    // The panel owns the OpenVPN trust domain: create the CA on first use,
    // issue the server certificate, and issue any missing client certificates.
    let (settings, users) = if protocol == "openvpn" {
        let settings = ensure_openvpn_certificates(state, settings, &name)?;
        let users = ensure_openvpn_user_certificates(state, &settings, users)?;
        (settings, users)
    } else if protocol == "shadowsocks" {
        let settings = ensure_shadowsocks_server_key(settings);
        let settings = if crate::xray_config::uses_xray_engine(protocol, &settings) {
            ensure_xray_defaults(protocol, settings)
        } else {
            settings
        };
        (settings, users)
    } else if crate::xray_config::uses_xray_engine(protocol, &settings) {
        (ensure_xray_defaults(protocol, settings), users)
    } else {
        (settings, users)
    };
    validate_inbound_settings_size(&settings)?;
    validate_inbound_users_size(&users)?;
    validate_inbound(protocol, &settings, &users)?;
    ensure_nodes_support_inbound_protocol(state, &nodes, protocol, &settings).await?;
    ensure_node_protocol_uniqueness(state, &nodes, protocol, &settings, inbound_id.as_deref())
        .await?;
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
fn validate_inbound_id(id: &str) -> Result<(), ActionError> {
    crate::id::validate_storage_ident(id)
        .map_err(|reason| ActionError::bad_request(format!("inbound_id is invalid: {reason}")))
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
fn singleton_protocol_group(protocol: &str, settings: &Value) -> Option<&'static str> {
    match protocol {
        "wireguard" => Some("wireguard"),
        "amneziawg" => Some("amneziawg"),
        "openvpn" => Some("openvpn"),
        "l2tp" | "l2tp-ipsec" => Some("l2tp"),
        "ikev2" => Some("ikev2"),
        "shadowsocks" => {
            if crate::control::ws_transport(settings).is_some() {
                None
            } else {
                Some("shadowsocks")
            }
        }
        _ => None,
    }
}

async fn ensure_node_protocol_uniqueness(
    state: &ApiState,
    nodes: &[String],
    protocol: &str,
    settings: &Value,
    replacing: Option<&str>,
) -> Result<(), ActionError> {
    let Some(group) = singleton_protocol_group(protocol, settings) else {
        return Ok(());
    };
    let inbounds = state.store.list_inbounds().await.map_err(store_error)?;
    for inbound in inbounds {
        if Some(inbound.id.as_str()) == replacing
            || !inbound.nodes.iter().any(|node| nodes.contains(node))
        {
            continue;
        }
        if singleton_protocol_group(&inbound.protocol, &inbound.settings) == Some(group) {
            return Err(ActionError::bad_request(format!(
                "a node may only have one {group} inbound"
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
    if let Some(current) = state
        .store
        .list_inbounds()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|inbound| inbound.id == id)
    {
        ensure_nodes_support_inbound_protocol(state, &nodes, &current.protocol, &current.settings)
            .await?;
        ensure_node_protocol_uniqueness(
            state,
            &nodes,
            &current.protocol,
            &current.settings,
            Some(&id),
        )
        .await?;
    }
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
/// Fill in REALITY private key and short ID when the admin omitted them.
pub(super) fn ensure_xray_defaults(protocol: &str, mut settings: Value) -> Value {
    if !crate::xray_config::uses_xray_engine(protocol, &settings) {
        return settings;
    }
    let security = settings
        .get("security")
        .and_then(Value::as_str)
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();
    if security != "reality" {
        return settings;
    }
    let Some(root) = settings.as_object_mut() else {
        return settings;
    };
    let reality = root
        .entry("reality".to_owned())
        .or_insert_with(|| json!({}));
    let Some(reality) = reality.as_object_mut() else {
        return settings;
    };
    let has_private = reality
        .get("private_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|value| !value.is_empty());
    if !has_private {
        reality.insert(
            "private_key".into(),
            json!(crate::xray_config::generate_private_key()),
        );
    }
    let has_short_ids = reality
        .get("short_ids")
        .and_then(Value::as_array)
        .is_some_and(|items| !items.is_empty());
    let has_short_id = reality
        .get("short_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|value| !value.is_empty());
    if !has_short_ids && !has_short_id {
        reality.insert(
            "short_ids".into(),
            json!([crate::xray_config::generate_short_id()]),
        );
    }
    settings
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
    let panel_owned_ca = crate::panel::openvpn::ca_is_panel_owned(&state.certs_dir, &settings);
    let object = settings
        .as_object_mut()
        .ok_or_else(|| ActionError::bad_request("`settings` must be a JSON object"))?;
    if object.contains_key("auth_mode") {
        object.insert("client_cert".into(), json!(mode.needs_client_cert()));
    } else {
        // Backward compatible default for inbounds that predate auth_mode.
        object.entry("client_cert").or_insert(json!(true));
    }
    let tls_crypt_key = object
        .get("tls_crypt_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if tls_crypt_key.is_none() {
        if object
            .get("tls_crypt")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty())
        {
            return Err(ActionError::bad_request(
                "OpenVPN `tls_crypt` is a node-local path; provide a publishable `tls_crypt_key` instead",
            ));
        }
        object.insert(
            "tls_crypt_key".into(),
            json!(crate::panel::openvpn::generate_tls_crypt_key()),
        );
    }
    if !panel_owned_ca {
        // A custom CA owns its trust domain: the panel must never issue a
        // server certificate from its own CA, which would not verify against
        // the configured CA. Require the caller's embedded cert/key pair.
        for field in ["cert_pem", "key_pem"] {
            if object
                .get(field)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                return Err(ActionError::bad_request(format!(
                    "OpenVPN with a custom `ca_pem` requires embedded `{field}`"
                )));
            }
        }
        return Ok(settings);
    }
    let ca = crate::panel::openvpn::OpenVpnCa::load_or_generate(&state.certs_dir)
        .map_err(|error| ActionError::unavailable(format!("loading the OpenVPN CA: {error:#}")))?;
    let current_cert = object
        .get("cert_pem")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let current_key = object
        .get("key_pem")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let same_name = current_cert.is_some()
        && crate::panel::openvpn::certificate_common_name(current_cert.unwrap_or_default())
            .as_deref()
            == Some(name);
    if !same_name || current_key.is_none() {
        let server = ca.issue_server(name).map_err(|error| {
            ActionError::unavailable(format!("issuing the OpenVPN server certificate: {error:#}"))
        })?;
        object.insert("cert_pem".into(), json!(server.cert_pem));
        object.insert("key_pem".into(), json!(server.key_pem));
    }
    object.insert("ca_pem".into(), json!(ca.cert_pem()));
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
    let panel_owned = crate::panel::openvpn::ca_is_panel_owned(&state.certs_dir, settings);
    let ca = if panel_owned {
        Some(
            crate::panel::openvpn::OpenVpnCa::load_or_generate(&state.certs_dir).map_err(
                |error| ActionError::unavailable(format!("loading the OpenVPN CA: {error:#}")),
            )?,
        )
    } else {
        None
    };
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
            let Some(ca) = &ca else {
                return Err(ActionError::bad_request(format!(
                    "OpenVPN user {username} needs `client_cert_pem` and `client_key_pem` when using a custom CA"
                )));
            };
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
