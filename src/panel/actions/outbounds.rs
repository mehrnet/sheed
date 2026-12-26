//! Outbounds action specs and handlers.

use super::validate::{
    validate_amneziawg_fields, validate_wireguard_cidrs, validate_wireguard_key,
};
use super::*;
use crate::control::{MAX_OUTBOUND_SETTINGS_BYTES, MAX_OUTBOUNDS_PER_SET, MAX_STRING_BYTES};

pub(super) fn outbounds_specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "outbounds.list",
            "List outbounds",
            "List panel-owned egress targets and their node assignments.",
            "outbounds",
            vec!["nodes.read".into()],
            vec![],
        )
        .safe()
        .audit_read()
        .result("Outbound summaries."),
        ActionSpec::new(
            "outbounds.get",
            "Outbound details",
            "Read one outbound with its settings and assigned nodes.",
            "outbounds",
            vec!["nodes.write".into()],
            vec![Field::new("outbound_id", "Outbound ID", FieldKind::String).required()],
        )
        .safe()
        .audit_read()
        .result("Outbound definition and assigned nodes."),
        ActionSpec::new(
            "outbounds.import",
            "Import outbound",
            "Create or fully replace an egress target and assign it to nodes.",
            "outbounds",
            vec!["nodes.write".into()],
            vec![
                Field::new("outbound_id", "Outbound ID", FieldKind::String)
                    .advanced()
                    .description("Existing outbound to replace; omit to create a new one."),
                Field::new("name", "Name", FieldKind::String).required(),
                Field::new("protocol", "Protocol", FieldKind::Select)
                    .choices([
                        ("direct", "Direct"),
                        ("wireguard", "WireGuard"),
                        ("amneziawg", "AmneziaWG"),
                        ("openvpn", "OpenVPN"),
                        ("l2tp", "L2TP"),
                    ])
                    .default_value("direct"),
                Field::new("settings", "Settings (JSON)", FieldKind::Json).required(),
                Field::new("node_ids", "Nodes (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of node ULIDs."),
                Field::new("enabled", "Enabled", FieldKind::Boolean).default_value(true),
            ],
        )
        .confirm(
            Confirm::new(
                "Import this outbound?",
                "The full outbound definition and node assignments are replaced.",
            )
            .confirm_label("Import")
            .danger(DangerLevel::Warning),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "outbounds.assign",
            "Assign outbound",
            "Replace the nodes that receive an outbound.",
            "outbounds",
            vec!["nodes.write".into()],
            vec![
                Field::new("outbound_id", "Outbound ID", FieldKind::String).required(),
                Field::new("node_ids", "Nodes (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of node ULIDs."),
            ],
        )
        .result("Updated outbound."),
        ActionSpec::new(
            "outbounds.set_enabled",
            "Enable or disable outbound",
            "Turn an egress target on or off on all assigned nodes.",
            "outbounds",
            vec!["nodes.write".into()],
            vec![
                Field::new("outbound_id", "Outbound ID", FieldKind::String).required(),
                Field::new("enabled", "Enabled", FieldKind::Boolean).required(),
            ],
        )
        .result("Updated outbound."),
        ActionSpec::new(
            "outbounds.delete",
            "Delete outbound",
            "Remove an outbound and clear subscription routes that use it.",
            "outbounds",
            vec!["nodes.write".into()],
            vec![Field::new("outbound_id", "Outbound ID", FieldKind::String).required()],
        )
        .confirm(
            Confirm::new(
                "Delete this outbound?",
                "Routes that use this outbound are removed. Assigned nodes sync immediately.",
            )
            .confirm_label("Delete")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
    ]
}
pub(super) async fn ensure_known_outbounds(
    state: &ApiState,
    ids: &[String],
) -> Result<(), ActionError> {
    let known: std::collections::BTreeSet<String> = state
        .store
        .list_outbounds()
        .await
        .map_err(store_error)?
        .into_iter()
        .map(|outbound| outbound.id)
        .collect();
    ensure_known(ids, &known, "outbound")
}
pub(super) fn validate_outbound(protocol: &str, settings: &Value) -> Result<(), ActionError> {
    if protocol != "direct" {
        let device = settings
            .get("device")
            .and_then(Value::as_str)
            .filter(|device| !device.trim().is_empty())
            .ok_or_else(|| ActionError::bad_request("outbound settings need a kernel `device`"))?;
        validate_outbound_device(device)?;
        if settings
            .get("gateway")
            .is_some_and(|gateway| !gateway.is_string())
        {
            return Err(ActionError::bad_request(
                "outbound `gateway` must be a string",
            ));
        }
        if let Some(gateway) = settings.get("gateway").and_then(Value::as_str)
            && gateway.chars().any(char::is_control)
        {
            return Err(ActionError::bad_request(
                "outbound `gateway` must not contain control characters",
            ));
        }
    }
    match protocol {
        "direct" => {}
        "wireguard" | "amneziawg" => {
            if let Some(container) = settings.as_object() {
                validate_amneziawg_fields(container, &format!("{protocol} outbound"))?;
            }
            if let Some(container) = settings.get("interface").and_then(Value::as_object) {
                validate_amneziawg_fields(container, &format!("{protocol} outbound interface"))?;
            }
            let key = settings
                .get("private_key")
                .and_then(Value::as_str)
                .filter(|key| !key.trim().is_empty())
                .or_else(|| {
                    settings
                        .get("interface")
                        .and_then(|interface| interface.get("private_key"))
                        .and_then(Value::as_str)
                        .filter(|key| !key.trim().is_empty())
                })
                .ok_or_else(|| {
                    ActionError::bad_request(format!(
                        "{protocol} outbound settings need `private_key`"
                    ))
                })?;
            validate_wireguard_key(key, &format!("{protocol} outbound `private_key`"))?;
            let validate_interface = |container: &Value, label: &str| -> Result<(), ActionError> {
                if let Some(value) = container.get("address") {
                    match value {
                        Value::String(text) => {
                            validate_wireguard_cidrs(text, &format!("{label} `address`"), true)?;
                        }
                        Value::Array(items) => {
                            for item in items {
                                let text = item.as_str().ok_or_else(|| {
                                    ActionError::bad_request(format!(
                                        "{label} `address` entries must be strings"
                                    ))
                                })?;
                                validate_wireguard_cidrs(
                                    text,
                                    &format!("{label} `address`"),
                                    false,
                                )?;
                            }
                        }
                        _ => {
                            return Err(ActionError::bad_request(format!(
                                "{label} `address` must be a CIDR string or array"
                            )));
                        }
                    }
                }
                if let Some(value) = container.get("dns") {
                    let text = value.as_str().ok_or_else(|| {
                        ActionError::bad_request(format!("{label} `dns` must be a string"))
                    })?;
                    if text.chars().any(char::is_control) {
                        return Err(ActionError::bad_request(format!(
                            "{label} `dns` must not contain control characters"
                        )));
                    }
                }
                if let Some(private) = container
                    .get("private_key")
                    .and_then(Value::as_str)
                    .filter(|value| !value.trim().is_empty())
                {
                    validate_wireguard_key(private, &format!("{label} `private_key`"))?;
                }
                Ok(())
            };
            validate_interface(settings, &format!("{protocol} outbound"))?;
            if let Some(interface) = settings.get("interface") {
                validate_interface(interface, &format!("{protocol} outbound interface"))?;
            }
            for field in ["listen_port", "mtu"] {
                if let Some(value) = settings.get(field)
                    && value
                        .as_u64()
                        .is_none_or(|value| !(1..=u64::from(u16::MAX)).contains(&value))
                {
                    return Err(ActionError::bad_request(format!(
                        "{protocol} outbound `{field}` must be between 1 and {}",
                        u16::MAX
                    )));
                }
            }
            if let Some(peers) = settings.get("peers") {
                let peers = peers.as_array().ok_or_else(|| {
                    ActionError::bad_request(format!(
                        "{protocol} outbound `peers` must be an array"
                    ))
                })?;
                for peer in peers {
                    let peer = peer.as_object().ok_or_else(|| {
                        ActionError::bad_request(format!(
                            "{protocol} outbound `peers` entries must be objects"
                        ))
                    })?;
                    let public_key = peer
                        .get("public_key")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .ok_or_else(|| {
                            ActionError::bad_request(format!(
                                "{protocol} outbound peer needs `public_key`"
                            ))
                        })?;
                    validate_wireguard_key(
                        public_key,
                        &format!("{protocol} outbound peer `public_key`"),
                    )?;
                    if let Some(endpoint) = peer.get("endpoint").and_then(Value::as_str)
                        && endpoint.chars().any(char::is_control)
                    {
                        return Err(ActionError::bad_request(format!(
                            "{protocol} outbound peer `endpoint` must not contain control characters"
                        )));
                    }
                    if let Some(allowed) = peer.get("allowed_ips").and_then(Value::as_str) {
                        validate_wireguard_cidrs(
                            allowed,
                            &format!("{protocol} outbound peer `allowed_ips`"),
                            true,
                        )?;
                    }
                    if let Some(preshared) = peer
                        .get("preshared_key")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                    {
                        validate_wireguard_key(
                            preshared,
                            &format!("{protocol} outbound peer `preshared_key`"),
                        )?;
                    }
                }
            }
        }
        "openvpn" => {
            for field in ["username", "password"] {
                if let Some(value) = settings.get(field) {
                    let text = value.as_str().ok_or_else(|| {
                        ActionError::bad_request(format!(
                            "openvpn outbound `{field}` must be a string"
                        ))
                    })?;
                    if text.chars().any(char::is_control) {
                        return Err(ActionError::bad_request(format!(
                            "openvpn outbound `{field}` must not contain control characters"
                        )));
                    }
                }
            }
        }
        "l2tp" => {}
        _ => {
            return Err(ActionError::bad_request(
                "`protocol` must be direct, wireguard, amneziawg, openvpn, or l2tp",
            ));
        }
    }
    Ok(())
}
fn validate_outbound_name(name: &str) -> Result<(), ActionError> {
    if name.trim().is_empty() || name.len() > MAX_STRING_BYTES {
        return Err(ActionError::bad_request(format!(
            "outbound name must be 1-{MAX_STRING_BYTES} bytes"
        )));
    }
    if name.chars().any(char::is_control) {
        return Err(ActionError::bad_request(
            "outbound name must not contain control characters",
        ));
    }
    Ok(())
}
fn validate_outbound_device(device: &str) -> Result<(), ActionError> {
    if device.len() > 15
        || !device
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        return Err(ActionError::bad_request(
            "outbound `device` must be a 1-15 character interface name",
        ));
    }
    Ok(())
}
fn validate_outbound_settings_size(settings: &Value) -> Result<(), ActionError> {
    let bytes = serde_json::to_vec(settings)
        .map_err(|_| ActionError::bad_request("outbound settings are not serializable"))?
        .len();
    if bytes > MAX_OUTBOUND_SETTINGS_BYTES {
        return Err(ActionError::bad_request(format!(
            "outbound settings exceed {MAX_OUTBOUND_SETTINGS_BYTES} bytes"
        )));
    }
    Ok(())
}
async fn ensure_node_outbound_capacity(
    state: &ApiState,
    nodes: &[String],
    replacing: Option<&str>,
) -> Result<(), ActionError> {
    if nodes.is_empty() {
        return Ok(());
    }
    let outbounds = state.store.list_outbounds().await.map_err(store_error)?;
    for node_id in nodes {
        let count = outbounds
            .iter()
            .filter(|outbound| {
                Some(outbound.id.as_str()) != replacing
                    && outbound.nodes.iter().any(|node| node == node_id)
            })
            .count();
        if count >= MAX_OUTBOUNDS_PER_SET {
            return Err(ActionError::bad_request(format!(
                "node {node_id} already has {MAX_OUTBOUNDS_PER_SET} outbounds"
            )));
        }
    }
    Ok(())
}
pub(super) fn outbound_json(outbound: crate::store::OutboundRecord) -> Value {
    json!({
        "outbound_id": outbound.id,
        "name": outbound.name,
        "protocol": outbound.protocol,
        "enabled": outbound.enabled,
        "generation": outbound.generation,
        "nodes": outbound.nodes,
        "created_at": outbound.created_at,
        "updated_at": outbound.updated_at,
    })
}
pub(super) fn outbound_detail_json(outbound: crate::store::OutboundRecord) -> Value {
    json!({
        "outbound_id": outbound.id,
        "name": outbound.name,
        "protocol": outbound.protocol,
        "settings": outbound.settings,
        "enabled": outbound.enabled,
        "generation": outbound.generation,
        "nodes": outbound.nodes,
        "created_at": outbound.created_at,
        "updated_at": outbound.updated_at,
    })
}
pub(super) async fn list_outbounds(state: &ApiState) -> Result<Value, ActionError> {
    let outbounds = state.store.list_outbounds().await.map_err(store_error)?;
    Ok(json!({
        "outbounds": outbounds.into_iter().map(outbound_json).collect::<Vec<_>>()
    }))
}
pub(super) async fn get_outbound(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_str("outbound_id")?;
    let outbound = state
        .store
        .list_outbounds()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|outbound| outbound.id == id)
        .ok_or_else(|| ActionError::not_found("outbound not found"))?;
    Ok(outbound_detail_json(outbound))
}
pub(super) async fn import_outbound(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let name = input.get_str("name")?.trim().to_owned();
    validate_outbound_name(&name)?;
    let settings = input
        .get("settings")
        .cloned()
        .ok_or_else(|| ActionError::bad_request("`settings` is required"))?;
    if !settings.is_object() {
        return Err(ActionError::bad_request("`settings` must be a JSON object"));
    }
    validate_outbound_settings_size(&settings)?;
    let protocol = input.get_str("protocol")?;
    validate_outbound(protocol, &settings)?;
    let nodes: Vec<String> = input
        .get_node_ids()?
        .into_iter()
        .map(|id| id.to_string())
        .collect();
    ensure_known_nodes(state, &nodes).await?;
    ensure_nodes_support_outbound_protocol(state, &nodes, protocol).await?;
    let outbound_id = input.get_optional_string("outbound_id")?;
    if let Some(id) = outbound_id.as_deref() {
        crate::id::validate_storage_ident(id)
            .map_err(|reason| ActionError::bad_request(format!("invalid outbound_id: {reason}")))?;
    }
    ensure_node_outbound_capacity(state, &nodes, outbound_id.as_deref()).await?;
    let outbound = state
        .store
        .upsert_outbound(
            OutboundInput {
                id: outbound_id,
                name,
                protocol: protocol.to_owned(),
                settings,
                enabled: input
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                nodes,
            },
            now,
        )
        .await
        .map_err(store_error)?;
    Ok(outbound_json(outbound))
}
pub(super) async fn assign_outbound(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_str("outbound_id")?.to_owned();
    let nodes: Vec<String> = input
        .get_node_ids()?
        .into_iter()
        .map(|id| id.to_string())
        .collect();
    ensure_known_nodes(state, &nodes).await?;
    if let Some(current) = state
        .store
        .list_outbounds()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|outbound| outbound.id == id)
    {
        ensure_nodes_support_outbound_protocol(state, &nodes, &current.protocol).await?;
    }
    ensure_node_outbound_capacity(state, &nodes, Some(&id)).await?;
    let outbound = state
        .store
        .set_outbound_nodes(&id, &nodes, now)
        .await
        .map_err(store_error)?;
    Ok(outbound_json(outbound))
}
pub(super) async fn set_outbound_enabled(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_str("outbound_id")?.to_owned();
    let enabled = input
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| ActionError::bad_request("`enabled` is required"))?;
    let outbound = state
        .store
        .set_outbound_enabled(&id, enabled, now)
        .await
        .map_err(store_error)?;
    Ok(outbound_json(outbound))
}
pub(super) async fn delete_outbound(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_str("outbound_id")?;
    state.store.delete_outbound(id).await.map_err(store_error)?;
    Ok(json!({ "outbound_id": id, "deleted": true }))
}

#[cfg(test)]
mod validation_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wireguard_outbounds_validate_keys_and_cidrs_in_flat_and_nested_settings() {
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let peer_key = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
        let valid = json!({
            "device": "wg0",
            "private_key": key,
            "address": "10.99.0.1/24",
            "peers": [{ "public_key": peer_key, "allowed_ips": "0.0.0.0/0" }]
        });
        assert!(validate_outbound("wireguard", &valid).is_ok());

        let nested = json!({
            "device": "wg0",
            "interface": { "private_key": key, "address": "10.99.0.1/24" },
            "peers": [{ "public_key": peer_key, "allowed_ips": "0.0.0.0/0" }]
        });
        assert!(validate_outbound("wireguard", &nested).is_ok());

        let mut bad_key = valid.clone();
        bad_key["private_key"] = json!("short");
        assert!(validate_outbound("wireguard", &bad_key).is_err());
        let mut bad_cidr = valid.clone();
        bad_cidr["address"] = json!("10.99.0.1/33");
        assert!(validate_outbound("wireguard", &bad_cidr).is_err());
        let mut bad_nested = nested.clone();
        bad_nested["interface"]["address"] = json!("not-a-cidr");
        assert!(validate_outbound("wireguard", &bad_nested).is_err());
        let mut bad_peer = valid.clone();
        bad_peer["peers"][0]["public_key"] = json!("bad");
        assert!(validate_outbound("wireguard", &bad_peer).is_err());
        let mut bad_peer_cidr = valid;
        bad_peer_cidr["peers"][0]["allowed_ips"] = json!("10.0.0.1/99");
        assert!(validate_outbound("wireguard", &bad_peer_cidr).is_err());
    }
}
