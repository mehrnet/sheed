//! Outbounds action specs and handlers.

use super::*;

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
        if settings
            .get("device")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|device| !device.is_empty())
            .is_none()
        {
            return Err(ActionError::bad_request(
                "outbound settings need a kernel `device`",
            ));
        }
        if settings
            .get("gateway")
            .is_some_and(|gateway| !gateway.is_string())
        {
            return Err(ActionError::bad_request(
                "outbound `gateway` must be a string",
            ));
        }
    }
    match protocol {
        "direct" => {}
        "wireguard" | "amneziawg" => {
            if settings
                .get("interface")
                .and_then(|interface| interface.get("private_key"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|key| !key.is_empty())
                .is_none()
            {
                return Err(ActionError::bad_request(format!(
                    "{protocol} outbound settings need interface.private_key"
                )));
            }
        }
        "openvpn" | "l2tp" => {}
        _ => {
            return Err(ActionError::bad_request(
                "`protocol` must be direct, wireguard, amneziawg, openvpn, or l2tp",
            ));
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
    let settings = input
        .get("settings")
        .cloned()
        .ok_or_else(|| ActionError::bad_request("`settings` is required"))?;
    if !settings.is_object() {
        return Err(ActionError::bad_request("`settings` must be a JSON object"));
    }
    let protocol = input.get_str("protocol")?;
    validate_outbound(protocol, &settings)?;
    let nodes: Vec<String> = input
        .get_node_ids()?
        .into_iter()
        .map(|id| id.to_string())
        .collect();
    ensure_known_nodes(state, &nodes).await?;
    let outbound = state
        .store
        .upsert_outbound(
            OutboundInput {
                id: input.get_optional_string("outbound_id")?,
                name: input.get_str("name")?.to_owned(),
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
