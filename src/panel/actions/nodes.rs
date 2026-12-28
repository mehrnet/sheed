//! Nodes action specs and handlers.

use super::*;

pub(super) fn nodes_specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "nodes.list",
            "List nodes",
            "List registered nodes and their revocation state.",
            "nodes",
            vec!["nodes.read".into()],
            vec![],
        )
        .safe()
        .audit_read(),
        ActionSpec::new(
            "nodes.provision",
            "Provision node",
            "Bind a node id to a certificate fingerprint and token.",
            "nodes",
            vec!["nodes.write".into()],
            vec![
                Field::new("node_id", "Node ID", FieldKind::String)
                    .required()
                    .description("Machine-appointed 26-character node ULID."),
                Field::new("token", "Node token", FieldKind::Secret).required(),
                Field::new(
                    "cert_fingerprint",
                    "Certificate SHA-256 (hex)",
                    FieldKind::String,
                )
                .required()
                .description("64 hexadecimal characters; the client certificate DER digest."),
            ],
        )
        .confirm(
            Confirm::new(
                "Provision or rotate this node?",
                "This replaces the node's token and certificate fingerprint and clears revocation.",
            )
            .confirm_label("Provision"),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "nodes.enroll",
            "Enroll node",
            "Issue a node certificate from the panel CA and write a one-time enrollment bundle.",
            "nodes",
            vec!["nodes.write".into()],
            vec![
                Field::new("name", "Name", FieldKind::String).required(),
                Field::new("address", "Public address", FieldKind::String)
                    .description("Optional advertised address used in client links."),
                Field::new("dns_names", "Extra DNS names (JSON)", FieldKind::Json)
                    .description("Optional JSON array of extra certificate SANs."),
            ],
        )
        .confirm(
            Confirm::new(
                "Issue a node certificate?",
                "This writes a private key and token bundle on the panel. Copy it to the node and keep it private.",
            )
            .confirm_label("Issue"),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "nodes.sync",
            "Sync node",
            "Queue a full assignment/snapshot replay for one node.",
            "nodes",
            vec!["nodes.write".into()],
            vec![
                Field::new("node_id", "Node ID", FieldKind::String)
                    .required()
                    .description("Machine-appointed 26-character node ULID."),
            ],
        )
        .result("Queued node sync job."),
        ActionSpec::new(
            "nodes.update",
            "Update node",
            "Send the latest official sheed-node release to an online node. The node downloads, checksum-verifies, and restarts itself.",
            "nodes",
            vec!["nodes.write".into()],
            vec![
                Field::new("node_id", "Node ID", FieldKind::String)
                    .required()
                    .description("Machine-appointed 26-character node ULID."),
            ],
        )
        .confirm(
            Confirm::new(
                "Update this node?",
                "The node downloads the release from GitHub or the configured mirror, verifies its checksum, and restarts. Data-plane processes reconnect after restart.",
            )
            .confirm_label("Update")
            .danger(DangerLevel::Warning),
        )
        .danger(DangerLevel::Warning)
        .result("Node update job."),
        ActionSpec::new(
            "nodes.set_address",
            "Set node address",
            "Set the public host clients dial for configs generated from this node.",
            "nodes",
            vec!["nodes.write".into()],
            vec![
                Field::new("node_id", "Node ID", FieldKind::String).required(),
                Field::new("address", "Address", FieldKind::String)
                    .description("Hostname or IP; empty clears it."),
            ],
        )
        .result("Updated node."),
        ActionSpec::new(
            "nodes.set_location",
            "Set node location",
            "Set the country/city label shown for this node's exit profiles.",
            "nodes",
            vec!["nodes.write".into()],
            vec![
                Field::new("node_id", "Node ID", FieldKind::String).required(),
                Field::new("display_name", "Display name", FieldKind::String)
                    .description("For example `Finland · Helsinki`; empty clears it."),
                Field::new("country", "Country code", FieldKind::String)
                    .description("ISO 3166-1 alpha-2, for example `FI`."),
                Field::new("country_name", "Country name", FieldKind::String)
                    .description("For example `Finland`."),
            ],
        )
        .result("Updated node."),
        ActionSpec::new(
            "nodes.revoke",
            "Revoke node",
            "Reject a node at its next Hello.",
            "nodes",
            vec!["nodes.write".into()],
            vec![
                Field::new("node_id", "Node ID", FieldKind::String)
                    .required()
                    .description("Machine-appointed 26-character node ULID."),
                Field::new("revoked", "Revoked", FieldKind::Boolean).default_value(true),
            ],
        )
        .confirm(
            Confirm::new(
                "Change node revocation?",
                "A revoked node cannot establish a control session.",
            )
            .confirm_label("Revoke")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
        ActionSpec::new(
            "nodes.drain",
            "Drain this master",
            "Send Drain to connected nodes and wait for the process to exit.",
            "nodes",
            vec!["nodes.write".into(), "system.write".into()],
            vec![
                Field::new("deadline_seconds", "Deadline (seconds)", FieldKind::Integer)
                    .default_value(30)
                    .min(1)
                    .max(3600),
                Field::new("reason", "Reason", FieldKind::Select)
                    .choices([
                        ("upgrade", "Upgrade"),
                        ("shutdown", "Shutdown"),
                        ("maintenance", "Maintenance"),
                    ])
                    .default_value("upgrade"),
            ],
        )
        .confirm(
            Confirm::new(
                "Drain this master?",
                "Readiness flips to 503, nodes reconnect to the replacement, and the data plane stays up.",
            )
            .confirm_label("Drain")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
    ]
}
pub(super) async fn sync_node(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    request_id: Option<&str>,
    now: u64,
) -> Result<Value, ActionError> {
    let node_id = input.get_id("node_id")?;
    if state
        .store
        .node_revoked(node_id)
        .await
        .map_err(store_error)?
        .is_none()
    {
        return Err(ActionError::not_found(format!(
            "node {node_id} does not exist"
        )));
    }
    let job = state
        .store
        .enqueue_job(
            "node.sync",
            json!({ "node_id": node_id.to_string() }),
            Some(&principal.username),
            request_id,
            now,
        )
        .await
        .map_err(store_error)?;
    kick_jobs(state, now);
    Ok(json!({
        "node_id": node_id.to_string(),
        "job": job_json(&job),
    }))
}
pub(super) async fn set_assignments(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    request_id: Option<&str>,
    now: u64,
) -> Result<Value, ActionError> {
    let subscription_id = input.get_u64("subscription_id")?;
    let node_ids = input.get_node_ids()?;
    let mut snapshot = state.store.read_snapshot().await.map_err(store_error)?;
    if snapshot
        .load_subscription(subscription_id)
        .await
        .map_err(store_error)?
        .is_none()
    {
        return Err(ActionError::not_found(format!(
            "user {subscription_id} does not exist"
        )));
    }
    for node_id in &node_ids {
        let revoked = snapshot.node_revoked(*node_id).await.map_err(store_error)?;
        validate_assignable_node(revoked, *node_id)?;
    }

    let previous_node_ids = snapshot
        .nodes_for(subscription_id)
        .await
        .map_err(store_error)?;
    snapshot.finish().await.map_err(store_error)?;
    let job = state
        .store
        .enqueue_job(
            "assignment.set",
            json!({
                "subscription_id": subscription_id,
                "node_ids": node_ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
            }),
            Some(&principal.username),
            request_id,
            now,
        )
        .await
        .map_err(store_error)?;
    kick_jobs(state, now);
    Ok(json!({
        "subscription_id": subscription_id,
        "previous_node_ids": previous_node_ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "job": job_json(&job),
    }))
}
pub(super) fn kick_jobs(state: &ApiState, now: u64) {
    let store = state.store.clone();
    tokio::spawn(async move {
        let _ = store.process_jobs(now).await;
    });
}
pub(super) async fn list_nodes(state: &ApiState) -> Result<Value, ActionError> {
    let nodes = state.store.list_nodes().await.map_err(store_error)?;
    let live: std::collections::BTreeMap<_, _> = state
        .live
        .snapshot()
        .nodes
        .into_iter()
        .map(|node| (node.node_id, node))
        .collect();
    let settings = state.store.update_settings().await.map_err(store_error)?;
    let update_jobs = state
        .store
        .latest_node_update_jobs()
        .await
        .map_err(store_error)?;
    let latest_version = settings
        .latest
        .as_ref()
        .map(|release| release.version.clone());
    Ok(json!({
        "update": {
            "latest_version": latest_version.clone(),
            "latest_tag": settings.latest.as_ref().map(|release| release.tag.clone()),
            "checked_at": settings.checked_at,
            "mirror_url": settings.mirror_url,
        },
        "nodes": nodes.into_iter().map(|node| {
            let live = live.get(&node.id);
            let applied = live.and_then(|node| node.state.as_ref());
            let node_id = node.id.to_string();
            let version = node.software_version.as_deref().and_then(|raw| {
                crate::update::parse_software_version(raw, crate::update::NODE_COMPONENT)
            });
            let update_supported = crate::panel::updater::node_update_supported(&node);
            let update_available = version
                .as_deref()
                .zip(latest_version.as_deref())
                .is_some_and(|(current, latest)| {
                    crate::update::update_available(current, latest)
                });
            json!({
                "node_id": node_id.clone(),
                "revoked": node.revoked,
                "created_at": node.created_at,
                "last_seen_at": node.last_seen_at,
                "cert_fingerprint": node.cert_fingerprint,
                "address": node.address,
                "display_name": node.display_name,
                "country": node.country,
                "country_name": node.country_name,
                "online": live.is_some_and(|node| node.online),
                "applied_policy_generation": applied.map(|state| state.applied_policy_generation),
                "applied_inbound_generation": applied.map(|state| state.applied_inbound_generation),
                "expected_policy_generation": live.and_then(|node| node.expected_policy_generation),
                "policy_matches": live.and_then(|node| node.policy_matches),
                "last_error": applied.and_then(|state| state.last_error.clone()),
                "apply_ms": applied.map(|state| state.apply_ms),
                "blackholed_routes": applied.map(|state| state.blackholed_routes),
                "cores": applied.map(|state| state.capabilities.cores.clone()).unwrap_or_default(),
                "core_health": live.map(|node| node.cores.clone()).unwrap_or_default(),
                "features": applied.map(|state| state.capabilities.features.clone()).unwrap_or_default(),
                "software_version": node.software_version,
                "version": version,
                "update_supported": update_supported,
                "update_available": update_available,
                "update_job": update_jobs.get(&node_id).map(crate::panel::updater::update_job_json),
            })
        }).collect::<Vec<_>>()
    }))
}
pub(super) async fn provision_node(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let node_id = input.get_id("node_id")?;
    let token = input.get_str("token")?;
    let fingerprint_hex = input.get_str("cert_fingerprint")?;
    let bytes = hex::decode(fingerprint_hex)
        .map_err(|_| ActionError::bad_request("cert_fingerprint is not valid hex"))?;
    let fingerprint: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ActionError::bad_request("cert_fingerprint must be 32 bytes"))?;
    state
        .store
        .upsert_node(node_id, token, fingerprint, now)
        .await
        .map_err(store_error)?;
    Ok(json!({ "node_id": node_id, "provisioned": true }))
}
pub(super) async fn enroll_node(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let name = input.get_str("name")?.trim().to_owned();
    validate_node_label("name", &name, true)?;
    let address = input.get_optional_string("address")?;
    if let Some(address) = &address {
        validate_node_address(address)?;
    }
    let dns_names = match input.get("dns_names") {
        None => Vec::new(),
        Some(value) => value
            .as_array()
            .ok_or_else(|| ActionError::bad_request("`dns_names` must be a JSON array"))?
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| ActionError::bad_request("`dns_names` entries must be strings"))
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    if dns_names.len() > 64 {
        return Err(ActionError::bad_request(
            "`dns_names` may contain at most 64 entries",
        ));
    }
    for dns_name in &dns_names {
        validate_node_address(dns_name)?;
    }
    let node_id = crate::id::new();
    let token = format!("{}{}", crate::id::new(), crate::id::new());
    let ca_path = state.certs_dir.join("ca.crt");
    let key_path = crate::panel::node_ca_key_path(&state.certs_dir);
    let ca_pem = std::fs::read_to_string(&ca_path).map_err(|error| {
        ActionError::unavailable(format!("reading {}: {error}", ca_path.display()))
    })?;
    let key_pem = std::fs::read_to_string(&key_path).map_err(|error| {
        ActionError::unavailable(format!("reading {}: {error}", key_path.display()))
    })?;
    let ca = crate::transport::certs::GeneratedCa::from_pem(&ca_pem, &key_pem)
        .map_err(|error| ActionError::unavailable(format!("loading the panel CA: {error}")))?;
    let extra = dns_names.iter().map(String::as_str).collect::<Vec<_>>();
    let certificate = ca.issue_node(node_id, &extra).map_err(|error| {
        ActionError::unavailable(format!("issuing the node certificate: {error}"))
    })?;
    let fingerprint = hex::encode(certificate.fingerprint);
    let bundle = state
        .certs_dir
        .join("issued")
        .join(format!("node-{node_id}"));
    let cert_path = bundle.join("node.crt");
    let key_file = bundle.join("node.key");
    let ca_file = bundle.join("ca.crt");
    let token_file = bundle.join("token");
    let readme_file = bundle.join("README");
    write_private_file(&cert_path, certificate.cert_pem.as_bytes())?;
    write_private_file(&key_file, certificate.key_pem.as_bytes())?;
    write_private_file(&ca_file, ca.cert_pem.as_bytes())?;
    write_private_file(&token_file, token.as_bytes())?;
    let control_host = state.public_url.host_for_control();
    let control = format!("tls://{control_host}:54331");
    let readme = format!(
        "# sheed node enrollment: {name}\n\n\
node id: {node_id}\n\
fingerprint: {fingerprint}\n\
control: {control}\n\n\
Copy this directory to the node, then:\n\n\
  sudo install -d -m 700 /etc/sheed/node /etc/sheed/node/secrets\n\
  sudo install -m 600 {} /etc/sheed/node/secrets/node.token\n\
  sudo sheed-node -C /etc/sheed/node init --id {node_id} --name \"{name}\" \\\n\
    --control {control} --server-name {control_host} \\\n\
    --ca {} --cert {} --key {}\n\
  sudo sheed-node -C /etc/sheed/node run\n",
        token_file.display(),
        ca_file.display(),
        cert_path.display(),
        key_file.display(),
    );
    write_private_file(&readme_file, readme.as_bytes())?;
    state
        .store
        .upsert_node(node_id, &token, certificate.fingerprint, now)
        .await
        .map_err(store_error)?;
    if let Some(address) = &address {
        state
            .store
            .set_node_address(node_id, Some(address))
            .await
            .map_err(store_error)?;
    }
    let _ = state
        .store
        .set_node_location(node_id, Some(&name), None, None)
        .await;
    Ok(json!({
        "node_id": node_id.to_string(),
        "name": name,
        "address": address,
        "fingerprint": fingerprint,
        "bundle": bundle.display().to_string(),
        "control": control,
        "files": {
            "cert": cert_path.display().to_string(),
            "key": key_file.display().to_string(),
            "ca": ca_file.display().to_string(),
            "token": token_file.display().to_string(),
            "readme": readme_file.display().to_string(),
        },
    }))
}
pub(super) fn write_private_file(path: &std::path::Path, bytes: &[u8]) -> Result<(), ActionError> {
    crate::config_fs::write_private(path, bytes)
        .map_err(|error| ActionError::unavailable(format!("writing {}: {error:#}", path.display())))
}
pub(super) async fn set_node_address(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let node_id = input.get_id("node_id")?;
    let address = input
        .get("address")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(address) = address {
        validate_node_address(address)?;
    }
    if !state
        .store
        .set_node_address(node_id, address)
        .await
        .map_err(store_error)?
    {
        return Err(ActionError::not_found("node not found"));
    }
    Ok(json!({ "node_id": node_id, "address": address }))
}
pub(super) async fn set_node_location(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let node_id = input.get_id("node_id")?;
    let display_name = input.get("display_name").and_then(Value::as_str);
    let country = input.get("country").and_then(Value::as_str);
    let country_name = input.get("country_name").and_then(Value::as_str);
    if let Some(display_name) = display_name {
        validate_node_label("display_name", display_name, false)?;
    }
    if let Some(country) = country {
        validate_node_label("country", country, false)?;
    }
    if let Some(country_name) = country_name {
        validate_node_label("country_name", country_name, false)?;
    }
    if !state
        .store
        .set_node_location(node_id, display_name, country, country_name)
        .await
        .map_err(store_error)?
    {
        return Err(ActionError::not_found("node not found"));
    }
    Ok(json!({
        "node_id": node_id,
        "display_name": display_name,
        "country": country,
        "country_name": country_name,
    }))
}
fn validate_node_address(address: &str) -> Result<(), ActionError> {
    crate::url_util::validate_host(address)
        .map_err(|reason| ActionError::bad_request(format!("invalid node address: {reason}")))
}
fn validate_node_label(field: &str, value: &str, required: bool) -> Result<(), ActionError> {
    let value = value.trim();
    if required && value.is_empty() {
        return Err(ActionError::bad_request(format!(
            "`{field}` must not be empty"
        )));
    }
    if value.len() > 256 {
        return Err(ActionError::bad_request(format!(
            "`{field}` must be at most 256 bytes"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(ActionError::bad_request(format!(
            "`{field}` must not contain control characters"
        )));
    }
    if field == "country"
        && !value.is_empty()
        && (value.chars().count() != 2 || !value.chars().all(|ch| ch.is_ascii_alphabetic()))
    {
        return Err(ActionError::bad_request(
            "`country` must be a two-letter country code",
        ));
    }
    Ok(())
}
pub(super) async fn revoke_node(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let node_id = input.get_id("node_id")?;
    let revoked = input
        .get("revoked")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let previous_revoked = state
        .store
        .node_revoked(node_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("node {node_id} does not exist")))?;
    let found = state
        .store
        .set_node_revoked(node_id, revoked)
        .await
        .map_err(store_error)?;
    if !found {
        return Err(ActionError::not_found(format!(
            "node {node_id} does not exist"
        )));
    }
    Ok(json!({
        "node_id": node_id,
        "revoked": revoked,
        "previous_revoked": previous_revoked,
    }))
}
pub(super) async fn drain(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let handle = state
        .server
        .as_ref()
        .ok_or_else(|| ActionError::unavailable("control server is not attached to the API"))?;
    let seconds = input
        .get("deadline_seconds")
        .and_then(Value::as_u64)
        .unwrap_or(30);
    let deadline = now.saturating_add(seconds);
    let reason = match input.get_str("reason")? {
        "upgrade" => DrainReason::Upgrade,
        "shutdown" => DrainReason::Shutdown,
        "maintenance" => DrainReason::Maintenance,
        other => {
            return Err(ActionError::bad_request(format!(
                "invalid reason `{other}`"
            )));
        }
    };
    handle
        .drain(deadline, reason)
        .await
        .map_err(|error| ActionError::internal(error.to_string()))?;
    Ok(json!({
        "draining": true,
        "deadline": deadline,
        "reason": format!("{reason:?}"),
    }))
}
