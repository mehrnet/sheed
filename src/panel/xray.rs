//! Generic Xray JSON subscription output.
//!
//! This builder emits one complete Xray config per subscription inbound/node and
//! returns them as a JSON array. Any
//! inbound can replace the generated default with a full config template in
//! `settings.subscription_xray_template`. Templates may use `{{key}}`
//! placeholders for the node address, port, remark, protocol, and user
//! credentials.
//!
//! Generated outbounds are inserted into the template by default. A template
//! can hold `{ "tag": "proxy" }` as the insertion point, or omit the placeholder
//! and the generated outbound is prepended. Set
//! `settings.subscription_xray_inject_outbound` to `false` when the template
//! supplies its own outbound and must not receive another one.

use std::collections::BTreeMap;

use crate::store::{InboundRecord, InboundUserRecord, NodeSummary, SubscriptionAccess};
use serde_json::{Map, Value, json};

use crate::panel::api::ApiState;

const TEMPLATE_KEY: &str = "subscription_xray_template";
const INJECT_KEY: &str = "subscription_xray_inject_outbound";

/// Validate the optional Xray template settings on an inbound.
pub fn validate_settings(settings: &Value) -> Result<(), String> {
    if let Some(template) = settings.get(TEMPLATE_KEY) {
        let object = match template {
            Value::Object(_) => true,
            Value::String(text) => serde_json::from_str::<Value>(text)
                .map(|parsed| parsed.is_object())
                .map_err(|error| format!("invalid `{TEMPLATE_KEY}` JSON: {error}"))?,
            _ => false,
        };
        if !object {
            return Err(format!(
                "`{TEMPLATE_KEY}` must be a JSON object or JSON-encoded object"
            ));
        }
    }
    if settings
        .get(INJECT_KEY)
        .is_some_and(|value| !value.is_boolean())
    {
        return Err(format!("`{INJECT_KEY}` must be boolean"));
    }
    Ok(())
}

/// Whether this subscription needs an Xray config instead of a pure link list.
///
/// A Shadowsocks WebSocket inbound cannot be imported from its `ss://` plugin
/// URI by several clients, and an inbound with a custom template has no
/// equivalent share link. Other protocols, including WireGuard, AmneziaWG, and
/// OpenVPN, are fully represented by `base64`.
pub async fn xray_required(
    state: &ApiState,
    access: &SubscriptionAccess,
    inbound_filter: Option<&str>,
    node_filter: Option<&str>,
) -> Result<bool, String> {
    let inbounds = state
        .store
        .list_inbounds()
        .await
        .map_err(|error| format!("reading inbounds: {error}"))?;
    let nodes = state
        .store
        .list_nodes()
        .await
        .map_err(|error| format!("reading nodes: {error}"))?;
    for inbound in inbounds
        .iter()
        .filter(|inbound| inbound.enabled && access.inbound_ids.contains(&inbound.id))
    {
        if inbound_filter.is_some_and(|filter| filter != inbound.id.as_str()) {
            continue;
        }
        let custom = inbound.settings.get(TEMPLATE_KEY).is_some();
        let shadowsocks_ws = inbound.protocol == "shadowsocks"
            && crate::control::ws_transport(&inbound.settings).is_some();
        if !custom && !shadowsocks_ws {
            continue;
        }
        let route = crate::panel::subscription_links::route_outbound(access, &inbound.id);
        if !crate::panel::subscription_links::route_outbound_allowed(access, route) {
            continue;
        }
        let has_user = inbound
            .users
            .iter()
            .any(|user| user.subscription_id == access.subscription_id && user.enabled);
        if !has_user {
            continue;
        }
        let has_node = inbound.nodes.iter().any(|node_id| {
            node_filter.is_none_or(|filter| filter == node_id)
                && nodes.iter().any(|node| {
                    !node.revoked
                        && node.id.to_string() == *node_id
                        && node
                            .address
                            .as_deref()
                            .is_some_and(|address| !address.trim().is_empty())
                })
        });
        if has_node {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Build one Xray config for every enabled subscription inbound/node that has a
/// public address, a matching user, and either a custom template or a
/// protocol the default builder understands.
pub async fn subscription_xray_configs(
    state: &ApiState,
    access: &SubscriptionAccess,
    inbound_filter: Option<&str>,
    node_filter: Option<&str>,
) -> Result<Vec<Value>, String> {
    let inbounds = state
        .store
        .list_inbounds()
        .await
        .map_err(|error| format!("reading inbounds: {error}"))?;
    let nodes = state
        .store
        .list_nodes()
        .await
        .map_err(|error| format!("reading nodes: {error}"))?;
    let outbounds = state
        .store
        .list_outbounds()
        .await
        .map_err(|error| format!("reading outbounds: {error}"))?;
    let plan = crate::panel::subscription_names::plan_name(access);
    let mut configs: Vec<(String, Value)> = Vec::new();
    for inbound in inbounds
        .iter()
        .filter(|inbound| inbound.enabled && access.inbound_ids.contains(&inbound.id))
    {
        if inbound_filter.is_some_and(|filter| filter != inbound.id.as_str()) {
            continue;
        }
        for node_id in &inbound.nodes {
            if node_filter.is_some_and(|filter| filter != node_id.as_str()) {
                continue;
            }
            let Some(node) = nodes
                .iter()
                .find(|node| !node.revoked && node.id.to_string() == *node_id)
            else {
                continue;
            };
            let Some(node_address) = node
                .address
                .clone()
                .filter(|address| !address.trim().is_empty())
            else {
                continue;
            };
            let Some(user) = inbound
                .users
                .iter()
                .find(|user| user.subscription_id == access.subscription_id && user.enabled)
            else {
                continue;
            };
            let route = crate::panel::subscription_links::route_outbound(access, &inbound.id);
            if !crate::panel::subscription_links::route_outbound_allowed(access, route) {
                continue;
            }
            let flags = crate::panel::subscription_names::country_flags(
                crate::panel::subscription_names::outbound_country(&outbounds, route),
                node.country.as_deref(),
            );
            let remark = crate::panel::subscription_names::base_name(
                &flags,
                plan.as_deref(),
                &crate::panel::subscription_names::city_name(node),
            );
            let groups = state
                .store
                .listener_groups_for_node(node.id)
                .await
                .map_err(|error| format!("reading listener groups: {error}"))?;
            let group = groups.iter().find(|group| {
                group.inbound_id == inbound.id && Some(group.outbound_id.as_str()) == route
            });
            let group_port = group.map(|group| group.port);
            let group_address = group.and_then(|group| {
                (!group.address.trim().is_empty()).then_some(group.address.as_str())
            });
            let ws = crate::control::ws_transport(&inbound.settings);
            let address = ws
                .as_ref()
                .map_or_else(|| node_address.clone(), |ws| ws.link_host().to_owned());
            let port = match &ws {
                Some(ws) => u64::from(ws.client_port),
                None => group_port
                    .map(u64::from)
                    .or_else(|| inbound.settings.get("port").and_then(Value::as_u64))
                    .or_else(|| {
                        inbound
                            .settings
                            .get("interface")
                            .and_then(|interface| interface.get("listen_port"))
                            .and_then(Value::as_u64)
                    })
                    .unwrap_or(0),
            };
            if address.trim().is_empty() || !(1..=u64::from(u16::MAX)).contains(&port) {
                continue;
            }
            let client_address = tunnel_client_address(inbound, user, group_address);
            let generated = outbound_for(inbound, user, &address, port, client_address.as_deref());
            let variables = template_variables(
                inbound,
                user,
                node,
                access.subscription_id,
                &address,
                port,
                &remark,
                client_address.as_deref(),
            );
            let config = inbound
                .settings
                .get(TEMPLATE_KEY)
                .and_then(|template| {
                    render_template(
                        inbound,
                        template.clone(),
                        &variables,
                        generated.clone(),
                        &remark,
                    )
                })
                .or_else(|| {
                    generated.map(|outbound| {
                        crate::panel::links::xray_config_with_outbound(&remark, outbound)
                    })
                });
            if let Some(config) = config {
                configs.push((remark, config));
            }
        }
    }
    let names = crate::panel::subscription_names::number_names(
        configs.iter().map(|(name, _)| name.clone()).collect(),
    );
    Ok(configs
        .into_iter()
        .zip(names)
        .map(|((_, mut config), name)| {
            config["remarks"] = Value::String(name);
            config
        })
        .collect())
}

/// Render a custom full-config template, substituting placeholders and adding
/// the generated outbound when requested.
fn render_template(
    inbound: &InboundRecord,
    raw: Value,
    variables: &BTreeMap<String, Value>,
    generated: Option<Value>,
    remark: &str,
) -> Option<Value> {
    let template = match raw {
        Value::Object(_) => raw,
        Value::String(text) => serde_json::from_str(&text).ok()?,
        _ => return None,
    };
    let mut config = substitute(template, variables);
    let object = config.as_object_mut()?;
    let has_remarks = object
        .get("remarks")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty());
    if !has_remarks {
        object.insert(
            "remarks".to_owned(),
            Value::String(remark.trim().to_owned()),
        );
    }
    let inject = inbound
        .settings
        .get(INJECT_KEY)
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if inject && let Some(outbound) = generated {
        inject_outbound(object, outbound);
    }
    Some(config)
}

fn inject_outbound(object: &mut Map<String, Value>, outbound: Value) {
    let Some(outbounds) = object.get_mut("outbounds").and_then(Value::as_array_mut) else {
        object.insert("outbounds".to_owned(), Value::Array(vec![outbound]));
        return;
    };
    let placeholder = outbounds.iter().position(|item| {
        item.get("tag").and_then(Value::as_str) == Some("proxy") && item.get("protocol").is_none()
    });
    if let Some(index) = placeholder {
        outbounds[index] = outbound;
        return;
    }
    if !outbounds
        .iter()
        .any(|item| item.get("tag").and_then(Value::as_str) == Some("proxy"))
    {
        outbounds.insert(0, outbound);
    }
}

/// Recursively replace `{{key}}` placeholders in a JSON template. A string that
/// is exactly one placeholder keeps the placeholder value's JSON type; embedded
/// placeholders are replaced with the value's text form.
fn substitute(value: Value, variables: &BTreeMap<String, Value>) -> Value {
    match value {
        Value::String(text) => {
            if let Some(key) = exact_placeholder(&text) {
                return variables.get(key).cloned().unwrap_or(Value::String(text));
            }
            let mut rendered = String::with_capacity(text.len());
            let mut rest = text.as_str();
            while let Some(start) = rest.find("{{") {
                rendered.push_str(&rest[..start]);
                let after_start = &rest[start + 2..];
                let Some(end) = after_start.find("}}") else {
                    rendered.push_str(&rest[start..]);
                    rest = "";
                    break;
                };
                let key = after_start[..end].trim();
                match variables.get(key) {
                    Some(value) => rendered.push_str(&value_as_text(value)),
                    None => rendered.push_str(&rest[start..start + 2 + end + 2]),
                }
                rest = &after_start[end + 2..];
            }
            rendered.push_str(rest);
            Value::String(rendered)
        }
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| substitute(item, variables))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| (key, substitute(value, variables)))
                .collect(),
        ),
        other => other,
    }
}

fn exact_placeholder(text: &str) -> Option<&str> {
    let trimmed = text.trim();
    let key = trimmed.strip_prefix("{{")?.strip_suffix("}}")?;
    (!key.contains("{{") && !key.contains("}}")).then(|| key.trim())
}

fn value_as_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn template_variables(
    inbound: &InboundRecord,
    user: &InboundUserRecord,
    node: &NodeSummary,
    subscription_id: u64,
    address: &str,
    port: u64,
    remark: &str,
    client_address: Option<&str>,
) -> BTreeMap<String, Value> {
    let mut variables = BTreeMap::new();
    if let Some(credentials) = user.credentials.as_object() {
        for (key, value) in credentials {
            variables.insert(key.clone(), value.clone());
        }
    }
    if let Some(ws) = crate::control::ws_transport(&inbound.settings) {
        variables.insert("host".to_owned(), Value::String(ws.host.clone()));
        variables.insert("path".to_owned(), Value::String(ws.path.clone()));
        variables.insert("sni".to_owned(), Value::String(ws.host.clone()));
        variables.insert("client_port".to_owned(), json!(ws.client_port));
        variables.insert("tls".to_owned(), json!(ws.tls));
    }
    if let Some(settings) = inbound.settings.as_object() {
        for key in [
            "method",
            "sni",
            "insecure",
            "obfs",
            "obfs_password",
            "pin_sha256",
        ] {
            if let Some(value) = settings.get(key) {
                variables.insert(key.to_owned(), value.clone());
            }
        }
    }
    variables.insert(
        "node_name".to_owned(),
        Value::String(node.display_name.clone().unwrap_or_default()),
    );
    variables.insert("node_id".to_owned(), Value::String(node.id.to_string()));
    variables.insert("inbound_id".to_owned(), Value::String(inbound.id.clone()));
    variables.insert("subscription_id".to_owned(), json!(subscription_id));
    variables.insert(
        "protocol".to_owned(),
        Value::String(inbound.protocol.clone()),
    );
    variables.insert("address".to_owned(), Value::String(address.to_owned()));
    variables.insert("port".to_owned(), json!(port));
    variables.insert("remark".to_owned(), Value::String(remark.to_owned()));
    if let Some(client_address) = client_address {
        variables.insert(
            "client_address".to_owned(),
            Value::String(client_address.to_owned()),
        );
    }
    variables
}

fn outbound_for(
    inbound: &InboundRecord,
    user: &InboundUserRecord,
    address: &str,
    port: u64,
    client_address: Option<&str>,
) -> Option<Value> {
    match inbound.protocol.as_str() {
        "shadowsocks" => shadowsocks_outbound(inbound, user, address, port),
        "trojan" => trojan_outbound(inbound, user, address, port),
        "socks" | "http" => proxy_outbound(inbound, user, address, port),
        "wireguard" => wireguard_outbound(inbound, user, address, port, client_address),
        _ => None,
    }
}

fn tunnel_client_address(
    inbound: &InboundRecord,
    user: &InboundUserRecord,
    group_address: Option<&str>,
) -> Option<String> {
    if !matches!(inbound.protocol.as_str(), "wireguard" | "amneziawg") {
        return None;
    }
    let interface_address = inbound
        .settings
        .get("interface")?
        .get("address")?
        .as_str()?;
    let stored_address = user.credentials.get("allowed_ips")?.as_str()?;
    Some(match group_address {
        Some(group_address) => {
            crate::panel::links::remap_allowed_ips(stored_address, interface_address, group_address)
        }
        None => stored_address.to_owned(),
    })
}

fn wireguard_outbound(
    inbound: &InboundRecord,
    user: &InboundUserRecord,
    address: &str,
    port: u64,
    client_address: Option<&str>,
) -> Option<Value> {
    if inbound.protocol != "wireguard" {
        return None;
    }
    let interface = inbound.settings.get("interface")?;
    let server_public =
        crate::panel::provision::wireguard_public_key(interface.get("private_key")?.as_str()?)?;
    let client_private = user.credentials.get("private_key")?.as_str()?;
    let client_address = client_address?;
    let mtu = interface
        .get("mtu")
        .and_then(Value::as_u64)
        .filter(|mtu| *mtu > 0)
        .unwrap_or(1280);
    let mut peer = json!({
        "publicKey": server_public,
        "endpoint": format!("{address}:{port}"),
        "allowedIPs": ["0.0.0.0/0", "::/0"]
    });
    if let Some(preshared_key) = user
        .credentials
        .get("preshared_key")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    {
        peer["preSharedKey"] = json!(preshared_key);
    }
    if let Some(keepalive) = user
        .credentials
        .get("persistent_keepalive")
        .and_then(Value::as_u64)
        .filter(|value| *value > 0)
    {
        peer["keepAlive"] = json!(keepalive);
    }
    Some(json!({
        "tag": "proxy",
        "protocol": "wireguard",
        "settings": {
            "secretKey": client_private,
            "address": [client_address],
            "peers": [peer],
            "mtu": mtu,
            "domainStrategy": "ForceIP"
        }
    }))
}

fn shadowsocks_outbound(
    inbound: &InboundRecord,
    user: &InboundUserRecord,
    address: &str,
    port: u64,
) -> Option<Value> {
    let method = inbound.settings.get("method")?.as_str()?;
    let server_psk = inbound.settings.get("server_psk")?.as_str()?;
    let user_psk = user.credentials.get("u_psk")?.as_str()?;
    let mut outbound = json!({
        "tag": "proxy",
        "protocol": "shadowsocks",
        "settings": {
            "servers": [{
                "address": address,
                "port": port,
                "method": method,
                "password": format!("{server_psk}:{user_psk}"),
                "level": 0
            }]
        },
        "mux": { "enabled": false, "concurrency": -1 }
    });
    if let Some(ws) = crate::control::ws_transport(&inbound.settings) {
        ws.validate().ok()?;
        outbound["streamSettings"] = stream_settings(&ws);
    }
    Some(outbound)
}

fn trojan_outbound(
    inbound: &InboundRecord,
    user: &InboundUserRecord,
    address: &str,
    port: u64,
) -> Option<Value> {
    let ws = crate::control::ws_transport(&inbound.settings)?;
    ws.validate().ok()?;
    let password = user
        .credentials
        .get("password")?
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    Some(json!({
        "tag": "proxy",
        "protocol": "trojan",
        "settings": {
            "servers": [{
                "address": address,
                "port": port,
                "password": password
            }]
        },
        "streamSettings": stream_settings(&ws)
    }))
}

fn proxy_outbound(
    inbound: &InboundRecord,
    user: &InboundUserRecord,
    address: &str,
    port: u64,
) -> Option<Value> {
    let auth = inbound
        .settings
        .get("auth")
        .and_then(Value::as_str)
        .unwrap_or("none");
    let mut server = json!({
        "address": address,
        "port": port
    });
    if auth == "userpass" {
        let username = user.credentials.get("username")?.as_str()?;
        let password = user.credentials.get("password")?.as_str()?;
        server["users"] = json!([{ "user": username, "pass": password }]);
    }
    Some(json!({
        "tag": "proxy",
        "protocol": inbound.protocol,
        "settings": { "servers": [server] }
    }))
}

fn stream_settings(ws: &crate::control::WsTransport) -> Value {
    let mut stream = json!({
        "network": "ws",
        "security": if ws.tls { "tls" } else { "none" },
        "wsSettings": {
            "path": ws.path.trim(),
            "host": ws.host.trim()
        }
    });
    if ws.tls {
        stream["tlsSettings"] = json!({ "serverName": ws.host.trim() });
    }
    stream
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_template_settings() {
        assert!(validate_settings(&json!({})).is_ok());
        assert!(
            validate_settings(&json!({ "subscription_xray_template": { "outbounds": [] } }))
                .is_ok()
        );
        assert!(
            validate_settings(&json!({
                "subscription_xray_template": "{\"outbounds\":[]}"
            }))
            .is_ok()
        );
        assert!(
            validate_settings(&json!({
                "subscription_xray_template": "not json"
            }))
            .is_err()
        );
        assert!(
            validate_settings(&json!({
                "subscription_xray_template": []
            }))
            .is_err()
        );
        assert!(
            validate_settings(&json!({
                "subscription_xray_inject_outbound": "yes"
            }))
            .is_err()
        );
    }

    #[test]
    fn substitutes_exact_and_embedded_placeholders() {
        let variables = BTreeMap::from([
            ("address".to_owned(), json!("vpn.example")),
            ("port".to_owned(), json!(443)),
            ("remark".to_owned(), json!("Germany")),
        ]);
        let template = json!({
            "address": "{{address}}",
            "port": "{{port}}",
            "remark": "node {{remark}}",
            "keep": "{{unknown}}"
        });
        let rendered = substitute(template, &variables);
        assert_eq!(rendered["address"], "vpn.example");
        assert_eq!(rendered["port"], 443);
        assert_eq!(rendered["remark"], "node Germany");
        assert_eq!(rendered["keep"], "{{unknown}}");
    }

    #[test]
    fn custom_templates_replace_the_proxy_placeholder() {
        let inbound = InboundRecord {
            id: "inbound".into(),
            name: "Custom".into(),
            protocol: "shadowsocks".into(),
            settings: json!({
                "subscription_xray_template": {
                    "inbounds": [],
                    "outbounds": [
                        { "tag": "proxy" },
                        { "tag": "direct", "protocol": "freedom" }
                    ]
                }
            }),
            enabled: true,
            generation: 1,
            nodes: vec!["node".into()],
            users: vec![],
            created_at: 0,
            updated_at: 0,
        };
        let variables = BTreeMap::from([("remark".to_owned(), json!("Custom"))]);
        let generated = json!({ "tag": "proxy", "protocol": "shadowsocks" });
        let config = render_template(
            &inbound,
            inbound.settings["subscription_xray_template"].clone(),
            &variables,
            Some(generated),
            "Custom",
        )
        .unwrap();
        assert_eq!(config["remarks"], "Custom");
        assert_eq!(config["outbounds"][0]["protocol"], "shadowsocks");
        assert_eq!(config["outbounds"][1]["tag"], "direct");
    }

    #[test]
    fn templates_can_disable_outbound_injection() {
        let inbound = InboundRecord {
            id: "inbound".into(),
            name: "Custom".into(),
            protocol: "custom".into(),
            settings: json!({
                "subscription_xray_inject_outbound": false,
                "subscription_xray_template": {
                    "outbounds": [{
                        "tag": "proxy",
                        "protocol": "shadowsocks",
                        "settings": { "servers": [{ "address": "{{address}}" }] }
                    }]
                }
            }),
            enabled: true,
            generation: 1,
            nodes: vec![],
            users: vec![],
            created_at: 0,
            updated_at: 0,
        };
        let variables = BTreeMap::from([("address".to_owned(), json!("vpn.example"))]);
        let generated = json!({ "tag": "proxy", "protocol": "shadowsocks" });
        let config = render_template(
            &inbound,
            inbound.settings["subscription_xray_template"].clone(),
            &variables,
            Some(generated),
            "Custom",
        )
        .unwrap();
        assert_eq!(
            config["outbounds"][0]["settings"]["servers"][0]["address"],
            "vpn.example"
        );
    }
}
