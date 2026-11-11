//! Xray/VLESS configuration rendering.
//!
//! Inbound settings are the Xray inbound object itself. The node owns the
//! top-level config, adds the default outbounds, and injects the panel-owned
//! client list from per-subscription credentials. This keeps the panel as the
//! only authority for users while preserving full access to Xray stream,
//! sniffing, and transport settings.

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use sheed_control::InboundSpec;

pub fn render_config(inbounds: &[&InboundSpec]) -> Result<String> {
    let mut ports = BTreeSet::new();
    let mut tags = BTreeSet::new();
    let mut rendered = Vec::with_capacity(inbounds.len());

    for inbound in inbounds {
        let mut value: Value = serde_json::from_str(&inbound.settings).with_context(|| {
            format!(
                "parsing VLESS settings for inbound {} ({})",
                inbound.id, inbound.name
            )
        })?;
        let object = value.as_object_mut().with_context(|| {
            format!(
                "VLESS settings for inbound {} must be a JSON object",
                inbound.id
            )
        })?;

        if let Some(protocol) = object.get("protocol")
            && protocol.as_str() != Some("vless")
        {
            bail!(
                "VLESS settings for inbound {} must use protocol \"vless\"",
                inbound.id
            );
        }
        object.insert("protocol".into(), json!("vless"));

        let port = object
            .get("port")
            .and_then(Value::as_u64)
            .filter(|port| (1..=u16::MAX as u64).contains(port))
            .with_context(|| {
                format!(
                    "VLESS settings for inbound {} need port 1-65535",
                    inbound.id
                )
            })?;
        if !ports.insert(port) {
            bail!("VLESS inbounds share port {port}");
        }

        let tag = match object.get("tag").and_then(Value::as_str) {
            Some(tag) if !tag.trim().is_empty() => tag.to_owned(),
            _ => format!("vless-{}", inbound.id),
        };
        if !tags.insert(tag.clone()) {
            bail!("VLESS inbounds share tag {tag}");
        }
        object.insert("tag".into(), json!(tag));

        if let Some(listen) = object.get("listen")
            && !listen.is_string()
        {
            bail!("VLESS listen for inbound {} must be a string", inbound.id);
        }

        let inner = object
            .entry("settings")
            .or_insert_with(|| Value::Object(Map::new()));
        let inner = inner.as_object_mut().with_context(|| {
            format!(
                "VLESS inbound {} settings.settings must be an object",
                inbound.id
            )
        })?;
        inner.entry("decryption").or_insert_with(|| json!("none"));
        let clients = if inbound.enabled {
            render_clients(inbound)?
        } else {
            Vec::new()
        };
        inner.insert("clients".into(), Value::Array(clients));

        rendered.push(value);
    }

    let config = json!({
        "log": { "loglevel": "warning" },
        "inbounds": rendered,
        "outbounds": [
            { "protocol": "freedom", "tag": "direct" },
            { "protocol": "blackhole", "tag": "block" }
        ]
    });
    let mut out = serde_json::to_string_pretty(&config).context("encoding Xray config")?;
    out.push('\n');
    Ok(out)
}

fn render_clients(inbound: &InboundSpec) -> Result<Vec<Value>> {
    let mut ids = BTreeSet::new();
    let mut emails = BTreeSet::new();
    let mut clients = Vec::new();
    for user in inbound.users.iter().filter(|user| user.enabled) {
        let mut client: Map<String, Value> =
            serde_json::from_str(&user.credentials).with_context(|| {
                format!(
                    "parsing VLESS credentials for subscription {}",
                    user.subscription_id
                )
            })?;
        let id = client
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .with_context(|| {
                format!(
                    "VLESS credentials for subscription {} need a non-empty id",
                    user.subscription_id
                )
            })?;
        if !ids.insert(id.to_owned()) {
            bail!("VLESS credentials repeat id {id} on inbound {}", inbound.id);
        }
        if let Some(flow) = client.get("flow")
            && !flow.is_string()
        {
            bail!(
                "VLESS flow for subscription {} must be a string",
                user.subscription_id
            );
        }
        let email = match client.get("email").and_then(Value::as_str) {
            Some(email) if !email.trim().is_empty() => email.to_owned(),
            _ => format!("sheed-{}", user.subscription_id),
        };
        if !emails.insert(email.clone()) {
            bail!("VLESS inbound {} repeats client email {email}", inbound.id);
        }
        client.insert("email".into(), json!(email));
        clients.push(Value::Object(client));
    }
    Ok(clients)
}

#[cfg(test)]
mod tests {
    use super::render_config;
    use serde_json::{Value, json};
    use sheed_control::{InboundSpec, InboundUser};

    fn inbound(id: &str, port: u16, users: Vec<InboundUser>) -> InboundSpec {
        InboundSpec {
            id: id.into(),
            name: "vless-main".into(),
            protocol: "vless".into(),
            enabled: true,
            settings: json!({
                "listen": "0.0.0.0",
                "port": port,
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": { "certificates": [] }
                },
                "sniffing": { "enabled": true, "destOverride": ["http", "tls"] }
            })
            .to_string(),
            users,
        }
    }

    fn user(subscription_id: u64, credentials: Value) -> InboundUser {
        InboundUser {
            subscription_id,
            enabled: true,
            credentials: credentials.to_string(),
        }
    }

    fn parse(config: &str) -> Value {
        serde_json::from_str(config).unwrap()
    }

    #[test]
    fn renders_inbound_and_enabled_clients() {
        let mut second = user(
            2,
            json!({ "id": "22222222-2222-2222-2222-222222222222", "flow": "xtls-rprx-vision" }),
        );
        second.enabled = false;
        let spec = inbound(
            "inbound-1",
            443,
            vec![
                user(1, json!({ "id": "11111111-1111-1111-1111-111111111111" })),
                second,
            ],
        );
        let config = render_config(&[&spec]).unwrap();
        let value = parse(&config);
        assert_eq!(value["inbounds"][0]["protocol"], "vless");
        assert_eq!(value["inbounds"][0]["tag"], "vless-inbound-1");
        assert_eq!(value["inbounds"][0]["settings"]["decryption"], "none");
        assert_eq!(value["inbounds"][0]["streamSettings"]["security"], "tls");
        assert_eq!(
            value["inbounds"][0]["settings"]["clients"],
            json!([{
                "id": "11111111-1111-1111-1111-111111111111",
                "email": "sheed-1"
            }])
        );
        assert_eq!(value["outbounds"][0]["protocol"], "freedom");
    }

    #[test]
    fn disabled_inbound_keeps_the_listener_without_clients() {
        let mut spec = inbound(
            "inbound-1",
            443,
            vec![user(
                1,
                json!({ "id": "11111111-1111-1111-1111-111111111111" }),
            )],
        );
        spec.enabled = false;
        let value = parse(&render_config(&[&spec]).unwrap());
        assert_eq!(value["inbounds"][0]["settings"]["clients"], json!([]));
        assert_eq!(value["inbounds"][0]["port"], 443);
    }

    #[test]
    fn custom_client_email_is_preserved_but_must_be_unique() {
        let spec = inbound(
            "inbound-1",
            443,
            vec![
                user(
                    1,
                    json!({
                        "id": "11111111-1111-1111-1111-111111111111",
                        "email": "alice@example.test"
                    }),
                ),
                user(
                    2,
                    json!({
                        "id": "22222222-2222-2222-2222-222222222222",
                        "email": "alice@example.test"
                    }),
                ),
            ],
        );
        let error = render_config(&[&spec]).unwrap_err();
        assert!(error.to_string().contains("repeats client email"));
    }

    #[test]
    fn duplicate_ports_and_tags_are_rejected() {
        let first = inbound("inbound-1", 443, Vec::new());
        let second = inbound("inbound-2", 443, Vec::new());
        let error = render_config(&[&first, &second]).unwrap_err();
        assert!(error.to_string().contains("share port 443"));

        let mut second = inbound("inbound-2", 8443, Vec::new());
        second.settings = json!({ "port": 8443, "tag": "vless-inbound-1" }).to_string();
        let error = render_config(&[&first, &second]).unwrap_err();
        assert!(error.to_string().contains("share tag"));
    }

    #[test]
    fn missing_or_duplicate_client_ids_are_rejected() {
        let spec = inbound(
            "inbound-1",
            443,
            vec![
                user(1, json!({ "id": "11111111-1111-1111-1111-111111111111" })),
                user(2, json!({ "id": "11111111-1111-1111-1111-111111111111" })),
            ],
        );
        let error = render_config(&[&spec]).unwrap_err();
        assert!(error.to_string().contains("repeat id"));

        let spec = inbound("inbound-1", 443, vec![user(1, json!({}))]);
        let error = render_config(&[&spec]).unwrap_err();
        assert!(error.to_string().contains("need a non-empty id"));
    }

    #[test]
    fn non_vless_settings_are_rejected() {
        let mut spec = inbound("inbound-1", 443, Vec::new());
        spec.settings = json!({ "port": 443, "protocol": "vmess" }).to_string();
        let error = render_config(&[&spec]).unwrap_err();
        assert!(error.to_string().contains("protocol \"vless\""));
    }
}
