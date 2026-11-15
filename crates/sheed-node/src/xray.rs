//! Xray/VLESS configuration rendering.
//!
//! Inbound settings are the Xray inbound object itself. The node owns the
//! top-level config, adds the default outbounds, and injects the panel-owned
//! client list from per-subscription credentials. This keeps the panel as the
//! only authority for users while preserving full access to Xray stream,
//! sniffing, and transport settings.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use sheed_control::{InboundSpec, PolicyRoute};

#[derive(Clone)]
pub struct RenderedInbound {
    pub tag: String,
    pub config: Value,
    pub clients: BTreeMap<String, Value>,
}

#[derive(Clone)]
pub struct RenderedXray {
    pub config: String,
    pub signature: String,
    pub inbounds: Vec<RenderedInbound>,
    pub outbounds: BTreeMap<String, Value>,
    pub rules: Vec<Value>,
}

pub fn render_config(
    inbounds: &[&InboundSpec],
    routes: &[PolicyRoute],
    api: &str,
) -> Result<String> {
    Ok(render(inbounds, routes, api)?.config)
}

pub fn render(
    inbounds: &[&InboundSpec],
    routes: &[PolicyRoute],
    api: &str,
) -> Result<RenderedXray> {
    render_with_access_log(inbounds, routes, api, None)
}

pub fn render_with_access_log(
    inbounds: &[&InboundSpec],
    routes: &[PolicyRoute],
    api: &str,
    access_log: Option<&std::path::Path>,
) -> Result<RenderedXray> {
    let mut ports = BTreeSet::new();
    let mut tags = BTreeSet::new();
    let mut rendered = Vec::with_capacity(inbounds.len());
    let mut signature_parts = Vec::with_capacity(inbounds.len());
    let mut default_marks = BTreeMap::new();
    let mut specific_marks = BTreeMap::new();
    let mut route_marks = BTreeSet::new();
    for route in routes {
        if route.fwmark > u32::MAX as u64 {
            bail!(
                "route mark {} does not fit in a 32-bit fwmark",
                route.fwmark
            );
        }
        route_marks.insert(route.fwmark);
        match route.inbound_id.as_deref() {
            Some(inbound_id) => {
                specific_marks.insert((inbound_id, route.subscription_id), route.fwmark);
            }
            None => {
                default_marks.insert(route.subscription_id, route.fwmark);
            }
        }
    }
    let mut emails_by_mark: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();

    for inbound in inbounds {
        signature_parts.push(json!({
            "id": inbound.id,
            "name": inbound.name,
            "protocol": inbound.protocol,
            "enabled": inbound.enabled,
            "settings": inbound.settings,
        }));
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
        validate_stream_settings(&inbound.id, object)?;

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
            render_clients(
                inbound,
                &default_marks,
                &specific_marks,
                &mut emails_by_mark,
            )?
        } else {
            Vec::new()
        };
        let clients_map = clients
            .iter()
            .filter_map(|client| {
                client
                    .get("email")
                    .and_then(Value::as_str)
                    .map(|email| (email.to_owned(), client.clone()))
            })
            .collect();
        inner.insert("clients".into(), Value::Array(clients));

        rendered.push(RenderedInbound {
            tag: tag.clone(),
            config: value,
            clients: clients_map,
        });
    }

    let (api_listen, api_port) = split_api(api)?;
    let api_inbound = json!({
        "tag": "api",
        "listen": api_listen,
        "port": api_port,
        "protocol": "dokodemo-door",
        "settings": { "address": "127.0.0.1" }
    });
    let outbounds = route_marks
        .iter()
        .map(|mark| {
            (
                route_tag(*mark),
                json!({
                    "tag": route_tag(*mark),
                    "protocol": "freedom",
                    "streamSettings": {
                        "sockopt": { "mark": *mark }
                    }
                }),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut rules = vec![json!({
        "type": "field",
        "inboundTag": ["api"],
        "outboundTag": "api"
    })];
    for (mark, emails) in &emails_by_mark {
        rules.push(json!({
            "type": "field",
            "user": emails,
            "outboundTag": route_tag(*mark),
            "ruleTag": route_tag(*mark)
        }));
    }
    let log = match access_log {
        Some(path) => json!({
            "loglevel": "warning",
            "access": path.display().to_string()
        }),
        None => json!({ "loglevel": "warning" }),
    };
    let config = json!({
        "log": log,
        "api": {
            "tag": "api",
            "services": ["HandlerService", "RoutingService", "StatsService"]
        },
        "stats": {},
        "policy": {
            "levels": {
                "0": { "statsUserUplink": true, "statsUserDownlink": true }
            },
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true
            }
        },
        "inbounds": std::iter::once(api_inbound)
            .chain(rendered.iter().map(|inbound| inbound.config.clone()))
            .collect::<Vec<_>>(),
        "outbounds": outbounds.values().cloned().collect::<Vec<_>>(),
        "routing": { "rules": rules }
    });
    let mut encoded = serde_json::to_string_pretty(&config).context("encoding Xray config")?;
    encoded.push('\n');
    Ok(RenderedXray {
        config: encoded,
        signature: serde_json::to_string(&signature_parts).context("encoding Xray signature")?,
        inbounds: rendered,
        outbounds,
        rules,
    })
}

fn route_tag(mark: u64) -> String {
    format!("sheed-route-{mark}")
}

fn split_api(api: &str) -> Result<(String, u16)> {
    let (host, port) = api
        .rsplit_once(':')
        .with_context(|| format!("Xray API address {api} must be host:port"))?;
    let port = port
        .parse::<u16>()
        .with_context(|| format!("Xray API port {port} is invalid"))?;
    if host.is_empty() {
        bail!("Xray API address needs a host");
    }
    Ok((host.trim_matches(['[', ']']).to_owned(), port))
}

/// Reject XHTTP stream settings a client could not import.
fn validate_stream_settings(
    inbound_id: &str,
    object: &serde_json::Map<String, Value>,
) -> Result<()> {
    let Some(stream) = object.get("streamSettings").and_then(Value::as_object) else {
        return Ok(());
    };
    let network = stream
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("tcp");
    if network != "xhttp" {
        return Ok(());
    }
    let xhttp = stream
        .get("xhttpSettings")
        .and_then(Value::as_object)
        .with_context(|| {
            format!("XHTTP inbound {inbound_id} needs streamSettings.xhttpSettings")
        })?;
    let path = xhttp.get("path").and_then(Value::as_str).unwrap_or("");
    if !path.starts_with('/') {
        bail!("XHTTP inbound {inbound_id} needs a path starting with `/`");
    }
    if path.contains('\n') || path.contains('\r') {
        bail!("XHTTP inbound {inbound_id} path must be one line");
    }
    if let Some(mode) = xhttp.get("mode").and_then(Value::as_str)
        && !["auto", "packet-up", "stream-up", "stream-one"].contains(&mode)
    {
        bail!("XHTTP inbound {inbound_id} has unknown mode `{mode}`");
    }
    if let Some(host) = xhttp.get("host").and_then(Value::as_str)
        && (host.contains('\n') || host.contains('\r'))
    {
        bail!("XHTTP inbound {inbound_id} host must be one line");
    }
    Ok(())
}

fn render_clients(
    inbound: &InboundSpec,
    default_marks: &BTreeMap<u64, u64>,
    specific_marks: &BTreeMap<(&str, u64), u64>,
    emails_by_mark: &mut BTreeMap<u64, BTreeSet<String>>,
) -> Result<Vec<Value>> {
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
        let Some(mark) = specific_marks
            .get(&(inbound.id.as_str(), user.subscription_id))
            .copied()
            .or_else(|| default_marks.get(&user.subscription_id).copied())
        else {
            continue;
        };
        let email = format!("sheed-{}-{mark}", user.subscription_id);
        if !emails.insert(email.clone()) {
            bail!("VLESS inbound {} repeats client email {email}", inbound.id);
        }
        client.insert("email".into(), json!(email));
        emails_by_mark.entry(mark).or_default().insert(email);
        clients.push(Value::Object(client));
    }
    Ok(clients)
}

#[cfg(test)]
mod tests {
    use super::{render_config, render_with_access_log};
    use serde_json::{Value, json};
    use sheed_control::{InboundSpec, InboundUser, PolicyRoute};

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

    fn route(subscription_id: u64, inbound_id: Option<&str>, fwmark: u64) -> PolicyRoute {
        PolicyRoute {
            subscription_id,
            fwmark,
            inbound_id: inbound_id.map(str::to_owned),
            outbound_id: "outbound-1".into(),
            blackhole: false,
        }
    }

    fn render(inbounds: &[&InboundSpec], routes: &[PolicyRoute]) -> anyhow::Result<String> {
        render_config(inbounds, routes, "127.0.0.1:10085")
    }

    fn parse(config: &str) -> Value {
        serde_json::from_str(config).unwrap()
    }

    #[test]
    fn access_log_is_written_into_the_config() {
        let users = vec![InboundUser {
            subscription_id: 1,
            enabled: true,
            credentials: json!({ "id": "11111111-1111-1111-1111-111111111111" }).to_string(),
        }];
        let inbound = InboundSpec {
            id: "inbound-1".into(),
            name: "vless".into(),
            protocol: "vless".into(),
            enabled: true,
            settings: json!({ "port": 443 }).to_string(),
            users,
        };
        let rendered = render_with_access_log(
            &[&inbound],
            &[],
            "127.0.0.1:10085",
            Some(std::path::Path::new("/tmp/xray-access.log")),
        )
        .unwrap();
        let config: Value = serde_json::from_str(&rendered.config).unwrap();
        assert_eq!(config["log"]["access"], "/tmp/xray-access.log");
    }

    #[test]
    fn renders_inbound_clients_marks_and_api_rules() {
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
        let routes = [route(1, None, 1_000_000), route(2, None, 2_000_000)];
        let value = parse(&render(&[&spec], &routes).unwrap());
        assert_eq!(value["inbounds"][0]["tag"], "api");
        assert_eq!(value["inbounds"][1]["protocol"], "vless");
        assert_eq!(value["inbounds"][1]["tag"], "vless-inbound-1");
        assert_eq!(value["inbounds"][1]["settings"]["decryption"], "none");
        assert_eq!(value["inbounds"][1]["streamSettings"]["security"], "tls");
        assert_eq!(
            value["inbounds"][1]["settings"]["clients"],
            json!([{
                "id": "11111111-1111-1111-1111-111111111111",
                "email": "sheed-1-1000000"
            }])
        );
        assert!(
            value["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|outbound| {
                    outbound["tag"] == "sheed-route-1000000"
                        && outbound["streamSettings"]["sockopt"]["mark"] == 1_000_000
                })
        );
        assert!(
            value["routing"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| {
                    rule["outboundTag"] == "sheed-route-1000000"
                        && rule["user"] == json!(["sheed-1-1000000"])
                })
        );
        assert!(
            value["routing"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| {
                    rule["inboundTag"] == json!(["api"]) && rule["outboundTag"] == "api"
                })
        );
    }

    #[test]
    fn xhttp_stream_settings_are_validated() {
        fn spec(settings: Value) -> InboundSpec {
            InboundSpec {
                id: "inbound-1".into(),
                name: "xhttp".into(),
                protocol: "vless".into(),
                enabled: true,
                settings: settings.to_string(),
                users: vec![],
            }
        }
        let valid = spec(json!({
            "port": 443,
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "xhttpSettings": { "path": "/xhttp", "mode": "auto", "host": "cdn.test" }
            }
        }));
        assert!(render(&[&valid], &[]).is_ok());

        let missing = spec(json!({
            "port": 443,
            "streamSettings": { "network": "xhttp", "security": "tls" }
        }));
        assert!(render(&[&missing], &[]).is_err());

        let bad_path = spec(json!({
            "port": 443,
            "streamSettings": {
                "network": "xhttp",
                "xhttpSettings": { "path": "xhttp" }
            }
        }));
        assert!(render(&[&bad_path], &[]).is_err());

        let bad_mode = spec(json!({
            "port": 443,
            "streamSettings": {
                "network": "xhttp",
                "xhttpSettings": { "path": "/x", "mode": "sideways" }
            }
        }));
        assert!(render(&[&bad_mode], &[]).is_err());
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
        let value = parse(&render(&[&spec], &[route(1, None, 1_000_000)]).unwrap());
        assert_eq!(value["inbounds"][1]["settings"]["clients"], json!([]));
        assert_eq!(value["inbounds"][1]["port"], 443);
    }

    #[test]
    fn per_inbound_route_marks_produce_distinct_emails() {
        let first = inbound(
            "inbound-1",
            443,
            vec![user(
                1,
                json!({ "id": "11111111-1111-1111-1111-111111111111" }),
            )],
        );
        let second = inbound(
            "inbound-2",
            8443,
            vec![user(
                1,
                json!({ "id": "11111111-1111-1111-1111-111111111111" }),
            )],
        );
        let routes = [
            route(1, None, 1_000_000),
            route(1, Some("inbound-2"), 2_000_000),
        ];
        let value = parse(&render(&[&first, &second], &routes).unwrap());
        assert_eq!(
            value["inbounds"][1]["settings"]["clients"][0]["email"],
            "sheed-1-1000000"
        );
        assert_eq!(
            value["inbounds"][2]["settings"]["clients"][0]["email"],
            "sheed-1-2000000"
        );
    }

    #[test]
    fn users_without_a_route_are_fail_closed() {
        let spec = inbound(
            "inbound-1",
            443,
            vec![user(
                1,
                json!({ "id": "11111111-1111-1111-1111-111111111111" }),
            )],
        );
        let value = parse(&render(&[&spec], &[]).unwrap());
        assert_eq!(value["inbounds"][1]["settings"]["clients"], json!([]));
    }

    #[test]
    fn duplicate_ports_and_tags_are_rejected() {
        let first = inbound("inbound-1", 443, Vec::new());
        let second = inbound("inbound-2", 443, Vec::new());
        let error = render(&[&first, &second], &[]).unwrap_err();
        assert!(error.to_string().contains("share port 443"));

        let mut second = inbound("inbound-2", 8443, Vec::new());
        second.settings = json!({ "port": 8443, "tag": "vless-inbound-1" }).to_string();
        let error = render(&[&first, &second], &[]).unwrap_err();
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
        let routes = [route(1, None, 1_000_000), route(2, None, 2_000_000)];
        let error = render(&[&spec], &routes).unwrap_err();
        assert!(error.to_string().contains("repeat id"));

        let spec = inbound("inbound-1", 443, vec![user(1, json!({}))]);
        let error = render(&[&spec], &[route(1, None, 1_000_000)]).unwrap_err();
        assert!(error.to_string().contains("need a non-empty id"));
    }

    #[test]
    fn non_vless_settings_are_rejected() {
        let mut spec = inbound("inbound-1", 443, Vec::new());
        spec.settings = json!({ "port": 443, "protocol": "vmess" }).to_string();
        let error = render(&[&spec], &[]).unwrap_err();
        assert!(error.to_string().contains("protocol \"vless\""));
    }
}
