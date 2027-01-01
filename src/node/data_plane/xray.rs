//! Xray core orchestration.
//!
//! One Xray process is rendered per Xray-engine inbound (VLESS/VMess, or
//! Trojan/Shadowsocks/SOCKS/HTTP/mixed with `engine = "xray"`). Every
//! `(inbound, outbound)` listener group becomes a separate inbound/port pair.
//! Each group's egress outbound carries the group's kernel mark so Xray traffic
//! obeys the same policy routing as the other data-plane cores.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::{Map, Value, json};

use crate::control::{InboundSpec, InboundUser, ListenerGroup};
use crate::node::process::{ProcessSpec, ProcessSupervisor};
use crate::xray_config::{self, XraySettings};

use super::plan::ProtocolPlan;
use super::{
    Projection, ensure_group_process, reconcile_group_process, safe_state_stem, stats_address,
    write_atomic,
};

pub(super) struct XrayGroup {
    pub config_path: PathBuf,
    pub map_path: PathBuf,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub process: Option<ProcessSupervisor>,
    pub last_signature: Option<String>,
}

struct PlannedXray {
    key: String,
    config_path: PathBuf,
    map_path: PathBuf,
    cert_path: Option<PathBuf>,
    key_path: Option<PathBuf>,
    cert_pem: Option<String>,
    key_pem: Option<String>,
    config: String,
    map: String,
    signature: String,
}

struct PlannedListener<'a> {
    group: ListenerGroup,
    users: Vec<&'a InboundUser>,
}

fn plan(projection: &Projection) -> Result<ProtocolPlan<Vec<PlannedXray>>> {
    let Some(set) = projection.inbounds.as_ref() else {
        return Ok(ProtocolPlan::Keep);
    };
    let mut inbounds: Vec<InboundSpec> = set
        .inbounds
        .iter()
        .filter(|inbound| {
            inbound.enabled
                && xray_config::uses_xray_engine_str(&inbound.protocol, &inbound.settings)
        })
        .cloned()
        .collect();
    if inbounds.is_empty() {
        return Ok(ProtocolPlan::Stop);
    }
    inbounds.sort_by(|left, right| left.id.cmp(&right.id));

    let api_host = projection
        .xray_api
        .rsplit_once(':')
        .map(|(host, _)| host.to_owned())
        .unwrap_or_else(|| "127.0.0.1".into());
    let mut planned = Vec::new();
    let mut api_index = 0usize;
    for inbound in inbounds {
        let settings_value: Value = serde_json::from_str(&inbound.settings)
            .with_context(|| format!("parsing Xray settings for {}", inbound.id))?;
        let cfg = xray_config::parse_settings(&inbound.protocol, &settings_value)
            .map_err(anyhow::Error::msg)
            .with_context(|| format!("parsing Xray settings for {}", inbound.id))?;
        let listeners = groups_for_inbound(projection, &inbound, &cfg);
        if listeners.is_empty() {
            continue;
        }
        let api = stats_address(&projection.xray_api, api_index);
        api_index += 1;
        let api_port = api
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            .with_context(|| format!("Xray API address {api:?} is invalid"))?;
        let stem = safe_state_stem(&inbound.id);
        let config_path = projection
            .xray_config_path
            .with_file_name(format!("xray-{stem}.json"));
        let map_path = config_path.with_extension("map.json");
        let cert_path = config_path.with_extension("cert.pem");
        let key_path = config_path.with_extension("key.pem");
        let (server_cert, server_key, cert_pem, key_pem, group_cert_path, group_key_path) =
            server_tls_paths(&cfg, &cert_path, &key_path);
        let (config, users) = render_config(
            &inbound,
            &cfg,
            &listeners,
            &api_host,
            api_port,
            server_cert.as_deref(),
            server_key.as_deref(),
        )?;
        let mut map_users = Map::new();
        for (email, subscription_id) in &users {
            map_users.insert(email.clone(), Value::from(*subscription_id));
        }
        let map = serde_json::to_string_pretty(&json!({
            "api": api,
            "users": map_users,
        }))
        .context("encoding Xray user map")?;
        let config = serde_json::to_string_pretty(&config).context("encoding Xray config")?;
        let mut signature = config.clone();
        if let Some(pem) = &cert_pem {
            signature.push('\0');
            signature.push_str(pem);
        }
        if let Some(pem) = &key_pem {
            signature.push('\0');
            signature.push_str(pem);
        }
        planned.push(PlannedXray {
            key: inbound.id,
            config_path,
            map_path,
            cert_path: group_cert_path,
            key_path: group_key_path,
            cert_pem,
            key_pem,
            config,
            map,
            signature,
        });
    }
    Ok(ProtocolPlan::Apply(planned))
}

fn groups_for_inbound<'a>(
    projection: &'a Projection,
    inbound: &'a InboundSpec,
    cfg: &XraySettings,
) -> Vec<PlannedListener<'a>> {
    let mut groups: Vec<ListenerGroup> = projection
        .groups
        .iter()
        .filter(|group| group.inbound_id == inbound.id)
        .cloned()
        .collect();
    if groups.is_empty() && !projection.routes_authoritative {
        groups.push(ListenerGroup {
            inbound_id: inbound.id.clone(),
            outbound_id: String::new(),
            port: cfg.port,
            address: String::new(),
            fwmark: 0,
        });
    }
    groups.sort_by_key(|group| group.port);
    let mut out = Vec::new();
    for group in groups {
        let users: Vec<&InboundUser> = if group.outbound_id.is_empty() {
            inbound.users.iter().filter(|user| user.enabled).collect()
        } else {
            projection.group_users(inbound, &group)
        };
        if users.is_empty() {
            continue;
        }
        out.push(PlannedListener { group, users });
    }
    out
}

fn server_tls_paths(
    cfg: &XraySettings,
    cert_path: &Path,
    key_path: &Path,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<PathBuf>,
    Option<PathBuf>,
) {
    if let (Some(cert), Some(key)) = (&cfg.tls.cert_pem, &cfg.tls.key_pem) {
        return (
            Some(cert_path.display().to_string()),
            Some(key_path.display().to_string()),
            Some(cert.clone()),
            Some(key.clone()),
            Some(cert_path.to_path_buf()),
            Some(key_path.to_path_buf()),
        );
    }
    if let (Some(cert), Some(key)) = (&cfg.tls.cert, &cfg.tls.key) {
        return (
            Some(cert.clone()),
            Some(key.clone()),
            None,
            None,
            None,
            None,
        );
    }
    (None, None, None, None, None, None)
}

fn render_config(
    inbound: &InboundSpec,
    cfg: &XraySettings,
    listeners: &[PlannedListener<'_>],
    api_host: &str,
    api_port: u16,
    cert_path: Option<&str>,
    key_path: Option<&str>,
) -> Result<(Value, BTreeMap<String, u64>)> {
    let stream = cfg
        .server_stream_settings(cert_path, key_path)
        .map_err(anyhow::Error::msg)?;
    let mut xray_inbounds = Vec::new();
    let mut outbounds = vec![json!({"tag": "block", "protocol": "blackhole", "settings": {}})];
    let mut rules = vec![json!({
        "type": "field",
        "inboundTag": ["api-in"],
        "outboundTag": "api"
    })];
    let mut users_map = BTreeMap::new();
    for listener in listeners {
        let in_tag = format!("in-{}", listener.group.port);
        let out_tag = format!("egress-{}", listener.group.port);
        let (protocol_settings, group_users) =
            render_protocol_settings(inbound, cfg, &listener.users)?;
        users_map.extend(group_users);
        xray_inbounds.push(json!({
            "tag": in_tag,
            "listen": cfg.listen,
            "port": listener.group.port,
            "protocol": inbound.protocol,
            "settings": protocol_settings,
            "streamSettings": stream.clone(),
        }));
        let mut egress = Map::new();
        egress.insert("tag".into(), Value::String(out_tag.clone()));
        egress.insert("protocol".into(), Value::String("freedom".into()));
        if listener.group.fwmark != 0 {
            egress.insert(
                "streamSettings".into(),
                json!({"sockopt": {"mark": listener.group.fwmark}}),
            );
        }
        outbounds.push(Value::Object(egress));
        rules.push(json!({
            "type": "field",
            "inboundTag": [in_tag],
            "outboundTag": out_tag
        }));
    }
    xray_inbounds.push(json!({
        "tag": "api-in",
        "listen": api_host,
        "port": api_port,
        "protocol": "dokodemo-door",
        "settings": {"address": "127.0.0.1"}
    }));
    let config = json!({
        "log": {"loglevel": "warning"},
        "api": {"tag": "api", "services": ["HandlerService", "StatsService"]},
        "stats": {},
        "policy": {"levels": {"0": {
            "statsUserUplink": true,
            "statsUserDownlink": true
        }}},
        "inbounds": xray_inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules}
    });
    Ok((config, users_map))
}

fn render_protocol_settings(
    inbound: &InboundSpec,
    cfg: &XraySettings,
    users: &[&InboundUser],
) -> Result<(Value, BTreeMap<String, u64>)> {
    let mut users_map = BTreeMap::new();
    match inbound.protocol.as_str() {
        "vless" | "vmess" | "trojan" => {
            let mut clients = Vec::new();
            for user in users {
                let credentials = parse_user_credentials(inbound, user)?;
                let email = format!("sub:{}", user.subscription_id);
                let mut client = Map::new();
                client.insert("email".into(), Value::String(email.clone()));
                client.insert("level".into(), json!(0));
                match inbound.protocol.as_str() {
                    "vless" => {
                        let uuid = xray_config::validate_user(&credentials).map_err(|error| {
                            anyhow::anyhow!(
                                "Xray user {} on {}: {error}",
                                user.subscription_id,
                                inbound.id
                            )
                        })?;
                        client.insert("id".into(), Value::String(uuid));
                    }
                    "vmess" => {
                        let uuid = xray_config::validate_user(&credentials).map_err(|error| {
                            anyhow::anyhow!(
                                "Xray user {} on {}: {error}",
                                user.subscription_id,
                                inbound.id
                            )
                        })?;
                        client.insert("id".into(), Value::String(uuid));
                        client.insert("alterId".into(), json!(0));
                    }
                    _ => {
                        let password = credential_string(inbound, user, &credentials, "password")?;
                        client.insert("password".into(), Value::String(password));
                    }
                }
                if let Some(flow) = &cfg.flow {
                    client.insert("flow".into(), Value::String(flow.clone()));
                }
                clients.push(Value::Object(client));
                users_map.insert(email, user.subscription_id);
            }
            let mut settings_map = Map::new();
            settings_map.insert("clients".into(), Value::Array(clients));
            if inbound.protocol == "vless" {
                settings_map.insert("decryption".into(), Value::String(cfg.decryption.clone()));
            }
            Ok((Value::Object(settings_map), users_map))
        }
        "shadowsocks" => {
            let method = cfg
                .shadowsocks_method
                .as_deref()
                .context("Shadowsocks Xray settings need method")?;
            let server_psk = cfg
                .shadowsocks_server_psk
                .as_deref()
                .context("Shadowsocks Xray settings need server_psk")?;
            let mut clients = Vec::new();
            for user in users {
                let credentials = parse_user_credentials(inbound, user)?;
                let u_psk = credential_string(inbound, user, &credentials, "u_psk")?;
                let email = format!("sub:{}", user.subscription_id);
                clients.push(json!({"password": u_psk, "email": email}));
                users_map.insert(email, user.subscription_id);
            }
            Ok((
                json!({
                    "method": method,
                    "password": server_psk,
                    "clients": clients,
                }),
                users_map,
            ))
        }
        "socks" | "http" | "mixed" => {
            let proxy_protocol = inbound.protocol.as_str();
            let mut settings_map = Map::new();
            if cfg.proxy_auth_userpass {
                let mut accounts = Vec::new();
                for user in users {
                    let credentials = parse_user_credentials(inbound, user)?;
                    let username = credential_string(inbound, user, &credentials, "username")?;
                    let password = credential_string(inbound, user, &credentials, "password")?;
                    accounts.push(json!({"user": username, "pass": password}));
                    users_map.insert(
                        format!("sub:{}", user.subscription_id),
                        user.subscription_id,
                    );
                }
                if proxy_protocol != "http" {
                    settings_map.insert("auth".into(), Value::String("password".into()));
                }
                settings_map.insert("accounts".into(), Value::Array(accounts));
            } else if proxy_protocol != "http" {
                settings_map.insert("auth".into(), Value::String("noauth".into()));
            }
            if proxy_protocol != "http" {
                settings_map.insert("udp".into(), Value::Bool(cfg.proxy_udp));
            }
            Ok((Value::Object(settings_map), users_map))
        }
        other => Err(anyhow::anyhow!(
            "Xray engine does not support protocol {other}"
        )),
    }
}

fn parse_user_credentials(inbound: &InboundSpec, user: &InboundUser) -> Result<Value> {
    serde_json::from_str(&user.credentials).map_err(|error| {
        anyhow::anyhow!(
            "Xray user {} credentials on {} are not JSON: {error}",
            user.subscription_id,
            inbound.id
        )
    })
}

fn credential_string(
    inbound: &InboundSpec,
    user: &InboundUser,
    credentials: &Value,
    field: &str,
) -> Result<String> {
    credentials
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Xray user {} on {} needs credentials.{field}",
                user.subscription_id,
                inbound.id
            )
        })
}

pub(super) fn refresh(projection: &mut Projection) -> Result<()> {
    let planned = match plan(projection)? {
        ProtocolPlan::Keep => return Ok(()),
        ProtocolPlan::Stop => {
            stop_all(projection)?;
            return Ok(());
        }
        ProtocolPlan::Apply(groups) => groups,
    };
    let mut next = BTreeMap::new();
    for planned in planned {
        let PlannedXray {
            key,
            config_path,
            map_path,
            cert_path,
            key_path,
            cert_pem,
            key_pem,
            config,
            map,
            signature,
        } = planned;
        if let (Some(path), Some(pem)) = (&cert_path, &cert_pem) {
            write_atomic(path, pem.as_bytes(), true)?;
        }
        if let (Some(path), Some(pem)) = (&key_path, &key_pem) {
            write_atomic(path, pem.as_bytes(), true)?;
        }
        write_atomic(&config_path, config.as_bytes(), true)?;
        write_atomic(&map_path, map.as_bytes(), true)?;
        let mut entry = projection
            .xray_groups
            .remove(&key)
            .unwrap_or_else(|| XrayGroup {
                config_path: config_path.clone(),
                map_path: map_path.clone(),
                cert_path: cert_path.clone(),
                key_path: key_path.clone(),
                process: None,
                last_signature: None,
            });
        ensure_group_process(projection.apply, &mut entry.process, || {
            let mut spec = ProcessSpec::new(
                format!("xray-{key}"),
                projection.xray_binary.clone(),
                projection.xray_config_path.with_file_name("xray.log"),
            );
            spec.args = projection.xray_args.clone();
            spec.args.push(config_path.display().to_string());
            spec.workdir = config_path.parent().map(Path::to_path_buf);
            spec
        });
        let _ = reconcile_group_process(
            &mut entry.process,
            entry.last_signature.as_deref() != Some(signature.as_str()),
        )?;
        entry.config_path = config_path;
        entry.map_path = map_path;
        entry.cert_path = cert_path;
        entry.key_path = key_path;
        entry.last_signature = Some(signature);
        next.insert(key, entry);
    }
    for (_, mut entry) in std::mem::take(&mut projection.xray_groups) {
        stop_entry(&mut entry)?;
    }
    projection.xray_groups = next;
    Ok(())
}

fn stop_all(projection: &mut Projection) -> Result<()> {
    for (_, mut entry) in std::mem::take(&mut projection.xray_groups) {
        stop_entry(&mut entry)?;
    }
    Ok(())
}

fn stop_entry(entry: &mut XrayGroup) -> Result<()> {
    if let Some(process) = &mut entry.process {
        process.stop()?;
    }
    let _ = fs::remove_file(&entry.config_path);
    let _ = fs::remove_file(&entry.map_path);
    if let Some(path) = &entry.cert_path {
        let _ = fs::remove_file(path);
    }
    if let Some(path) = &entry.key_path {
        let _ = fs::remove_file(path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::config::{Config, DataPlaneKind, NodeInstance};
    use serde_json::json;

    fn instance() -> (tempfile::TempDir, NodeInstance) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.data_plane.kinds = vec![DataPlaneKind::Xray];
        let instance = NodeInstance {
            root: dir.path().to_path_buf(),
            config_path: dir.path().join("sheed-node.toml"),
            config,
        };
        (dir, instance)
    }

    fn inbound(protocol: &str) -> InboundSpec {
        InboundSpec {
            id: "xr-1".into(),
            name: "Xray".into(),
            protocol: protocol.into(),
            enabled: true,
            settings: json!({
                "port": 443,
                "network": "ws",
                "security": "tls",
                "tls": {"server_name": "vpn.example.test"},
                "ws": {"host": "cdn.example.test", "path": "/ws"},
                "client_port": 443
            })
            .to_string(),
            users: vec![InboundUser {
                subscription_id: 7,
                enabled: true,
                credentials: json!({"uuid": "11111111-1111-4111-8111-111111111111"}).to_string(),
            }],
        }
    }

    #[test]
    fn renders_xray_groups_with_marks_and_user_stats() {
        let (_dir, instance) = instance();
        let mut projection = Projection::new(&instance, crate::id::new())
            .unwrap()
            .unwrap();
        let inbound = inbound("vless");
        projection.inbounds = Some(crate::control::InboundSet {
            node_id: crate::id::new(),
            epoch: 1,
            generation: 1,
            inbounds: vec![inbound.clone()],
        });
        projection.groups = vec![ListenerGroup {
            inbound_id: inbound.id.clone(),
            outbound_id: "direct".into(),
            port: 20001,
            address: String::new(),
            fwmark: 10_020_001,
        }];
        projection.routes = vec![crate::control::PolicyRoute {
            subscription_id: 7,
            fwmark: 107,
            inbound_id: Some(inbound.id.clone()),
            outbound_id: "direct".into(),
            blackhole: false,
        }];
        projection.routes_authoritative = true;
        let planned = match plan(&projection).unwrap() {
            ProtocolPlan::Apply(items) => items,
            _ => panic!("expected apply plan"),
        };
        assert_eq!(planned.len(), 1);
        let config: Value = serde_json::from_str(&planned[0].config).unwrap();
        let inbounds = config["inbounds"].as_array().unwrap();
        assert!(inbounds.iter().any(|item| item["tag"] == "in-20001"
            && item["protocol"] == "vless"
            && item["port"] == 20001));
        let outbounds = config["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().any(|item| {
            item["tag"] == "egress-20001" && item["streamSettings"]["sockopt"]["mark"] == 10_020_001
        }));
        assert!(planned[0].map.contains("sub:7"));
    }

    #[test]
    fn renders_reality_and_xhttp_settings() {
        let (_dir, instance) = instance();
        let mut projection = Projection::new(&instance, crate::id::new())
            .unwrap()
            .unwrap();
        let mut inbound = inbound("vless");
        let settings: Value = serde_json::from_str(&inbound.settings).unwrap();
        let key = xray_config::generate_private_key();
        let mut settings = settings;
        settings["network"] = json!("xhttp");
        settings["security"] = json!("reality");
        settings["xhttp"] = json!({"host": "cdn.example.test", "path": "/x", "mode": "auto"});
        settings["reality"] = json!({
            "dest": "example.com:443",
            "server_names": ["example.com"],
            "private_key": key,
            "short_ids": ["0123456789abcdef"]
        });
        inbound.settings = settings.to_string();
        projection.inbounds = Some(crate::control::InboundSet {
            node_id: crate::id::new(),
            epoch: 1,
            generation: 1,
            inbounds: vec![inbound.clone()],
        });
        projection.groups = vec![ListenerGroup {
            inbound_id: inbound.id.clone(),
            outbound_id: "direct".into(),
            port: 20002,
            address: String::new(),
            fwmark: 10_020_002,
        }];
        projection.routes = vec![crate::control::PolicyRoute {
            subscription_id: 7,
            fwmark: 107,
            inbound_id: Some(inbound.id.clone()),
            outbound_id: "direct".into(),
            blackhole: false,
        }];
        projection.routes_authoritative = true;
        let planned = match plan(&projection).unwrap() {
            ProtocolPlan::Apply(items) => items,
            _ => panic!("expected apply plan"),
        };
        let config: Value = serde_json::from_str(&planned[0].config).unwrap();
        assert_eq!(
            config["inbounds"][0]["streamSettings"]["security"],
            "reality"
        );
        assert_eq!(
            config["inbounds"][0]["streamSettings"]["xhttpSettings"]["path"],
            "/x"
        );
    }
    #[test]
    fn renders_engine_xray_existing_protocols() {
        let (_dir, instance) = instance();
        let mut projection = Projection::new(&instance, crate::id::new())
            .unwrap()
            .unwrap();
        let make = |id: &str, protocol: &str, settings: Value, credentials: Value| InboundSpec {
            id: id.into(),
            name: id.into(),
            protocol: protocol.into(),
            enabled: true,
            settings: settings.to_string(),
            users: vec![InboundUser {
                subscription_id: 7,
                enabled: true,
                credentials: credentials.to_string(),
            }],
        };
        let trojan = make(
            "trojan-x",
            "trojan",
            json!({
                "engine": "xray",
                "port": 443,
                "network": "ws",
                "security": "tls",
                "ws": {"host": "cdn.example.test", "path": "/t"}
            }),
            json!({"username": "t1", "password": "tpw"}),
        );
        let shadowsocks = make(
            "ss-x",
            "shadowsocks",
            json!({
                "engine": "xray",
                "port": 8388,
                "method": "2022-blake3-aes-128-gcm",
                "server_psk": "qQln3GlVCZi5iJUObJVNCw=="
            }),
            json!({"username": "s1", "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="}),
        );
        let socks = make(
            "socks-x",
            "socks",
            json!({
                "engine": "xray",
                "port": 1080,
                "auth": "userpass",
                "udp": true
            }),
            json!({"username": "p1", "password": "ppw"}),
        );
        let inbounds = vec![trojan, shadowsocks, socks];
        projection.inbounds = Some(crate::control::InboundSet {
            node_id: crate::id::new(),
            epoch: 1,
            generation: 1,
            inbounds: inbounds.clone(),
        });
        for (index, inbound) in inbounds.iter().enumerate() {
            let port = 21000 + index as u16;
            projection.groups.push(ListenerGroup {
                inbound_id: inbound.id.clone(),
                outbound_id: "direct".into(),
                port,
                address: String::new(),
                fwmark: 10_021_000 + u64::from(port),
            });
            projection.routes.push(crate::control::PolicyRoute {
                subscription_id: 7,
                fwmark: 107,
                inbound_id: Some(inbound.id.clone()),
                outbound_id: "direct".into(),
                blackhole: false,
            });
        }
        projection.routes_authoritative = true;
        let planned = match plan(&projection).unwrap() {
            ProtocolPlan::Apply(items) => items,
            _ => panic!("expected apply plan"),
        };
        assert_eq!(planned.len(), 3);
        let configs: Vec<Value> = planned
            .iter()
            .map(|item| serde_json::from_str(&item.config).unwrap())
            .collect();
        let config_for = |protocol: &str| {
            configs
                .iter()
                .find(|config| config["inbounds"][0]["protocol"] == protocol)
                .unwrap()
        };
        let trojan_config = config_for("trojan");
        assert_eq!(
            trojan_config["inbounds"][0]["settings"]["clients"][0]["password"],
            "tpw"
        );
        let ss_config = config_for("shadowsocks");
        assert_eq!(
            ss_config["inbounds"][0]["settings"]["clients"][0]["password"],
            "oE/s2z9Q8EWORAB8B3UCxw=="
        );
        let socks_config = config_for("socks");
        assert_eq!(socks_config["inbounds"][0]["settings"]["auth"], "password");
        assert_eq!(
            socks_config["inbounds"][0]["settings"]["accounts"][0]["user"],
            "p1"
        );
    }
}
