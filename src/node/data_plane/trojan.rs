//! Trojan-Go/WebSocket orchestration.
//!
//! Each `(inbound, outbound)` egress group gets one Trojan-Go process. TLS is
//! normally terminated by the CDN, so the origin uses the fork's plaintext
//! transport plugin and listens for plain HTTP/WebSocket. The process is
//! pinned to the group's kernel mark with `outbound_fwmark`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::control::{InboundSpec, ListenerGroup, WsTransport};
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha224};

use crate::node::process::{ProcessSpec, ProcessSupervisor};

use super::plan::ProtocolPlan;
use super::{
    Projection, ensure_group_process, inbound_ws_transport, reconcile_group_process, stats_address,
    write_atomic,
};

pub(super) struct TrojanGroup {
    pub config_path: PathBuf,
    pub map_path: PathBuf,
    pub api: String,
    pub public_port: u16,
    pub process: Option<ProcessSupervisor>,
    pub last_signature: Option<String>,
}

pub(super) struct PlannedTrojanGroup {
    key: String,
    config_path: PathBuf,
    map_path: PathBuf,
    api: String,
    public_port: u16,
    config: String,
    map: String,
    signature: String,
}

pub(super) fn plan(projection: &Projection) -> Result<ProtocolPlan<Vec<PlannedTrojanGroup>>> {
    let Some(set) = projection.inbounds.as_ref() else {
        return Ok(ProtocolPlan::Keep);
    };
    let inbounds: Vec<InboundSpec> = set
        .inbounds
        .iter()
        .filter(|inbound| {
            inbound.enabled
                && inbound.protocol == "trojan"
                && !crate::xray_config::uses_xray_engine_str(&inbound.protocol, &inbound.settings)
        })
        .cloned()
        .collect();
    if inbounds.is_empty() {
        return Ok(ProtocolPlan::Stop);
    }

    let mut planned = Vec::new();
    let mut api_index = 0usize;
    for inbound in &inbounds {
        let settings: serde_json::Value = serde_json::from_str(&inbound.settings)
            .with_context(|| format!("parsing Trojan settings for {}", inbound.id))?;
        let ws = inbound_ws_transport(inbound).with_context(|| {
            format!(
                "Trojan inbound {} needs `transport = \"websocket\"` and a `ws` object",
                inbound.id
            )
        })?;
        ws.validate().map_err(anyhow::Error::msg)?;
        let groups: Vec<ListenerGroup> = projection
            .groups
            .iter()
            .filter(|group| group.inbound_id == inbound.id)
            .cloned()
            .collect();
        for group in groups {
            let users = projection.group_users(inbound, &group);
            if users.is_empty() {
                continue;
            }
            let port = group.port;
            let api = stats_address(&projection.trojan_api, api_index);
            api_index += 1;
            let config_path = projection
                .trojan_config_path
                .with_file_name(format!("trojan-{port}.json"));
            let map_path = config_path.with_extension("map.json");
            let rendered = render_trojan(
                inbound,
                &settings,
                &ws,
                &group,
                &users,
                &api,
                &projection.trojan_api_token,
            )?;
            planned.push(PlannedTrojanGroup {
                key: format!("{}\u{0}{}", inbound.id, port),
                config_path,
                map_path,
                api,
                public_port: port,
                config: rendered.config,
                map: rendered.map,
                signature: rendered.signature,
            });
        }
    }
    Ok(ProtocolPlan::Apply(planned))
}

pub(super) fn refresh(projection: &mut Projection) -> Result<()> {
    let planned = match plan(projection)? {
        ProtocolPlan::Keep => return Ok(()),
        ProtocolPlan::Stop => {
            stop(projection)?;
            return Ok(());
        }
        ProtocolPlan::Apply(groups) => groups,
    };

    let mut next = BTreeMap::new();
    for planned in planned {
        let PlannedTrojanGroup {
            key,
            config_path,
            map_path,
            api,
            public_port,
            config,
            map,
            signature,
        } = planned;
        write_atomic(&config_path, config.as_bytes(), true)?;
        write_atomic(&map_path, map.as_bytes(), true)?;

        let mut entry = projection
            .trojan_groups
            .remove(&key)
            .unwrap_or_else(|| TrojanGroup {
                config_path: config_path.clone(),
                map_path: map_path.clone(),
                api: api.clone(),
                public_port,
                process: None,
                last_signature: None,
            });
        ensure_group_process(projection.apply, &mut entry.process, || {
            let mut spec = ProcessSpec::new(
                "trojan",
                projection.trojan_binary.clone(),
                config_path.with_file_name(format!("trojan-{public_port}.log")),
            );
            spec.args = projection.trojan_args.clone();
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
        entry.api = api;
        entry.public_port = public_port;
        entry.last_signature = Some(signature);
        next.insert(key, entry);
    }

    for (_, mut entry) in std::mem::take(&mut projection.trojan_groups) {
        stop_entry(&mut entry)?;
    }
    projection.trojan_groups = next;
    Ok(())
}

fn stop(projection: &mut Projection) -> Result<()> {
    for (_, mut entry) in std::mem::take(&mut projection.trojan_groups) {
        stop_entry(&mut entry)?;
    }
    Ok(())
}

fn stop_entry(entry: &mut TrojanGroup) -> Result<()> {
    if let Some(process) = &mut entry.process {
        process.stop()?;
    }
    let _ = fs::remove_file(&entry.config_path);
    let _ = fs::remove_file(&entry.map_path);
    Ok(())
}

struct TrojanRendered {
    config: String,
    map: String,
    signature: String,
}

#[derive(Debug, serde::Deserialize)]
struct TrojanCredentials {
    password: String,
}

fn render_trojan(
    inbound: &InboundSpec,
    settings: &serde_json::Value,
    ws: &WsTransport,
    group: &ListenerGroup,
    users: &[&crate::control::InboundUser],
    api: &str,
    api_token: &str,
) -> Result<TrojanRendered> {
    let mut passwords = Vec::new();
    let mut map = serde_json::Map::new();
    for user in users.iter().filter(|user| user.enabled) {
        let credentials: TrojanCredentials = serde_json::from_str(&user.credentials)
            .with_context(|| format!("parsing Trojan credentials for {}", user.subscription_id))?;
        let password = credentials.password.trim();
        if password.is_empty() {
            bail!("Trojan user {} needs a password", user.subscription_id);
        }
        let hash = hex::encode(Sha224::digest(password.as_bytes()));
        map.insert(hash, serde_json::Value::from(user.subscription_id));
        passwords.push(password.to_owned());
    }
    if passwords.is_empty() {
        bail!("Trojan inbound {} has no enabled users", inbound.id);
    }

    let fallback = settings.get("fallback");
    let fallback_host = fallback
        .and_then(|value| value.get("host"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("127.0.0.1");
    let fallback_port = fallback
        .and_then(|value| value.get("port"))
        .and_then(serde_json::Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .unwrap_or(80);
    let listen = ws.listen.trim();
    let listen = if listen.is_empty() { "0.0.0.0" } else { listen };

    let (api_host, api_port) = api
        .rsplit_once(':')
        .with_context(|| format!("Trojan API address {api:?} needs host:port"))?;
    let api_port = api_port
        .parse::<u16>()
        .with_context(|| format!("Trojan API port {api_port:?} is invalid"))?;
    let config = serde_json::json!({
        "run_type": "server",
        "local_addr": listen,
        "local_port": group.port,
        "remote_addr": fallback_host,
        "remote_port": fallback_port,
        "disable_http_check": true,
        "password": passwords,
        "websocket": {
            "enabled": true,
            "path": ws.path.trim(),
            "host": ws.host.trim(),
        },
        "transport_plugin": {
            "enabled": true,
            "type": "plaintext",
        },
        "outbound_fwmark": group.fwmark,
        "router": { "enabled": false },
        "mux": { "enabled": false },
        "shadowsocks": { "enabled": false },
        "api": {
            "enabled": true,
            "api_addr": api_host,
            "api_port": api_port,
            "token": api_token.trim(),
            "allow_insecure": false,
        },
    });
    let config = serde_json::to_string_pretty(&config)
        .with_context(|| format!("encoding Trojan config for {}", inbound.id))?;
    let map = serde_json::to_string_pretty(&map)
        .with_context(|| format!("encoding Trojan user map for {}", inbound.id))?;
    Ok(TrojanRendered {
        signature: config.clone(),
        config,
        map,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{InboundSpec, InboundUser};
    use serde_json::json;

    #[test]
    fn renders_a_cdn_websocket_config_with_fwmark_and_user_map() {
        let settings = json!({
            "port": 8443,
            "transport": "websocket",
            "ws": {
                "host": "trojan.example.test",
                "path": "/cdn/trojan",
                "client_host": "edge.example.test",
                "client_port": 443,
                "tls": true
            },
            "fallback": { "host": "127.0.0.1", "port": 8080 }
        });
        let inbound = InboundSpec {
            id: "trojan-1".into(),
            name: "Trojan".into(),
            protocol: "trojan".into(),
            enabled: true,
            settings: settings.to_string(),
            users: Vec::new(),
        };
        let user = InboundUser {
            subscription_id: 7,
            enabled: true,
            credentials: json!({"username": "t7", "password": "pw-test"}).to_string(),
        };
        let ws = crate::control::ws_transport(&settings).unwrap();
        let group = ListenerGroup {
            inbound_id: "trojan-1".into(),
            outbound_id: "direct".into(),
            port: 28443,
            address: String::new(),
            fwmark: 10_028_443,
        };
        let rendered = render_trojan(
            &inbound,
            &settings,
            &ws,
            &group,
            &[&user],
            "127.0.0.1:11000",
            "api-token",
        )
        .unwrap();
        let config: serde_json::Value = serde_json::from_str(&rendered.config).unwrap();
        assert_eq!(config["run_type"], "server");
        assert_eq!(config["local_port"], 28443);
        assert_eq!(config["outbound_fwmark"], 10_028_443);
        assert_eq!(config["websocket"]["path"], "/cdn/trojan");
        assert_eq!(config["transport_plugin"]["type"], "plaintext");
        assert_eq!(config["remote_addr"], "127.0.0.1");
        assert_eq!(config["remote_port"], 8080);
        assert_eq!(config["api"]["api_port"], 11000);
        assert_eq!(config["api"]["token"], "api-token");
        let map: serde_json::Value = serde_json::from_str(&rendered.map).unwrap();
        let hash = hex::encode(Sha224::digest(b"pw-test"));
        assert_eq!(map[&hash], 7);
    }
}
