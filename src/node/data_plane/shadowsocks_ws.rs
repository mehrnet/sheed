//! Shadowsocks WebSocket transport orchestration.
//!
//! Each WebSocket-enabled Shadowsocks inbound gets:
//! - a loopback-only `shadowsocks-go` listener, and
//! - a public `v2ray-plugin` server that forwards WebSocket TCP streams to it.
//!
//! TLS is normally terminated by the CDN/reverse proxy in front of the node,
//! so the origin plugin listens on plain HTTP.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::control::{InboundSpec, ListenerGroup, WsTransport};
use anyhow::{Context, Result, bail};

use crate::node::process::{ProcessSpec, ProcessSupervisor};

use super::plan::ProtocolPlan;
use super::{
    Projection, ensure_group_process, inbound_ws_transport, reconcile_group_process,
    render_shadowsocks_listener, safe_state_stem, write_atomic,
};

pub(super) struct ShadowsocksWsGroup {
    pub config_path: PathBuf,
    pub users_path: PathBuf,
    pub map_path: PathBuf,
    pub api: String,
    pub server: String,
    pub public_port: u16,
    pub upstream_port: u16,
    pub process: Option<ProcessSupervisor>,
    pub transport_process: Option<ProcessSupervisor>,
    pub last_signature: Option<String>,
    pub last_users_signature: Option<String>,
    pub last_plugin_signature: Option<String>,
    pub last_users: BTreeMap<String, String>,
}

pub(super) struct PlannedShadowsocksWsGroup {
    key: String,
    config_path: PathBuf,
    users_path: PathBuf,
    map_path: PathBuf,
    api: String,
    server: String,
    public_port: u16,
    upstream_port: u16,
    config: String,
    users: String,
    map: String,
    signature: String,
    users_signature: String,
    plugin_args: Vec<String>,
    plugin_signature: String,
    current_users: BTreeMap<String, String>,
}

pub(super) fn plan(
    projection: &Projection,
) -> Result<ProtocolPlan<Vec<PlannedShadowsocksWsGroup>>> {
    let Some(set) = projection.inbounds.as_ref() else {
        return Ok(ProtocolPlan::Keep);
    };
    let inbounds: Vec<InboundSpec> = set
        .inbounds
        .iter()
        .filter(|inbound| {
            inbound.enabled
                && inbound.protocol == "shadowsocks"
                && !crate::xray_config::uses_xray_engine_str(&inbound.protocol, &inbound.settings)
                && inbound_ws_transport(inbound).is_some()
        })
        .cloned()
        .collect();
    if inbounds.is_empty() {
        return Ok(ProtocolPlan::Stop);
    }

    let aux_ports = super::plan::allocate_shadowsocks_aux_ports(projection)?;
    let mut planned = Vec::new();
    for inbound in inbounds.iter() {
        let settings: serde_json::Value = serde_json::from_str(&inbound.settings)
            .with_context(|| format!("parsing Shadowsocks settings for {}", inbound.id))?;
        let ws = crate::control::ws_transport(&settings).with_context(|| {
            format!("Shadowsocks inbound {} has invalid ws settings", inbound.id)
        })?;
        ws.validate().map_err(anyhow::Error::msg)?;
        let groups: Vec<ListenerGroup> = projection
            .groups
            .iter()
            .filter(|group| group.inbound_id == inbound.id)
            .cloned()
            .collect();
        if groups.is_empty() {
            continue;
        }
        for group in groups.into_iter() {
            let public_port = group.port;
            let users = projection.group_users(inbound, &group);
            if users.is_empty() {
                continue;
            }
            let key = format!(
                "{}\u{0}{}\u{0}{}",
                inbound.id, group.outbound_id, public_port
            );
            let aux = aux_ports.get(&key).with_context(|| {
                format!(
                    "Shadowsocks WS inbound {} group {} has no allocated aux ports",
                    inbound.id, public_port
                )
            })?;
            let Some(upstream_port) = aux.upstream else {
                bail!(
                    "Shadowsocks WS inbound {} is missing an upstream port",
                    inbound.id
                );
            };
            let config_path = projection
                .shadowsocks_config_path
                .with_file_name(format!("shadowsocks-ws-{public_port}.json"));
            let users_path = projection.shadowsocks_users_path.join(format!(
                "{}-ws-{public_port}.json",
                safe_state_stem(&inbound.id)
            ));
            let map_path = users_path.with_extension("map.json");
            let api = aux.api.clone();
            let rendered = render_shadowsocks_listener(
                inbound,
                &settings,
                &group,
                &users,
                &users_path,
                &api,
                &projection.shadowsocks_api_secret,
                "127.0.0.1",
                upstream_port,
            )?;
            let plugin_args = plugin_args(&ws, public_port, upstream_port);
            let plugin_signature = plugin_args.join("\u{0}");
            let current_users: BTreeMap<String, String> =
                serde_json::from_str(&rendered.users).unwrap_or_default();
            planned.push(PlannedShadowsocksWsGroup {
                key,
                config_path,
                users_path,
                map_path,
                api,
                server: inbound.id.clone(),
                public_port,
                upstream_port,
                config: rendered.config,
                users: rendered.users,
                map: rendered.map,
                signature: rendered.signature,
                users_signature: rendered.users_signature,
                plugin_args,
                plugin_signature,
                current_users,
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
    let mut kicks = Vec::new();
    for planned in planned {
        let PlannedShadowsocksWsGroup {
            key,
            config_path,
            users_path,
            map_path,
            api,
            server,
            public_port,
            upstream_port,
            config,
            users,
            map,
            signature,
            users_signature,
            plugin_args,
            plugin_signature,
            current_users,
        } = planned;
        write_atomic(&users_path, users.as_bytes(), true)?;
        write_atomic(&map_path, map.as_bytes(), true)?;
        write_atomic(&config_path, config.as_bytes(), true)?;

        let mut entry = projection
            .shadowsocks_ws_groups
            .remove(&key)
            .unwrap_or_else(|| ShadowsocksWsGroup {
                config_path: config_path.clone(),
                users_path: users_path.clone(),
                map_path: map_path.clone(),
                api: api.clone(),
                server: server.clone(),
                public_port,
                upstream_port,
                process: None,
                transport_process: None,
                last_signature: None,
                last_users_signature: None,
                last_plugin_signature: None,
                last_users: BTreeMap::new(),
            });
        let previous_users = entry.last_users.clone();
        let revoked: Vec<String> = previous_users
            .iter()
            .filter(|(username, psk)| current_users.get(*username) != Some(*psk))
            .map(|(username, _)| username.clone())
            .collect();

        ensure_group_process(projection.apply, &mut entry.process, || {
            let mut spec = ProcessSpec::new(
                "shadowsocks-ws",
                projection.shadowsocks_binary.clone(),
                config_path.with_file_name(format!("shadowsocks-ws-{public_port}.log")),
            );
            spec.args = projection.shadowsocks_args.clone();
            spec.args.push(config_path.display().to_string());
            spec.workdir = config_path.parent().map(Path::to_path_buf);
            spec
        });
        ensure_group_process(projection.apply, &mut entry.transport_process, || {
            let mut spec = ProcessSpec::new(
                "v2ray-plugin",
                projection.v2ray_plugin_binary.clone(),
                config_path.with_file_name(format!("v2ray-plugin-{public_port}.log")),
            );
            spec.args = plugin_args.clone();
            spec.workdir = config_path.parent().map(Path::to_path_buf);
            spec
        });

        let signature_changed = entry.last_signature.as_deref() != Some(signature.as_str());
        let users_changed = entry.last_users_signature.as_deref() != Some(users_signature.as_str());
        let restarted = reconcile_group_process(&mut entry.process, signature_changed)?;
        if !restarted
            && users_changed
            && let Some(process) = &mut entry.process
        {
            process.signal("USR1")?;
            if !revoked.is_empty() {
                kicks.push(crate::node::shadowsocks_stats::KickRequest {
                    api: api.clone(),
                    secret: projection.shadowsocks_api_secret.clone(),
                    server: server.clone(),
                    users: revoked,
                });
            }
        }
        let plugin_changed =
            entry.last_plugin_signature.as_deref() != Some(plugin_signature.as_str());
        let _ = reconcile_group_process(&mut entry.transport_process, plugin_changed)?;

        entry.config_path = config_path;
        entry.users_path = users_path;
        entry.map_path = map_path;
        entry.api = api;
        entry.server = server;
        entry.public_port = public_port;
        entry.upstream_port = upstream_port;
        entry.last_signature = Some(signature);
        entry.last_users_signature = Some(users_signature);
        entry.last_plugin_signature = Some(plugin_signature);
        entry.last_users = current_users;
        next.insert(key, entry);
    }

    for (_, mut entry) in std::mem::take(&mut projection.shadowsocks_ws_groups) {
        stop_entry(&mut entry)?;
    }
    projection.shadowsocks_ws_groups = next;
    crate::node::shadowsocks_stats::spawn_kicks(kicks);
    Ok(())
}

pub(super) fn stop(projection: &mut Projection) -> Result<()> {
    for (_, mut entry) in std::mem::take(&mut projection.shadowsocks_ws_groups) {
        stop_entry(&mut entry)?;
    }
    Ok(())
}

fn stop_entry(entry: &mut ShadowsocksWsGroup) -> Result<()> {
    if let Some(process) = &mut entry.transport_process {
        process.stop()?;
    }
    if let Some(process) = &mut entry.process {
        process.stop()?;
    }
    let _ = fs::remove_file(&entry.config_path);
    let _ = fs::remove_file(&entry.users_path);
    let _ = fs::remove_file(&entry.map_path);
    Ok(())
}

fn plugin_args(ws: &WsTransport, public_port: u16, upstream_port: u16) -> Vec<String> {
    let listen = ws.listen.trim();
    let listen = if listen.is_empty() { "0.0.0.0" } else { listen };
    vec![
        "-server".to_owned(),
        "-localAddr".to_owned(),
        listen.to_owned(),
        "-localPort".to_owned(),
        public_port.to_string(),
        "-remoteAddr".to_owned(),
        "127.0.0.1".to_owned(),
        "-remotePort".to_owned(),
        upstream_port.to_string(),
        "-mode".to_owned(),
        "websocket".to_owned(),
        "-host".to_owned(),
        ws.host.trim().to_owned(),
        "-path".to_owned(),
        ws.path.trim().to_owned(),
        "-mux=0".to_owned(),
        "-loglevel".to_owned(),
        "warning".to_owned(),
        "-disableAccessLog".to_owned(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ws() -> WsTransport {
        WsTransport {
            host: "test.m2x.ir".into(),
            path: "/api/v1/stream".into(),
            listen: "0.0.0.0".into(),
            upstream_port: Some(18088),
            client_host: None,
            client_port: 443,
            tls: true,
        }
    }

    #[test]
    fn plugin_args_listen_publicly_and_forward_to_loopback() {
        let args = plugin_args(&ws(), 8088, 18088);
        assert_eq!(
            args,
            [
                "-server",
                "-localAddr",
                "0.0.0.0",
                "-localPort",
                "8088",
                "-remoteAddr",
                "127.0.0.1",
                "-remotePort",
                "18088",
                "-mode",
                "websocket",
                "-host",
                "test.m2x.ir",
                "-path",
                "/api/v1/stream",
                "-mux=0",
                "-loglevel",
                "warning",
                "-disableAccessLog",
            ]
        );
    }
}
