//! Pure data-plane planning and rendering helpers.
//!
//! Turns node policy, inbound, assignment, and outbound state into
//! deterministic plans and rendered configs. It performs no filesystem writes,
//! process management, or kernel operations; `Projection` applies these plans.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::control::{InboundSet, InboundSpec, NodePolicy, OutboundSpec, PolicyRoute};

use super::wireguard::render_outbound_tunnel_config;
use super::{
    Assignment, DesiredAssignment, DesiredInbound, DesiredInboundUser, DesiredOpenVpn,
    DesiredState, OutboundOpenVpnSettings, OutboundTunnelSettings, Projection,
    ShadowsocksCredentials, ShadowsocksGroupRendered, validate_no_newlines,
};

/// Outcome of a pure protocol planner.
///
/// `Keep` leaves the last-good state in place (for example before the first
/// inbound set arrives), `Stop` tears the protocol down, and `Apply` supplies
/// the complete desired state for the thin applier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ProtocolPlan<T> {
    Keep,
    Stop,
    Apply(T),
}

#[derive(Debug, Clone)]
pub(super) struct DesiredStatePlan {
    pub state: DesiredState,
    pub json: Vec<u8>,
}

pub(super) fn plan_desired_state(
    node_id: &str,
    generation: u64,
    updated_at: u64,
    inbounds: Option<&InboundSet>,
    assignments: &BTreeMap<u64, Assignment>,
) -> Result<DesiredStatePlan> {
    let assignments = assignments
        .iter()
        .map(|(subscription_id, assignment)| DesiredAssignment {
            subscription_id: *subscription_id,
            rate_bps: assignment.rate_bps,
            enabled: assignment.enabled,
        })
        .collect::<Vec<_>>();
    let inbound_generation = inbounds.map_or(0, |set| set.generation);
    let inbounds_received = inbounds.is_some();
    let inbounds = inbounds
        .map(|set| {
            set.inbounds
                .iter()
                .map(|inbound| DesiredInbound {
                    id: inbound.id.clone(),
                    name: inbound.name.clone(),
                    protocol: inbound.protocol.clone(),
                    enabled: inbound.enabled,
                    users: inbound
                        .users
                        .iter()
                        .map(|user| DesiredInboundUser {
                            subscription_id: user.subscription_id,
                            enabled: user.enabled,
                        })
                        .collect(),
                })
                .collect()
        })
        .unwrap_or_default();
    let state = DesiredState {
        node_id: node_id.to_owned(),
        generation,
        updated_at,
        inbound_generation,
        inbounds_received,
        assignments,
        inbounds,
    };
    let json = serde_json::to_vec_pretty(&state).context("encoding desired state")?;
    Ok(DesiredStatePlan { state, json })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PolicyUpdatePlan {
    pub inbounds: InboundSet,
    pub routes: Vec<PolicyRoute>,
    pub outbounds: Vec<OutboundSpec>,
    pub groups: Vec<crate::control::ListenerGroup>,
}

pub(super) fn plan_policy_update(policy: &NodePolicy) -> PolicyUpdatePlan {
    PolicyUpdatePlan {
        inbounds: InboundSet {
            node_id: policy.node_id,
            epoch: policy.epoch,
            generation: policy.generation,
            inbounds: policy.inbounds.clone(),
        },
        routes: policy.routes.clone(),
        outbounds: policy.outbounds.clone(),
        groups: policy.groups.clone(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PlannedTunnelOutbound {
    pub protocol: String,
    pub device: String,
    pub config: String,
    pub path: PathBuf,
}

pub(super) fn plan_tunnel_outbounds(
    outbounds: &[OutboundSpec],
    outbound_dir: &Path,
) -> Result<BTreeMap<String, PlannedTunnelOutbound>> {
    let mut desired = BTreeMap::new();
    for outbound in outbounds.iter().filter(|outbound| outbound.enabled) {
        let amnezia = match outbound.protocol.as_str() {
            "wireguard" => false,
            "amneziawg" => true,
            _ => continue,
        };
        let settings: OutboundTunnelSettings = serde_json::from_str(&outbound.settings)
            .with_context(|| {
                format!(
                    "parsing outbound tunnel settings for {} ({})",
                    outbound.id, outbound.name
                )
            })?;
        if settings.device.trim().is_empty() {
            // Kernel routing reports the missing device with a clearer error;
            // do not create a tunnel without a deterministic name.
            continue;
        }
        validate_outbound_device(&settings.device)?;
        let config = render_outbound_tunnel_config(&outbound.id, &settings, amnezia)?;
        let path = outbound_dir.join(format!("{}.conf", settings.device));
        desired.insert(
            outbound.id.clone(),
            PlannedTunnelOutbound {
                protocol: outbound.protocol.clone(),
                device: settings.device,
                config,
                path,
            },
        );
    }
    Ok(desired)
}

pub(super) fn plan_openvpn_outbounds(
    outbounds: &[OutboundSpec],
    outbound_dir: &Path,
) -> Result<BTreeMap<String, DesiredOpenVpn>> {
    let mut desired = BTreeMap::new();
    for outbound in outbounds.iter().filter(|outbound| outbound.enabled) {
        if outbound.protocol != "openvpn" {
            continue;
        }
        let settings: OutboundOpenVpnSettings = serde_json::from_str(&outbound.settings)
            .with_context(|| {
                format!(
                    "parsing OpenVPN outbound settings for {} ({})",
                    outbound.id, outbound.name
                )
            })?;
        if settings.device.trim().is_empty() || settings.config.trim().is_empty() {
            continue;
        }
        validate_outbound_device(&settings.device)?;
        let path = outbound_dir.join(format!("{}.ovpn", settings.device));
        let auth = match (&settings.username, &settings.password) {
            (Some(username), Some(password)) => {
                validate_no_newlines("outbound.username", username)?;
                validate_no_newlines("outbound.password", password)?;
                Some((
                    outbound_dir.join(format!("{}.auth", settings.device)),
                    format!("{username}\n{password}\n"),
                ))
            }
            _ => None,
        };
        desired.insert(
            outbound.id.clone(),
            DesiredOpenVpn {
                config: settings.config,
                path,
                auth,
            },
        );
    }
    Ok(desired)
}

fn validate_outbound_device(device: &str) -> Result<()> {
    if device.len() > 15
        || !device
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        bail!("outbound device `{device}` must be a 1-15 character interface name");
    }
    Ok(())
}

pub(super) fn device_from_path(path: &Path) -> String {
    path.file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_owned()
}

/// Derive a per-group stats port from the node's base stats address.
pub(super) fn stats_address(base: &str, index: usize) -> String {
    let Some((host, port)) = base.rsplit_once(':') else {
        return base.to_owned();
    };
    let Ok(port) = port.parse::<u16>() else {
        return base.to_owned();
    };
    format!("{host}:{}", port.saturating_add(index as u16))
}

pub(super) struct ShadowsocksAuxPorts {
    pub api: String,
    pub upstream: Option<u16>,
}

fn address_port(value: &str) -> Option<(String, u16)> {
    let (host, port) = value.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    Some((host.to_owned(), port))
}

/// Deterministically allocate stats API and WebSocket upstream ports for every
/// active Shadowsocks listener group, avoiding public listener ports and the
/// node's internal service ranges.
pub(super) fn allocate_shadowsocks_aux_ports(
    projection: &Projection,
) -> Result<BTreeMap<String, ShadowsocksAuxPorts>> {
    let mut out = BTreeMap::new();
    let Some(set) = projection.inbounds.as_ref() else {
        return Ok(out);
    };
    let (api_host, api_base) = address_port(&projection.shadowsocks_api)
        .unwrap_or_else(|| (projection.shadowsocks_api.clone(), 0));
    let mut used: BTreeSet<u16> = projection.groups.iter().map(|group| group.port).collect();
    for inbound in set.inbounds.iter().filter(|inbound| inbound.enabled) {
        let Ok(settings) = serde_json::from_str::<serde_json::Value>(&inbound.settings) else {
            continue;
        };
        for value in [
            settings.get("port"),
            settings
                .get("interface")
                .and_then(|interface| interface.get("listen_port")),
            settings.get("ws").and_then(|ws| ws.get("client_port")),
        ]
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_u64)
        .filter_map(|port| u16::try_from(port).ok())
        {
            used.insert(value);
        }
    }
    let mut other_reserved = BTreeSet::new();
    for address in [
        projection.openvpn_management.as_str(),
        projection.l2tp_cli.as_str(),
        projection.hysteria2_stats.as_str(),
        projection.trojan_api.as_str(),
        projection.xray_api.as_str(),
    ] {
        if let Some((_, base)) = address_port(address) {
            for offset in 0..=255u16 {
                if let Some(port) = base.checked_add(offset) {
                    other_reserved.insert(port);
                }
            }
        }
    }
    let mut api_next = api_base;
    let mut inbounds: Vec<&InboundSpec> = set
        .inbounds
        .iter()
        .filter(|inbound| {
            inbound.enabled
                && inbound.protocol == "shadowsocks"
                && !crate::xray_config::uses_xray_engine_str(&inbound.protocol, &inbound.settings)
        })
        .collect();
    inbounds.sort_by(|left, right| left.id.cmp(&right.id));
    for inbound in inbounds {
        let settings: serde_json::Value = serde_json::from_str(&inbound.settings)
            .with_context(|| format!("parsing Shadowsocks settings for {}", inbound.id))?;
        let ws = crate::control::ws_transport(&settings);
        let mut groups: Vec<&crate::control::ListenerGroup> = projection
            .groups
            .iter()
            .filter(|group| group.inbound_id == inbound.id)
            .collect();
        groups.sort_by(|left, right| {
            (left.outbound_id.as_str(), left.port).cmp(&(right.outbound_id.as_str(), right.port))
        });
        for group in groups {
            if projection.group_users(inbound, group).is_empty() {
                continue;
            }
            let mut upstream = None;
            if let Some(ws) = &ws {
                let explicit = ws.upstream_port.is_some();
                let desired = ws.upstream_port(group.port);
                if desired == group.port || desired == 0 {
                    bail!(
                        "Shadowsocks inbound {} needs a ws.upstream_port different from {}",
                        inbound.id,
                        group.port
                    );
                }
                let chosen = if explicit {
                    if used.contains(&desired) || other_reserved.contains(&desired) {
                        bail!(
                            "Shadowsocks inbound {} ws.upstream_port {} collides with another listener",
                            inbound.id,
                            desired
                        );
                    }
                    desired
                } else {
                    (desired..=u16::MAX)
                        .find(|port| {
                            *port != group.port
                                && !used.contains(port)
                                && !other_reserved.contains(port)
                        })
                        .with_context(|| {
                            format!(
                                "Shadowsocks inbound {} could not allocate a ws upstream port",
                                inbound.id
                            )
                        })?
                };
                used.insert(chosen);
                upstream = Some(chosen);
            }
            let api = if api_base == 0 {
                projection.shadowsocks_api.clone()
            } else {
                let available =
                    |port: u16| !used.contains(&port) && !other_reserved.contains(&port);
                let start = api_next.max(api_base);
                let port = (start..=u16::MAX)
                    .chain(api_base..start)
                    .find(|port| available(*port))
                    .with_context(|| {
                        format!(
                            "Shadowsocks inbound {} could not allocate a stats API port",
                            inbound.id
                        )
                    })?;
                api_next = port.saturating_add(1).max(api_base);
                format!("{api_host}:{port}")
            };
            if api_base != 0
                && let Some((_, port)) = address_port(&api)
            {
                used.insert(port);
            }
            out.insert(
                format!(
                    "{}\u{0}{}\u{0}{}",
                    inbound.id, group.outbound_id, group.port
                ),
                ShadowsocksAuxPorts { api, upstream },
            );
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_shadowsocks_listener(
    inbound: &InboundSpec,
    settings: &serde_json::Value,
    group: &crate::control::ListenerGroup,
    users: &[&crate::control::InboundUser],
    users_path: &Path,
    api: &str,
    api_secret: &str,
    listen: &str,
    port: u16,
) -> Result<ShadowsocksGroupRendered> {
    let method = settings
        .get("method")
        .and_then(serde_json::Value::as_str)
        .with_context(|| format!("Shadowsocks inbound {} needs a method", inbound.id))?;
    let server_psk = settings
        .get("server_psk")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .with_context(|| format!("Shadowsocks inbound {} needs server_psk", inbound.id))?;
    let mtu = settings
        .get("mtu")
        .and_then(serde_json::Value::as_u64)
        .filter(|mtu| *mtu > 0)
        .unwrap_or(1500);
    let address = shadowsocks_listen_address(listen.trim(), port);

    let mut store = serde_json::Map::new();
    let mut map = serde_json::Map::new();
    for user in users.iter().filter(|user| user.enabled) {
        let credentials: ShadowsocksCredentials = serde_json::from_str(&user.credentials)
            .with_context(|| {
                format!(
                    "parsing Shadowsocks credentials for {}",
                    user.subscription_id
                )
            })?;
        let username = credentials.username.trim();
        if username.is_empty() {
            bail!("Shadowsocks user {} needs a username", user.subscription_id);
        }
        if credentials.u_psk.trim().is_empty() {
            bail!("Shadowsocks user {username} needs a u_psk");
        }
        store.insert(
            username.to_owned(),
            serde_json::Value::String(credentials.u_psk.trim().to_owned()),
        );
        map.insert(
            username.to_owned(),
            serde_json::Value::from(user.subscription_id),
        );
    }
    let users_json = serde_json::to_string_pretty(&store)
        .with_context(|| format!("encoding Shadowsocks users for {}", inbound.id))?;
    let map_json = serde_json::to_string_pretty(&map)
        .with_context(|| format!("encoding Shadowsocks user map for {}", inbound.id))?;

    let mut api_config = serde_json::json!({
        "enabled": true,
        "listeners": [{ "network": "tcp", "address": api }],
    });
    if !api_secret.trim().is_empty() {
        api_config["secretPath"] = serde_json::Value::String(api_secret.trim().to_owned());
    }
    let config = serde_json::json!({
        "servers": [{
            "name": inbound.id,
            "protocol": method,
            "tcpListeners": [{ "network": "tcp", "address": address }],
            "udpListeners": [{ "network": "udp", "address": address }],
            "mtu": mtu,
            "psk": server_psk,
            "uPSKStorePath": users_path.display().to_string(),
        }],
        "clients": [{
            "name": "sheed-egress",
            "protocol": "direct",
            "dialerFwmark": group.fwmark,
            "enableTCP": true,
            "enableUDP": true,
            "mtu": mtu,
        }],
        "router": {
            "defaultTCPClientName": "sheed-egress",
            "defaultUDPClientName": "sheed-egress",
        },
        "api": api_config,
    });
    let config = serde_json::to_string_pretty(&config)
        .with_context(|| format!("encoding Shadowsocks group config for {}", inbound.id))?;
    Ok(ShadowsocksGroupRendered {
        signature: config.clone(),
        users_signature: format!("{users_json}|{map_json}"),
        config,
        users: users_json,
        map: map_json,
    })
}

pub(super) fn shadowsocks_listen_address(listen: &str, port: u16) -> String {
    if listen.is_empty() {
        format!(":{port}")
    } else if listen.contains(':') && !listen.starts_with('[') {
        format!("[{listen}]:{port}")
    } else {
        format!("{listen}:{port}")
    }
}

pub(super) fn route_for_user<'a>(
    routes: &'a [PolicyRoute],
    inbound_id: &str,
    subscription_id: u64,
) -> Option<&'a PolicyRoute> {
    routes
        .iter()
        .find(|route| {
            route.subscription_id == subscription_id
                && route.inbound_id.as_deref() == Some(inbound_id)
        })
        .or_else(|| {
            routes.iter().find(|route| {
                route.subscription_id == subscription_id && route.inbound_id.is_none()
            })
        })
}

pub(super) fn changed_users(
    previous: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
) -> Vec<String> {
    previous
        .iter()
        .filter(|(username, hash)| current.get(*username) != Some(*hash))
        .map(|(username, _)| username.clone())
        .collect()
}

#[cfg(test)]
mod tests;
