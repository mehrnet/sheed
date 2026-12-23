//! Pure data-plane planning and rendering helpers.
//!
//! Turns node policy, inbound, assignment, and outbound state into
//! deterministic plans and rendered configs. It performs no filesystem writes,
//! process management, or kernel operations; `Projection` applies these plans.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::control::{InboundSet, InboundSpec, NodePolicy, OutboundSpec, PolicyRoute};

use super::wireguard::render_outbound_tunnel_config;
use super::{
    Assignment, DesiredAssignment, DesiredInbound, DesiredInboundUser, DesiredOpenVpn,
    DesiredState, OutboundOpenVpnSettings, OutboundTunnelSettings, ShadowsocksCredentials,
    ShadowsocksGroupRendered, validate_no_newlines,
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
mod tests {
    use super::*;
    use crate::control::InboundUser;
    use serde_json::json;

    fn inbound_set() -> InboundSet {
        InboundSet {
            node_id: crate::id::Id::from(7u128),
            epoch: 3,
            generation: 9,
            inbounds: vec![InboundSpec {
                id: "wg-1".into(),
                name: "WG".into(),
                protocol: "wireguard".into(),
                enabled: true,
                settings: "{}".into(),
                users: vec![InboundUser {
                    subscription_id: 42,
                    enabled: true,
                    credentials: json!({"allowed_ips": "10.0.0.2/32"}).to_string(),
                }],
            }],
        }
    }

    #[test]
    fn desired_state_plan_is_deterministic_and_serializable() {
        let assignments = BTreeMap::from([
            (
                2,
                Assignment {
                    rate_bps: 100,
                    enabled: true,
                },
            ),
            (
                1,
                Assignment {
                    rate_bps: 0,
                    enabled: false,
                },
            ),
        ]);
        let set = inbound_set();
        let plan = plan_desired_state("node-1", 5, 1_000, Some(&set), &assignments).unwrap();
        assert_eq!(plan.state.node_id, "node-1");
        assert_eq!(plan.state.generation, 5);
        assert_eq!(plan.state.updated_at, 1_000);
        assert_eq!(plan.state.inbound_generation, 9);
        assert!(plan.state.inbounds_received);
        assert_eq!(plan.state.assignments.len(), 2);
        assert_eq!(plan.state.assignments[0].subscription_id, 1);
        assert!(!plan.state.assignments[0].enabled);
        assert_eq!(plan.state.inbounds[0].users[0].subscription_id, 42);
        let decoded: DesiredState = serde_json::from_slice(&plan.json).unwrap();
        assert_eq!(decoded, plan.state);
    }

    #[test]
    fn desired_state_plan_without_inbounds_has_no_received_flag() {
        let plan = plan_desired_state("node-1", 1, 50, None, &BTreeMap::new()).unwrap();
        assert!(!plan.state.inbounds_received);
        assert_eq!(plan.state.inbound_generation, 0);
        assert!(plan.state.inbounds.is_empty());
    }

    #[test]
    fn policy_update_plan_copies_all_policy_sections() {
        let set = inbound_set();
        let policy = NodePolicy {
            node_id: set.node_id,
            epoch: set.epoch,
            generation: set.generation,
            inbounds: set.inbounds.clone(),
            outbounds: vec![OutboundSpec {
                id: "direct".into(),
                name: "Direct".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            }],
            routes: vec![PolicyRoute {
                subscription_id: 42,
                fwmark: 1,
                inbound_id: None,
                outbound_id: "direct".into(),
                blackhole: false,
            }],
            groups: Vec::new(),
        };
        let plan = plan_policy_update(&policy);
        assert_eq!(plan.inbounds.generation, 9);
        assert_eq!(plan.routes, policy.routes);
        assert_eq!(plan.outbounds, policy.outbounds);
        assert!(plan.groups.is_empty());
    }

    fn tunnel_outbound(id: &str, protocol: &str, device: &str) -> OutboundSpec {
        OutboundSpec {
            id: id.into(),
            name: id.into(),
            protocol: protocol.into(),
            enabled: true,
            settings: json!({
                "device": device,
                "private_key": "private",
                "address": "10.0.0.2/32",
                "peers": [{
                    "public_key": "server",
                    "endpoint": "198.51.100.1:51820",
                    "allowed_ips": "0.0.0.0/0"
                }]
            })
            .to_string(),
        }
    }

    #[test]
    fn tunnel_outbound_plan_sorts_keys_and_renders_configs() {
        let dir = Path::new("/state/outbounds");
        let mut disabled = tunnel_outbound("disabled", "wireguard", "wg9");
        disabled.enabled = false;
        let outbounds = vec![
            disabled,
            OutboundSpec {
                id: "direct".into(),
                name: "direct".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            },
            tunnel_outbound("z-wg", "wireguard", "wg0"),
            tunnel_outbound("a-awg", "amneziawg", "awg0"),
        ];
        let plan = plan_tunnel_outbounds(&outbounds, dir).unwrap();
        assert_eq!(
            plan.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["a-awg", "z-wg"]
        );
        assert_eq!(plan["z-wg"].path, dir.join("wg0.conf"));
        assert!(plan["z-wg"].config.contains("PrivateKey = private"));
        assert!(
            plan["z-wg"]
                .config
                .contains("Endpoint = 198.51.100.1:51820")
        );
        assert_eq!(plan["a-awg"].protocol, "amneziawg");
    }

    #[test]
    fn tunnel_outbound_plan_rejects_invalid_settings() {
        let outbounds = vec![OutboundSpec {
            id: "broken".into(),
            name: "broken".into(),
            protocol: "wireguard".into(),
            enabled: true,
            settings: json!({"device": "wg0"}).to_string(),
        }];
        let error = plan_tunnel_outbounds(&outbounds, Path::new("/tmp")).unwrap_err();
        assert!(error.to_string().contains("private_key"), "{error:#}");
    }

    #[test]
    fn openvpn_outbound_plan_builds_auth_and_validates_paths() {
        let dir = Path::new("/state/outbounds");
        let outbounds = vec![
            OutboundSpec {
                id: "ovpn".into(),
                name: "OVPN".into(),
                protocol: "openvpn".into(),
                enabled: true,
                settings: json!({
                    "device": "ovpn0",
                    "config": "client\nremote example 1194\n",
                    "username": "alice",
                    "password": "secret"
                })
                .to_string(),
            },
            OutboundSpec {
                id: "missing-device".into(),
                name: "missing".into(),
                protocol: "openvpn".into(),
                enabled: true,
                settings: json!({"config": "client"}).to_string(),
            },
        ];
        let plan = plan_openvpn_outbounds(&outbounds, dir).unwrap();
        assert_eq!(plan.len(), 1);
        let entry = &plan["ovpn"];
        assert_eq!(entry.path, dir.join("ovpn0.ovpn"));
        assert_eq!(
            entry.auth,
            Some((dir.join("ovpn0.auth"), "alice\nsecret\n".into()))
        );
        assert!(entry.config.contains("remote example"));

        let bad = vec![OutboundSpec {
            id: "bad".into(),
            name: "bad".into(),
            protocol: "openvpn".into(),
            enabled: true,
            settings: json!({
                "device": "ovpn0\nbad",
                "config": "client"
            })
            .to_string(),
        }];
        assert!(plan_openvpn_outbounds(&bad, dir).is_err());
        let traversal = vec![OutboundSpec {
            id: "traversal".into(),
            name: "traversal".into(),
            protocol: "openvpn".into(),
            enabled: true,
            settings: json!({
                "device": "../outside",
                "config": "client"
            })
            .to_string(),
        }];
        assert!(plan_openvpn_outbounds(&traversal, dir).is_err());
    }

    #[test]
    fn shadowsocks_listener_address_and_stats_ports_are_deterministic() {
        assert_eq!(shadowsocks_listen_address("", 8388), ":8388");
        assert_eq!(shadowsocks_listen_address("0.0.0.0", 8388), "0.0.0.0:8388");
        assert_eq!(shadowsocks_listen_address("::", 8388), "[::]:8388");
        assert_eq!(stats_address("127.0.0.1:9999", 0), "127.0.0.1:9999");
        assert_eq!(stats_address("127.0.0.1:9999", 2), "127.0.0.1:10001");
        assert_eq!(stats_address("invalid", 3), "invalid");
    }

    #[test]
    fn route_lookup_prefers_inbound_override_and_reports_changed_users() {
        let routes = vec![
            PolicyRoute {
                subscription_id: 42,
                fwmark: 1,
                inbound_id: None,
                outbound_id: "default".into(),
                blackhole: false,
            },
            PolicyRoute {
                subscription_id: 42,
                fwmark: 2,
                inbound_id: Some("in-1".into()),
                outbound_id: "override".into(),
                blackhole: false,
            },
        ];
        assert_eq!(
            route_for_user(&routes, "in-1", 42).unwrap().outbound_id,
            "override"
        );
        assert_eq!(
            route_for_user(&routes, "in-2", 42).unwrap().outbound_id,
            "default"
        );
        let previous = BTreeMap::from([
            ("a".to_owned(), "old".to_owned()),
            ("b".to_owned(), "same".to_owned()),
        ]);
        let current = BTreeMap::from([
            ("a".to_owned(), "new".to_owned()),
            ("b".to_owned(), "same".to_owned()),
            ("c".to_owned(), "added".to_owned()),
        ]);
        assert_eq!(changed_users(&previous, &current), vec!["a".to_owned()]);
    }
}
