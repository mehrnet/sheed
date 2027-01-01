//! Local data-plane projection.
//!
//! The panel is authoritative for inbounds and credentials. The control plane
//! sends a complete [`InboundSet`] for this node; this module keeps the
//! last-good desired state and renders protocol-specific configuration. All
//! data-plane adapters share the same envelope, so a panel can assign any
//! supported protocol to a node.

mod hysteria2;
mod openvpn;
mod plan;
mod projection;
mod shadowsocks;
mod shadowsocks_ws;
mod state;
mod strongswan_config;
mod trojan;
mod usage;
mod validate;
mod wireguard;
mod xray;

use self::openvpn::*;
use self::plan::*;
use self::wireguard::*;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::control::node::ThrottleSink;
use crate::control::{CoreMetrics, InboundSet, InboundSpec, NodePolicy, PolicyRoute};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::node::collectors::LogTail;
use crate::node::config::{DataPlaneKind, NodeInstance};
use crate::node::process::{ProcessSpec, ProcessSupervisor};
use crate::node::strongswan;
use crate::node::wireguard_apply::{WireGuardApplier, WireGuardTools};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct WireGuardSettings {
    interface: WireGuardInterface,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct WireGuardInterface {
    private_key: String,
    address: String,
    listen_port: Option<u16>,
    /// Tunnel MTU. Mobile networks often need 1280 or lower.
    mtu: Option<u16>,
    dns: Option<String>,
    post_up: Option<String>,
    post_down: Option<String>,
    #[serde(alias = "Jc")]
    jc: Option<serde_json::Value>,
    #[serde(alias = "Jmin")]
    jmin: Option<serde_json::Value>,
    #[serde(alias = "Jmax")]
    jmax: Option<serde_json::Value>,
    #[serde(alias = "S1")]
    s1: Option<serde_json::Value>,
    #[serde(alias = "S2")]
    s2: Option<serde_json::Value>,
    #[serde(alias = "H1")]
    h1: Option<serde_json::Value>,
    #[serde(alias = "H2")]
    h2: Option<serde_json::Value>,
    #[serde(alias = "H3")]
    h3: Option<serde_json::Value>,
    #[serde(alias = "H4")]
    h4: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct OutboundTunnelSettings {
    device: String,
    private_key: String,
    address: String,
    listen_port: Option<u16>,
    dns: Option<String>,
    mtu: Option<u16>,
    #[serde(alias = "Jc")]
    jc: Option<serde_json::Value>,
    #[serde(alias = "Jmin")]
    jmin: Option<serde_json::Value>,
    #[serde(alias = "Jmax")]
    jmax: Option<serde_json::Value>,
    #[serde(alias = "S1")]
    s1: Option<serde_json::Value>,
    #[serde(alias = "S2")]
    s2: Option<serde_json::Value>,
    #[serde(alias = "H1")]
    h1: Option<serde_json::Value>,
    #[serde(alias = "H2")]
    h2: Option<serde_json::Value>,
    #[serde(alias = "H3")]
    h3: Option<serde_json::Value>,
    #[serde(alias = "H4")]
    h4: Option<serde_json::Value>,
    peers: Vec<OutboundTunnelPeer>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
struct OutboundTunnelPeer {
    public_key: String,
    endpoint: String,
    allowed_ips: String,
    preshared_key: Option<String>,
    persistent_keepalive: Option<u16>,
}

impl Default for OutboundTunnelPeer {
    fn default() -> Self {
        Self {
            public_key: String::new(),
            endpoint: String::new(),
            allowed_ips: "0.0.0.0/0".into(),
            preshared_key: None,
            persistent_keepalive: Some(25),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct OutboundOpenVpnSettings {
    device: String,
    /// Raw OpenVPN client configuration.
    config: String,
    username: Option<String>,
    password: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct WireGuardCredentials {
    public_key: String,
    allowed_ips: String,
    preshared_key: Option<String>,
    persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone, Deserialize)]
struct ShadowsocksCredentials {
    username: String,
    u_psk: String,
}

/// Parse the WebSocket transport settings for one Shadowsocks inbound.
fn inbound_ws_transport(inbound: &InboundSpec) -> Option<crate::control::WsTransport> {
    let settings: serde_json::Value = serde_json::from_str(&inbound.settings).ok()?;
    crate::control::ws_transport(&settings)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredState {
    pub node_id: String,
    pub generation: u64,
    pub updated_at: u64,
    #[serde(default)]
    pub inbound_generation: u64,
    #[serde(default)]
    pub inbounds_received: bool,
    #[serde(default)]
    pub assignments: Vec<DesiredAssignment>,
    #[serde(default)]
    pub inbounds: Vec<DesiredInbound>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredAssignment {
    pub subscription_id: u64,
    pub rate_bps: u64,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredInbound {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub enabled: bool,
    pub users: Vec<DesiredInboundUser>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredInboundUser {
    pub subscription_id: u64,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy)]
struct Assignment {
    rate_bps: u64,
    enabled: bool,
}

struct ProjectionPaths {
    desired_state: PathBuf,
    wireguard_config: PathBuf,
    amneziawg_config: PathBuf,
    openvpn_config: PathBuf,
    openvpn_ccd: PathBuf,
    openvpn_auth: PathBuf,
    l2tp_config: PathBuf,
    l2tp_secrets: PathBuf,
    swanctl_config: PathBuf,
    strongswan_conf: PathBuf,
    shadowsocks_config: PathBuf,
    shadowsocks_users: PathBuf,
    hysteria2_config: PathBuf,
    trojan_config: PathBuf,
    xray_config: PathBuf,
    workdir: PathBuf,
}

struct CoreCommands {
    openvpn_binary: String,
    openvpn_args: Vec<String>,
    openvpn_management: String,
    l2tp_binary: String,
    l2tp_args: Vec<String>,
    l2tp_dictionary: String,
    l2tp_cmd_binary: String,
    l2tp_cli: String,
    l2tp_cli_password: String,
    strongswan_binary: String,
    swanctl_binary: String,
    shadowsocks_binary: String,
    shadowsocks_args: Vec<String>,
    v2ray_plugin_binary: String,
    shadowsocks_api: String,
    shadowsocks_api_secret: String,
    hysteria2_binary: String,
    hysteria2_args: Vec<String>,
    hysteria2_stats: String,
    hysteria2_stats_secret: String,
    trojan_binary: String,
    trojan_args: Vec<String>,
    trojan_api: String,
    trojan_api_token: String,
    xray_binary: String,
    xray_args: Vec<String>,
    xray_api: String,
}

/// Builds and persists the node's desired data-plane state.
pub struct Projection {
    node_id: String,
    kinds: Vec<DataPlaneKind>,
    available_kinds: Vec<DataPlaneKind>,
    desired_state_path: PathBuf,
    wireguard_config_path: PathBuf,
    amneziawg_config_path: PathBuf,
    openvpn_config_path: PathBuf,
    openvpn_ccd_path: PathBuf,
    openvpn_auth_path: PathBuf,
    l2tp_config_path: PathBuf,
    l2tp_secrets_path: PathBuf,
    swanctl_config_path: PathBuf,
    strongswan_config_path: PathBuf,
    shadowsocks_config_path: PathBuf,
    shadowsocks_users_path: PathBuf,
    shadowsocks_api: String,
    shadowsocks_api_secret: String,
    shadowsocks_binary: String,
    shadowsocks_args: Vec<String>,
    v2ray_plugin_binary: String,
    hysteria2_config_path: PathBuf,
    hysteria2_stats: String,
    hysteria2_stats_secret: String,
    hysteria2_binary: String,
    hysteria2_args: Vec<String>,
    hysteria2_auth: crate::node::hysteria2_auth::Hysteria2Auth,
    hysteria2_auth_server: Option<crate::node::hysteria2_auth::Hysteria2AuthServer>,
    trojan_config_path: PathBuf,
    trojan_binary: String,
    trojan_args: Vec<String>,
    trojan_api: String,
    trojan_api_token: String,
    trojan_groups: BTreeMap<String, trojan::TrojanGroup>,
    xray_config_path: PathBuf,
    xray_binary: String,
    xray_args: Vec<String>,
    xray_api: String,
    xray_groups: BTreeMap<String, xray::XrayGroup>,
    routes: Vec<PolicyRoute>,
    routes_authoritative: bool,
    assignments: BTreeMap<u64, Assignment>,
    blocked: BTreeSet<u64>,
    inbounds: Option<InboundSet>,
    generation: u64,
    last_good: Option<DesiredState>,
    applier: Option<WireGuardApplier>,
    last_wireguard_config: Option<String>,
    wireguard_groups: BTreeMap<String, WireGuardGroup>,
    groups: Vec<crate::control::ListenerGroup>,
    amneziawg_applier: Option<WireGuardApplier>,
    last_amneziawg_config: Option<String>,
    openvpn_process: Option<ProcessSupervisor>,
    last_openvpn_signature: Option<String>,
    openvpn_management: String,
    last_openvpn_users: BTreeMap<String, String>,
    openvpn_groups: BTreeMap<String, OpenVpnGroup>,
    l2tp_process: Option<ProcessSupervisor>,
    last_l2tp_signature: Option<String>,
    l2tp_dictionary: String,
    l2tp_cmd_binary: String,
    l2tp_cli: String,
    l2tp_cli_password: String,
    last_l2tp_users: BTreeMap<String, String>,
    strongswan_process: Option<ProcessSupervisor>,
    swanctl_loader: Option<strongswan::Swanctl>,
    last_swanctl: Option<String>,
    last_ikev2_users: BTreeMap<String, String>,
    shadowsocks_process: Option<ProcessSupervisor>,
    last_shadowsocks_signature: Option<String>,
    last_shadowsocks_users_signature: Option<String>,
    last_shadowsocks_users: BTreeMap<String, BTreeMap<String, String>>,
    shadowsocks_groups: BTreeMap<String, ShadowsocksGroup>,
    shadowsocks_ws_groups: BTreeMap<String, shadowsocks_ws::ShadowsocksWsGroup>,
    hysteria2_groups: BTreeMap<String, Hysteria2Group>,
    proxy_groups: BTreeMap<String, ProxyGroup>,
    proxy_usage: crate::node::shadowsocks_stats::SharedUsage,
    observation_tracker: crate::node::observations::ObservationTracker,
    tunnel_usage: Arc<Mutex<BTreeMap<u64, u64>>>,
    tunnel_totals: BTreeMap<u64, u64>,
    wireguard_last: BTreeMap<u64, u64>,
    amneziawg_last: BTreeMap<u64, u64>,
    openvpn_last: BTreeMap<u64, u64>,
    deferred_writes: bool,
    dirty: bool,
    core_logs: BTreeMap<DataPlaneKind, Vec<LogTail>>,
    outbounds: Vec<crate::control::OutboundSpec>,
    outbound_dir: PathBuf,
    outbound_tunnels: BTreeMap<String, OutboundTunnel>,
    outbound_openvpn: BTreeMap<String, OpenVpnOutbound>,
    openvpn_binary: String,
    openvpn_args: Vec<String>,
    apply: bool,
}

struct OutboundTunnel {
    protocol: String,
    device: String,
    config: String,
    path: PathBuf,
    applier: Option<WireGuardApplier>,
}

struct OpenVpnOutbound {
    device: String,
    config: String,
    auth: Option<String>,
    path: PathBuf,
    auth_path: Option<PathBuf>,
    process: Option<ProcessSupervisor>,
}

struct WireGuardGroup {
    path: PathBuf,
    applier: Option<WireGuardApplier>,
    last_config: Option<String>,
}

struct OpenVpnGroup {
    config_path: PathBuf,
    auth_path: PathBuf,
    ccd_path: PathBuf,
    management: String,
    process: Option<ProcessSupervisor>,
    last_signature: Option<String>,
    users: BTreeMap<String, String>,
}

struct Hysteria2Group {
    config_path: PathBuf,
    process: Option<ProcessSupervisor>,
    last_signature: Option<String>,
    users: BTreeMap<String, Hysteria2User>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Hysteria2User {
    password: String,
    subscription_id: u64,
}

struct ProxyGroup {
    listener_signature: String,
    users_signature: String,
    handle: Option<crate::node::proxy::ProxyHandle>,
}

struct ShadowsocksGroup {
    config_path: PathBuf,
    users_path: PathBuf,
    map_path: PathBuf,
    api: String,
    server: String,
    process: Option<ProcessSupervisor>,
    last_signature: Option<String>,
    last_users_signature: Option<String>,
    last_users: BTreeMap<String, String>,
}

struct DesiredOpenVpn {
    config: String,
    path: PathBuf,
    auth: Option<(PathBuf, String)>,
}

struct ProjectionProcesses {
    applier: Option<WireGuardApplier>,
    amneziawg_applier: Option<WireGuardApplier>,
    openvpn_process: Option<ProcessSupervisor>,
    l2tp_process: Option<ProcessSupervisor>,
    strongswan_process: Option<ProcessSupervisor>,
    swanctl_loader: Option<strongswan::Swanctl>,
    shadowsocks_process: Option<ProcessSupervisor>,
}

fn group_key(group: &crate::control::ListenerGroup) -> String {
    format!("{}\u{0}{}", group.inbound_id, group.outbound_id)
}

/// Install a process for a group entry when applying, without touching an
/// existing supervisor.
fn ensure_group_process(
    apply: bool,
    process: &mut Option<ProcessSupervisor>,
    build: impl FnOnce() -> ProcessSpec,
) {
    if apply && process.is_none() {
        *process = Some(ProcessSupervisor::new(build()));
    }
}

/// Start a stopped group process or restart it when its rendered signature
/// changed. Returns whether the process was started or restarted so callers
/// can skip incremental reload/kick handling.
fn reconcile_group_process(
    process: &mut Option<ProcessSupervisor>,
    signature_changed: bool,
) -> Result<bool> {
    let Some(process) = process else {
        return Ok(false);
    };
    if !process.is_running() {
        process.start()?;
        return Ok(true);
    }
    if signature_changed {
        process.restart()?;
        return Ok(true);
    }
    Ok(false)
}

fn normalize_kinds(kinds: Vec<DataPlaneKind>) -> Result<Option<Vec<DataPlaneKind>>> {
    let kinds: Vec<DataPlaneKind> = kinds
        .into_iter()
        .filter(|kind| *kind != DataPlaneKind::None)
        .collect();
    if kinds.is_empty() {
        return Ok(None);
    }
    if kinds.contains(&DataPlaneKind::L2tp) && kinds.contains(&DataPlaneKind::Ikev2) {
        bail!("data_plane.kinds cannot enable l2tp and ikev2 together; both use strongSwan");
    }
    Ok(Some(kinds))
}

/// Stable filesystem stem for an inbound ID, hashing legacy unsafe IDs.
pub(super) fn safe_state_stem(id: &str) -> String {
    if crate::id::validate_storage_ident(id).is_ok() {
        id.to_owned()
    } else {
        let digest = Sha256::digest(id.as_bytes());
        format!("legacy-{}", hex::encode(&digest[..8]))
    }
}

fn load_last_good_state(node_id: crate::id::Id, desired_state_path: &Path) -> Option<DesiredState> {
    match read_last_good(desired_state_path) {
        Ok(Some(state)) if state.node_id == node_id.to_string() => Some(state),
        Ok(Some(state)) => {
            eprintln!(
                "ignoring last-good data-plane state for node {}; this node is {}",
                state.node_id, node_id
            );
            None
        }
        Ok(None) => None,
        Err(error) => {
            eprintln!(
                "ignoring unreadable last-good data-plane state {}: {error}",
                desired_state_path.display()
            );
            None
        }
    }
}

fn build_projection_processes(
    kinds: &[DataPlaneKind],
    paths: &ProjectionPaths,
    commands: &CoreCommands,
    apply: bool,
) -> Result<ProjectionProcesses> {
    let applier = if apply && kinds.contains(&DataPlaneKind::Wireguard) {
        Some(WireGuardApplier::for_config(&paths.wireguard_config)?)
    } else {
        None
    };
    let amneziawg_applier = if apply && kinds.contains(&DataPlaneKind::Amneziawg) {
        Some(WireGuardApplier::for_config_with_tools(
            &paths.amneziawg_config,
            WireGuardTools::AmneziaWg,
        )?)
    } else {
        None
    };
    let openvpn_process = if apply && kinds.contains(&DataPlaneKind::Openvpn) {
        let mut spec = ProcessSpec::new(
            "openvpn",
            commands.openvpn_binary.clone(),
            paths.openvpn_config.with_file_name("openvpn.log"),
        );
        spec.args = commands.openvpn_args.clone();
        spec.args.push(paths.openvpn_config.display().to_string());
        spec.workdir = Some(paths.workdir.clone());
        Some(ProcessSupervisor::new(spec))
    } else {
        None
    };
    let l2tp_process = if apply && kinds.contains(&DataPlaneKind::L2tp) {
        let mut spec = ProcessSpec::new(
            "l2tp",
            commands.l2tp_binary.clone(),
            paths.l2tp_config.with_file_name("l2tp.log"),
        );
        spec.args = commands.l2tp_args.clone();
        spec.args.push(paths.l2tp_config.display().to_string());
        spec.workdir = Some(paths.workdir.clone());
        Some(ProcessSupervisor::new(spec))
    } else {
        None
    };
    let uses_strongswan =
        kinds.contains(&DataPlaneKind::L2tp) || kinds.contains(&DataPlaneKind::Ikev2);
    let strongswan_process = if apply && uses_strongswan {
        let spec = ProcessSpec::new(
            "strongswan",
            commands.strongswan_binary.clone(),
            paths.strongswan_conf.with_file_name("strongswan.log"),
        )
        .env(
            "STRONGSWAN_CONF",
            paths.strongswan_conf.display().to_string(),
        )
        .workdir(paths.workdir.clone());
        Some(ProcessSupervisor::new(spec))
    } else {
        None
    };
    let swanctl_loader = if apply && uses_strongswan {
        Some(
            strongswan::Swanctl::new(commands.swanctl_binary.clone())
                .with_conf(&paths.swanctl_config),
        )
    } else {
        None
    };
    let shadowsocks_process = if apply && kinds.contains(&DataPlaneKind::Shadowsocks) {
        let mut spec = ProcessSpec::new(
            "shadowsocks",
            commands.shadowsocks_binary.clone(),
            paths.shadowsocks_config.with_file_name("shadowsocks.log"),
        );
        spec.args = commands.shadowsocks_args.clone();
        spec.args
            .push(paths.shadowsocks_config.display().to_string());
        spec.workdir = Some(paths.workdir.clone());
        Some(ProcessSupervisor::new(spec))
    } else {
        None
    };
    Ok(ProjectionProcesses {
        applier,
        amneziawg_applier,
        openvpn_process,
        l2tp_process,
        strongswan_process,
        swanctl_loader,
        shadowsocks_process,
    })
}

fn initial_core_logs(
    kinds: &[DataPlaneKind],
    paths: &ProjectionPaths,
    apply: bool,
) -> BTreeMap<DataPlaneKind, Vec<LogTail>> {
    let mut core_logs = BTreeMap::new();
    if !apply {
        return core_logs;
    }
    let openvpn_log = paths.openvpn_config.with_file_name("openvpn.log");
    let l2tp_log = paths.l2tp_config.with_file_name("l2tp.log");
    let strongswan_log = paths.strongswan_conf.with_file_name("strongswan.log");
    let shadowsocks_log = paths.shadowsocks_config.with_file_name("shadowsocks.log");
    let xray_log = paths.xray_config.with_file_name("xray.log");
    for kind in kinds {
        let logs = match kind {
            DataPlaneKind::Openvpn => vec![LogTail::new(
                openvpn_log.clone(),
                vec!["auth_failed", "tls error", "verify error"],
            )],
            DataPlaneKind::L2tp => vec![
                LogTail::new(
                    l2tp_log.clone(),
                    vec!["auth failed", "authentication failed", "login failed"],
                ),
                LogTail::new(
                    strongswan_log.clone(),
                    vec!["authentication failed", "no matching peer"],
                ),
            ],
            DataPlaneKind::Ikev2 => vec![LogTail::new(
                strongswan_log.clone(),
                vec!["authentication failed", "no matching peer"],
            )],
            DataPlaneKind::Shadowsocks => vec![LogTail::new(
                shadowsocks_log.clone(),
                vec![
                    "authentication failed",
                    "failed to authenticate",
                    "invalid user",
                ],
            )],
            DataPlaneKind::Xray => vec![LogTail::new(
                xray_log.clone(),
                vec![
                    "invalid user",
                    "failed to authenticate",
                    "authentication failed",
                ],
            )],
            DataPlaneKind::Wireguard
            | DataPlaneKind::Amneziawg
            | DataPlaneKind::Hysteria2
            | DataPlaneKind::Trojan
            | DataPlaneKind::Proxy
            | DataPlaneKind::None => Vec::new(),
        };
        if !logs.is_empty() {
            core_logs.insert(*kind, logs);
        }
    }
    core_logs
}

#[derive(Debug, Clone, serde::Deserialize)]
struct Hysteria2Credentials {
    username: String,
    password: String,
}

struct Hysteria2Rendered {
    config: String,
    /// Username to subscription and password, for auth and traffic stats.
    users: BTreeMap<String, Hysteria2User>,
    signature: String,
}

/// Render a shadowsocks-go config and one uPSK store per inbound.
#[derive(Debug)]
struct ShadowsocksRendered {
    config: String,
    /// `(store path, JSON contents)` for each inbound.
    users: Vec<(PathBuf, String)>,
    /// `(path, JSON contents)` mapping username to subscription id.
    maps: Vec<(PathBuf, String)>,
    /// Server settings only; a change restarts the process.
    signature: String,
    /// User stores only; a change reloads users with `SIGUSR1`.
    users_signature: String,
}

struct ShadowsocksGroupRendered {
    config: String,
    users: String,
    map: String,
    signature: String,
    users_signature: String,
}

impl Projection {
    fn route_open(&self, route: &PolicyRoute) -> bool {
        !route.blackhole && !self.blocked.contains(&route.subscription_id)
    }

    pub(super) fn route_open_for(&self, inbound_id: &str, subscription_id: u64) -> bool {
        route_for_user(&self.routes, inbound_id, subscription_id)
            .is_some_and(|route| self.route_open(route))
    }

    /// Users routed through one `(inbound, outbound)` egress group.
    pub(super) fn group_users<'a>(
        &self,
        inbound: &'a InboundSpec,
        group: &crate::control::ListenerGroup,
    ) -> Vec<&'a crate::control::InboundUser> {
        inbound
            .users
            .iter()
            .filter(|user| {
                if !user.enabled {
                    return false;
                }
                let route = self
                    .routes
                    .iter()
                    .find(|route| {
                        route.subscription_id == user.subscription_id
                            && route.inbound_id.as_deref() == Some(inbound.id.as_str())
                    })
                    .or_else(|| {
                        self.routes.iter().find(|route| {
                            route.subscription_id == user.subscription_id
                                && route.inbound_id.is_none()
                        })
                    });
                route.is_some_and(|route| {
                    self.route_open(route) && route.outbound_id == group.outbound_id
                })
            })
            .collect()
    }
}

impl ThrottleSink for Projection {
    fn apply(&mut self, subscription_id: u64, rate_bps: u64, enabled: bool) {
        let next = Assignment { rate_bps, enabled };
        let changed = match self.assignments.get(&subscription_id) {
            Some(current) => current.rate_bps != next.rate_bps || current.enabled != next.enabled,
            None => true,
        };
        if !changed {
            return;
        }
        self.assignments.insert(subscription_id, next);
        self.blocked.remove(&subscription_id);
        if !next.enabled {
            self.blocked.insert(subscription_id);
        }
        if let Err(error) = self.write_deferred() {
            eprintln!(
                "writing data-plane projection for subscription {subscription_id}: {error:#}"
            );
        }
    }

    fn assigned(&mut self, subscription_id: u64) {
        if self.assignments.contains_key(&subscription_id) {
            return;
        }
        self.assignments.insert(
            subscription_id,
            Assignment {
                rate_bps: 0,
                enabled: false,
            },
        );
        if let Err(error) = self.write_deferred() {
            eprintln!(
                "writing data-plane assignment for subscription {subscription_id}: {error:#}"
            );
        }
    }

    fn unassigned(&mut self, subscription_id: u64) {
        if self.assignments.remove(&subscription_id).is_none() {
            return;
        }
        if let Err(error) = self.write_deferred() {
            eprintln!(
                "writing data-plane unassignment for subscription {subscription_id}: {error:#}"
            );
        }
    }

    fn inbounds(&mut self, set: &InboundSet) {
        if let Err(error) = self.apply_inbounds(set) {
            eprintln!("applying inbound set: {error:#}");
        }
    }
}

pub fn read_last_good(path: &Path) -> Result<Option<DesiredState>> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .with_context(|| format!("parsing {}", path.display()))
}

fn validate_no_newlines(label: &str, value: &str) -> Result<()> {
    if value.contains('\n') || value.contains('\r') {
        bail!("{label} must not contain a newline");
    }
    Ok(())
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8], private: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut options = fs::OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if private {
                options.mode(0o600);
            }
        }
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("writing {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", tmp.display()))?;
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting {}", tmp.display()))?;
    }
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OpenVpnAuthMode {
    UserPass,
    Cert,
    Both,
    None,
}

impl OpenVpnAuthMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::UserPass => "user_pass",
            Self::Cert => "cert",
            Self::Both => "both",
            Self::None => "none",
        }
    }

    fn needs_user_pass(self) -> bool {
        matches!(self, Self::UserPass | Self::Both)
    }

    fn needs_client_cert(self) -> bool {
        matches!(self, Self::Cert | Self::Both)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
struct OpenVpnSettings {
    port: u16,
    proto: String,
    dev: String,
    server: String,
    /// Push a default route through the tunnel.
    redirect_gateway: bool,
    /// DNS servers pushed to clients.
    dns: Vec<String>,
    ca: String,
    cert: String,
    key: String,
    /// PEM material issued by the panel; when present it wins over the paths.
    ca_pem: Option<String>,
    cert_pem: Option<String>,
    key_pem: Option<String>,
    /// OpenVPN `tls-crypt` static key issued by the panel.
    tls_crypt_key: Option<String>,
    /// Path to the materialized `tls-crypt` key.
    tls_crypt: Option<String>,
    /// Require a client certificate (panel-issued).
    client_cert: bool,
    /// How clients authenticate. When absent, `client_cert` selects `both`
    /// (certificate + credentials) or `user_pass`.
    auth_mode: Option<OpenVpnAuthMode>,
    dh: Option<String>,
    cipher: Option<String>,
    auth: String,
    keepalive: String,
    ccd_netmask: String,
    extra: Vec<String>,
}

impl OpenVpnSettings {
    fn auth_mode(&self) -> OpenVpnAuthMode {
        self.auth_mode.unwrap_or(if self.client_cert {
            OpenVpnAuthMode::Both
        } else {
            OpenVpnAuthMode::UserPass
        })
    }
}

impl Default for OpenVpnSettings {
    fn default() -> Self {
        Self {
            port: 1194,
            proto: "udp".into(),
            dev: "tun0".into(),
            server: String::new(),
            redirect_gateway: true,
            dns: vec!["1.1.1.1".into()],
            ca: String::new(),
            cert: String::new(),
            key: String::new(),
            ca_pem: None,
            cert_pem: None,
            key_pem: None,
            tls_crypt_key: None,
            tls_crypt: None,
            client_cert: false,
            auth_mode: None,
            dh: None,
            cipher: None,
            auth: "SHA256".into(),
            keepalive: "10 60".into(),
            ccd_netmask: "255.255.255.0".into(),
            extra: Vec::new(),
        }
    }
}

struct OpenVpnRendered {
    config: String,
    auth: String,
    ccd: BTreeMap<String, String>,
    users: BTreeMap<String, String>,
    signature: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
struct L2tpSettings {
    bind: String,
    port: u16,
    ifname: String,
    min_mtu: u16,
    mtu: u16,
    mru: u16,
    lcp_echo_interval: u16,
    max_sessions: u32,
    thread_count: u16,
    gateway: String,
    pool: String,
    dns: Vec<String>,
    extra: Vec<String>,
}

impl Default for L2tpSettings {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0".into(),
            port: 1701,
            ifname: "l2tp%d".into(),
            min_mtu: 1280,
            mtu: 1400,
            mru: 1400,
            lcp_echo_interval: 20,
            max_sessions: 1000,
            thread_count: 4,
            gateway: "10.10.0.1".into(),
            pool: "10.10.0.2-254".into(),
            dns: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            extra: Vec::new(),
        }
    }
}

struct L2tpRendered {
    config: String,
    secrets: String,
    users: BTreeMap<String, String>,
    signature: String,
}

struct Ikev2Rendered {
    config: String,
    /// Username to credential hash, for live IKE_SA termination.
    users: BTreeMap<String, String>,
}

#[cfg(test)]
#[path = "data_plane_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "data_plane_tests_batching.rs"]
mod tests_batching;

#[cfg(test)]
mod tunnel_usage_tests;
