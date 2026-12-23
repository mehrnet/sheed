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
mod shadowsocks;
mod shadowsocks_ws;
mod strongswan_config;
mod trojan;
mod usage;
mod wireguard;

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
}

/// Builds and persists the node's desired data-plane state.
pub struct Projection {
    node_id: String,
    kinds: Vec<DataPlaneKind>,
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
    tunnel_usage: Arc<Mutex<BTreeMap<u64, u64>>>,
    tunnel_totals: BTreeMap<u64, u64>,
    wireguard_last: BTreeMap<u64, u64>,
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

impl Projection {
    /// Create a projection when the node is configured for a data plane.
    /// `None` means the node stays control-only.
    pub fn new(instance: &NodeInstance, node_id: crate::id::Id) -> Result<Option<Self>> {
        Self::with_paths(
            node_id,
            instance.config.data_plane.effective_kinds(),
            ProjectionPaths {
                desired_state: instance.desired_state_path(),
                wireguard_config: instance.wireguard_config_path(),
                amneziawg_config: instance.amneziawg_config_path(),
                openvpn_config: instance.openvpn_config_path(),
                openvpn_ccd: instance.openvpn_ccd_path(),
                openvpn_auth: instance.openvpn_auth_path(),
                l2tp_config: instance.l2tp_config_path(),
                l2tp_secrets: instance.l2tp_secrets_path(),
                swanctl_config: instance.swanctl_config_path(),
                strongswan_conf: instance.strongswan_config_path(),
                shadowsocks_config: instance.shadowsocks_config_path(),
                shadowsocks_users: instance.shadowsocks_users_path(),
                hysteria2_config: instance.hysteria2_config_path(),
                trojan_config: instance.trojan_config_path(),
                workdir: instance.root.clone(),
            },
            CoreCommands {
                openvpn_binary: instance.config.data_plane.openvpn_binary.clone(),
                openvpn_args: instance.config.data_plane.openvpn_args.clone(),
                openvpn_management: instance.config.data_plane.openvpn_management.clone(),
                l2tp_binary: instance.config.data_plane.l2tp_binary.clone(),
                l2tp_args: instance.config.data_plane.l2tp_args.clone(),
                l2tp_dictionary: instance.config.data_plane.l2tp_dictionary.clone(),
                l2tp_cmd_binary: instance.config.data_plane.l2tp_cmd_binary.clone(),
                l2tp_cli: instance.config.data_plane.l2tp_cli.clone(),
                l2tp_cli_password: instance.config.data_plane.l2tp_cli_password.clone(),
                strongswan_binary: instance.config.data_plane.strongswan_binary.clone(),
                swanctl_binary: instance.config.data_plane.swanctl_binary.clone(),
                shadowsocks_binary: instance.config.data_plane.shadowsocks_binary.clone(),
                shadowsocks_args: instance.config.data_plane.shadowsocks_args.clone(),
                v2ray_plugin_binary: instance.config.data_plane.v2ray_plugin_binary.clone(),
                shadowsocks_api: instance.config.data_plane.shadowsocks_api.clone(),
                shadowsocks_api_secret: instance.config.data_plane.shadowsocks_api_secret.clone(),
                hysteria2_binary: instance.config.data_plane.hysteria2_binary.clone(),
                hysteria2_args: instance.config.data_plane.hysteria2_args.clone(),
                hysteria2_stats: instance.config.data_plane.hysteria2_stats.clone(),
                hysteria2_stats_secret: instance.config.data_plane.hysteria2_stats_secret.clone(),
                trojan_binary: instance.config.data_plane.trojan_binary.clone(),
                trojan_args: instance.config.data_plane.trojan_args.clone(),
                trojan_api: instance.config.data_plane.trojan_api.clone(),
                trojan_api_token: instance.config.data_plane.trojan_api_token.clone(),
            },
            instance.config.data_plane.apply,
        )
    }

    fn with_paths(
        node_id: crate::id::Id,
        kinds: Vec<DataPlaneKind>,
        paths: ProjectionPaths,
        commands: CoreCommands,
        apply: bool,
    ) -> Result<Option<Self>> {
        let Some(kinds) = normalize_kinds(kinds)? else {
            return Ok(None);
        };
        let last_good = load_last_good_state(node_id, &paths.desired_state);
        let generation = last_good.as_ref().map_or(0, |state| state.generation);
        let processes = build_projection_processes(&kinds, &paths, &commands, apply)?;
        let core_logs = initial_core_logs(&kinds, &paths, apply);
        let ProjectionPaths {
            desired_state: desired_state_path,
            wireguard_config: wireguard_config_path,
            amneziawg_config: amneziawg_config_path,
            openvpn_config: openvpn_config_path,
            openvpn_ccd: openvpn_ccd_path,
            openvpn_auth: openvpn_auth_path,
            l2tp_config: l2tp_config_path,
            l2tp_secrets: l2tp_secrets_path,
            swanctl_config: swanctl_config_path,
            strongswan_conf: strongswan_config_path,
            shadowsocks_config: shadowsocks_config_path,
            shadowsocks_users: shadowsocks_users_path,
            hysteria2_config: hysteria2_config_path,
            trojan_config: trojan_config_path,
            workdir,
        } = paths;
        let CoreCommands {
            openvpn_binary,
            openvpn_args,
            openvpn_management,
            l2tp_dictionary,
            l2tp_cmd_binary,
            l2tp_cli,
            l2tp_cli_password,
            shadowsocks_binary,
            shadowsocks_args,
            v2ray_plugin_binary,
            shadowsocks_api,
            shadowsocks_api_secret,
            hysteria2_binary,
            hysteria2_args,
            hysteria2_stats,
            hysteria2_stats_secret,
            trojan_binary,
            trojan_args,
            trojan_api,
            trojan_api_token,
            ..
        } = commands;
        let ProjectionProcesses {
            applier,
            amneziawg_applier,
            openvpn_process,
            l2tp_process,
            strongswan_process,
            swanctl_loader,
            shadowsocks_process,
        } = processes;
        let mut projection = Self {
            node_id: node_id.to_string(),
            kinds: kinds.clone(),
            desired_state_path,
            wireguard_config_path,
            amneziawg_config_path,
            openvpn_config_path,
            openvpn_ccd_path,
            openvpn_auth_path,
            l2tp_config_path,
            l2tp_secrets_path,
            swanctl_config_path,
            strongswan_config_path,
            shadowsocks_config_path,
            shadowsocks_users_path,
            shadowsocks_api,
            shadowsocks_api_secret,
            shadowsocks_binary,
            shadowsocks_args,
            v2ray_plugin_binary,
            hysteria2_config_path,
            hysteria2_stats,
            hysteria2_stats_secret,
            hysteria2_binary,
            hysteria2_args,
            hysteria2_auth: crate::node::hysteria2_auth::Hysteria2Auth::new(),
            hysteria2_auth_server: None,
            routes: Vec::new(),
            routes_authoritative: false,
            assignments: BTreeMap::new(),
            blocked: BTreeSet::new(),
            inbounds: None,
            generation,
            last_good,
            applier,
            last_wireguard_config: None,
            wireguard_groups: BTreeMap::new(),
            groups: Vec::new(),
            amneziawg_applier,
            last_amneziawg_config: None,
            openvpn_process,
            last_openvpn_signature: None,
            openvpn_management,
            last_openvpn_users: BTreeMap::new(),
            openvpn_groups: BTreeMap::new(),
            l2tp_process,
            last_l2tp_signature: None,
            l2tp_dictionary,
            l2tp_cmd_binary,
            l2tp_cli,
            l2tp_cli_password,
            last_l2tp_users: BTreeMap::new(),
            strongswan_process,
            swanctl_loader,
            last_swanctl: None,
            last_ikev2_users: BTreeMap::new(),
            shadowsocks_process,
            last_shadowsocks_signature: None,
            last_shadowsocks_users_signature: None,
            last_shadowsocks_users: BTreeMap::new(),
            shadowsocks_groups: BTreeMap::new(),
            shadowsocks_ws_groups: BTreeMap::new(),
            hysteria2_groups: BTreeMap::new(),
            trojan_config_path,
            trojan_binary,
            trojan_args,
            trojan_api,
            trojan_api_token,
            trojan_groups: BTreeMap::new(),
            proxy_groups: BTreeMap::new(),
            proxy_usage: crate::node::shadowsocks_stats::shared_usage(),
            tunnel_usage: Arc::new(Mutex::new(BTreeMap::new())),
            tunnel_totals: BTreeMap::new(),
            wireguard_last: BTreeMap::new(),
            openvpn_last: BTreeMap::new(),
            deferred_writes: false,
            dirty: false,
            core_logs,
            outbounds: Vec::new(),
            outbound_dir: workdir.join("state/outbounds"),
            outbound_tunnels: BTreeMap::new(),
            outbound_openvpn: BTreeMap::new(),
            openvpn_binary,
            openvpn_args,
            apply,
        };
        projection.restore_last_good(apply)?;
        Ok(Some(projection))
    }

    fn restore_last_good(&mut self, apply: bool) -> Result<()> {
        if let Some(state) = self.last_good.clone()
            && self.applier.is_some()
        {
            if state.inbounds_received && state.inbounds.is_empty() {
                if self.wireguard_config_path.exists() {
                    let path = self.wireguard_config_path.clone();
                    if let Some(applier) = self.applier.as_mut() {
                        match applier.down(&path) {
                            Ok(()) => eprintln!("removed last-good WireGuard interface"),
                            Err(error) => eprintln!(
                                "could not remove last-good WireGuard interface {}: {error:#}",
                                path.display()
                            ),
                        }
                    }
                    let _ = fs::remove_file(&self.wireguard_config_path);
                }
            } else if self.wireguard_config_path.exists() {
                let path = self.wireguard_config_path.clone();
                if let Some(applier) = self.applier.as_mut() {
                    match applier.apply(&path) {
                        Ok(outcome) => {
                            self.last_wireguard_config = fs::read_to_string(&path).ok();
                            eprintln!(
                                "applied last-good WireGuard config {} ({outcome:?})",
                                path.display()
                            );
                        }
                        Err(error) => eprintln!(
                            "could not apply last-good WireGuard config {}: {error:#}",
                            path.display()
                        ),
                    }
                }
            }
        }
        if let Some(state) = self.last_good.clone()
            && self.amneziawg_applier.is_some()
        {
            if state.inbounds_received && state.inbounds.is_empty() {
                if self.amneziawg_config_path.exists() {
                    let path = self.amneziawg_config_path.clone();
                    if let Some(applier) = self.amneziawg_applier.as_mut() {
                        match applier.down(&path) {
                            Ok(()) => eprintln!("removed last-good AmneziaWG interface"),
                            Err(error) => eprintln!(
                                "could not remove last-good AmneziaWG interface {}: {error:#}",
                                path.display()
                            ),
                        }
                    }
                    let _ = fs::remove_file(&self.amneziawg_config_path);
                }
            } else if self.amneziawg_config_path.exists() {
                let path = self.amneziawg_config_path.clone();
                if let Some(applier) = self.amneziawg_applier.as_mut() {
                    match applier.apply(&path) {
                        Ok(outcome) => {
                            self.last_amneziawg_config = fs::read_to_string(&path).ok();
                            eprintln!(
                                "applied last-good AmneziaWG config {} ({outcome:?})",
                                path.display()
                            );
                        }
                        Err(error) => eprintln!(
                            "could not apply last-good AmneziaWG config {}: {error:#}",
                            path.display()
                        ),
                    }
                }
            }
        }
        if let Some(state) = self.last_good.clone()
            && self.kinds.contains(&DataPlaneKind::Openvpn)
            && self.openvpn_process.is_some()
        {
            if state.inbounds_received
                && !state
                    .inbounds
                    .iter()
                    .any(|inbound| inbound.protocol == "openvpn")
            {
                if let Some(process) = &mut self.openvpn_process {
                    process.stop()?;
                }
                let _ = fs::remove_file(&self.openvpn_config_path);
                let _ = fs::remove_file(&self.openvpn_auth_path);
                let _ = fs::remove_dir_all(&self.openvpn_ccd_path);
            } else if self.openvpn_config_path.exists()
                && let Some(process) = &mut self.openvpn_process
            {
                process.start()?;
            }
        }
        if let Some(state) = self.last_good.clone()
            && self.kinds.contains(&DataPlaneKind::Shadowsocks)
            && self.shadowsocks_process.is_some()
        {
            if state.inbounds_received
                && !state
                    .inbounds
                    .iter()
                    .any(|inbound| inbound.protocol == "shadowsocks")
            {
                if let Some(process) = &mut self.shadowsocks_process {
                    process.stop()?;
                }
                let _ = fs::remove_file(&self.shadowsocks_config_path);
            } else if self.shadowsocks_config_path.exists()
                && let Some(process) = &mut self.shadowsocks_process
            {
                process.start()?;
            }
        }
        if let Some(state) = self.last_good.clone()
            && self.kinds.contains(&DataPlaneKind::L2tp)
            && self.l2tp_process.is_some()
        {
            if state.inbounds_received
                && !state
                    .inbounds
                    .iter()
                    .any(|inbound| inbound.protocol == "l2tp")
            {
                if let Some(process) = &mut self.l2tp_process {
                    process.stop()?;
                }
                let _ = fs::remove_file(&self.l2tp_config_path);
                let _ = fs::remove_file(&self.l2tp_secrets_path);
            } else if self.l2tp_config_path.exists()
                && let Some(process) = &mut self.l2tp_process
            {
                process.start()?;
            }
        }
        if (self.kinds.contains(&DataPlaneKind::L2tp) || self.kinds.contains(&DataPlaneKind::Ikev2))
            && apply
            && let Some(state) = &self.last_good
            && state.inbounds_received
            && state
                .inbounds
                .iter()
                .any(|inbound| inbound.protocol == "l2tp-ipsec" || inbound.protocol == "ikev2")
            && self.swanctl_config_path.exists()
        {
            if let Some(process) = &mut self.strongswan_process {
                process.start()?;
            }
            if let Some(loader) = &mut self.swanctl_loader {
                loader.load(&self.swanctl_config_path)?;
            }
        }
        Ok(())
    }

    pub fn last_good(&self) -> Option<&DesiredState> {
        self.last_good.as_ref()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn apply_inbounds(&mut self, set: &InboundSet) -> Result<()> {
        self.inbounds = Some(set.clone());
        self.routes_authoritative = false;
        self.routes.clear();
        self.write()
    }

    pub fn apply_policy(&mut self, policy: &NodePolicy) -> Result<()> {
        let update = plan_policy_update(policy);
        self.inbounds = Some(update.inbounds);
        self.routes = update.routes;
        self.routes_authoritative = true;
        self.outbounds = update.outbounds;
        self.groups = update.groups;
        self.write_checked(true)
    }

    fn write(&mut self) -> Result<()> {
        self.write_checked(false)
    }

    /// Defer data-plane writes while the master replays the assignment set.
    /// Each assignment would otherwise re-render and re-apply every core.
    pub(crate) fn begin_assignments(&mut self) {
        self.deferred_writes = true;
        self.dirty = false;
    }

    pub(crate) fn end_assignments(&mut self) {
        self.deferred_writes = false;
        if !self.dirty {
            return;
        }
        self.dirty = false;
        if let Err(error) = self.write() {
            eprintln!("writing batched data-plane assignments: {error:#}");
        }
    }

    fn write_deferred(&mut self) -> Result<()> {
        if self.deferred_writes {
            self.dirty = true;
            Ok(())
        } else {
            self.write()
        }
    }

    /// Apply all selected data-plane protocols and, optionally, outbounds.
    ///
    /// The last-good state and generation advance only when every part of the
    /// apply succeeded. A failed render must never become restart state.
    fn write_checked(&mut self, include_outbounds: bool) -> Result<()> {
        let generation = self.generation.saturating_add(1);
        let DesiredStatePlan { state, json } = plan_desired_state(
            &self.node_id,
            generation,
            unix_time(),
            self.inbounds.as_ref(),
            &self.assignments,
        )?;

        let mut failures = Vec::new();
        for kind in self.kinds.clone() {
            let result = match kind {
                DataPlaneKind::None => Ok(()),
                DataPlaneKind::Wireguard => self.refresh_wireguard(),
                DataPlaneKind::Amneziawg => self.refresh_amneziawg(),
                DataPlaneKind::Openvpn => self.refresh_openvpn(),
                DataPlaneKind::L2tp => self.refresh_l2tp(),
                DataPlaneKind::Ikev2 => self.refresh_ikev2(),
                DataPlaneKind::Shadowsocks => {
                    self.refresh_shadowsocks()?;
                    shadowsocks_ws::refresh(self)
                }
                DataPlaneKind::Hysteria2 => self.refresh_hysteria2(),
                DataPlaneKind::Trojan => trojan::refresh(self),
                DataPlaneKind::Proxy => self.refresh_proxy(),
            };
            if let Err(error) = result {
                failures.push(format!("{}: {error:#}", kind.as_str()));
            }
        }
        if include_outbounds && let Err(error) = self.refresh_outbounds() {
            failures.push(format!("outbounds: {error:#}"));
        }
        if !failures.is_empty() {
            bail!(
                "data-plane refresh failed for {} part(s): {}",
                failures.len(),
                failures.join("; ")
            );
        }

        write_atomic(&self.desired_state_path, &json, false)?;
        self.generation = generation;
        self.last_good = Some(state);
        Ok(())
    }

    fn refresh_outbounds(&mut self) -> Result<()> {
        self.refresh_tunnel_outbounds()?;
        self.refresh_openvpn_outbounds()
    }

    fn refresh_tunnel_outbounds(&mut self) -> Result<()> {
        let desired = plan_tunnel_outbounds(&self.outbounds, &self.outbound_dir)?;

        let mut next = BTreeMap::new();
        for (id, planned) in desired {
            let PlannedTunnelOutbound {
                protocol,
                device,
                config,
                path,
            } = planned;
            let existing = self.outbound_tunnels.remove(&id);
            let mut tunnel = match existing {
                Some(tunnel) if tunnel.protocol == protocol && tunnel.device == device => tunnel,
                Some(mut tunnel) => {
                    if let Some(applier) = &mut tunnel.applier {
                        applier.down(&tunnel.path)?;
                    }
                    let _ = fs::remove_file(&tunnel.path);
                    let applier = if self.apply {
                        Some(tunnel_applier(&protocol, &path)?)
                    } else {
                        None
                    };
                    OutboundTunnel {
                        protocol,
                        device,
                        config: String::new(),
                        path,
                        applier,
                    }
                }
                None => {
                    let applier = if self.apply {
                        Some(tunnel_applier(&protocol, &path)?)
                    } else {
                        None
                    };
                    OutboundTunnel {
                        protocol,
                        device,
                        config: String::new(),
                        path,
                        applier,
                    }
                }
            };
            if tunnel.config != config {
                write_atomic(&tunnel.path, config.as_bytes(), true)?;
                let previous = (!tunnel.config.is_empty()).then_some(tunnel.config.as_str());
                if let Some(applier) = &mut tunnel.applier {
                    applier
                        .sync(&tunnel.path, previous, &config)
                        .with_context(|| {
                            format!("applying outbound tunnel {}", tunnel.path.display())
                        })?;
                }
                tunnel.config = config;
            }
            next.insert(id, tunnel);
        }
        for (_, mut tunnel) in std::mem::take(&mut self.outbound_tunnels) {
            if let Some(applier) = &mut tunnel.applier {
                applier.down(&tunnel.path)?;
            }
            let _ = fs::remove_file(&tunnel.path);
        }
        self.outbound_tunnels = next;
        Ok(())
    }

    /// Native SOCKS5/HTTP/mixed listeners, one per egress group.
    fn refresh_proxy(&mut self) -> Result<()> {
        if !self.kinds.contains(&DataPlaneKind::Proxy) {
            self.stop_proxy();
            return Ok(());
        }
        if !self.apply {
            self.stop_proxy();
            return Ok(());
        }
        let Some(set) = self.inbounds.as_ref() else {
            self.stop_proxy();
            return Ok(());
        };
        let inbounds: Vec<_> = set
            .inbounds
            .iter()
            .filter(|inbound| {
                inbound.enabled && matches!(inbound.protocol.as_str(), "socks" | "http" | "mixed")
            })
            .cloned()
            .collect();
        let mut next = BTreeMap::new();
        for inbound in inbounds {
            let protocol = match inbound.protocol.as_str() {
                "socks" => crate::node::proxy::ProxyProtocol::Socks,
                "http" => crate::node::proxy::ProxyProtocol::Http,
                "mixed" => crate::node::proxy::ProxyProtocol::Mixed,
                _ => continue,
            };
            let settings: serde_json::Value =
                serde_json::from_str(&inbound.settings).unwrap_or_default();
            let listen = settings
                .get("listen")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|listen| !listen.is_empty())
                .unwrap_or("127.0.0.1")
                .to_owned();
            let auth = crate::node::proxy::AuthMode::parse(
                settings.get("auth").and_then(serde_json::Value::as_str),
            );
            let udp = settings
                .get("udp")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            let groups: Vec<_> = self
                .groups
                .iter()
                .filter(|group| group.inbound_id == inbound.id)
                .cloned()
                .collect();
            for group in groups {
                // Auth users are scoped to the group they route through. A
                // blackholed subscription is removed from the auth map, just
                // like the tunnel and Shadowsocks/Hysteria 2 renderers.
                let mut users = BTreeMap::new();
                if auth == crate::node::proxy::AuthMode::UserPass {
                    for user in inbound.users.iter().filter(|user| user.enabled) {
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
                        let Some(route) = route.filter(|route| {
                            self.route_open(route) && route.outbound_id == group.outbound_id
                        }) else {
                            continue;
                        };
                        let credentials: serde_json::Value =
                            serde_json::from_str(&user.credentials).unwrap_or_default();
                        let username = credentials
                            .get("username")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default();
                        let password = credentials
                            .get("password")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default();
                        if !username.is_empty() && !password.is_empty() {
                            // Authenticated sessions use a private mark
                            // derived from the subscription route. The group
                            // mark remains the fallback for anonymous
                            // listeners and invalid route marks.
                            let fwmark = crate::node::proxy::proxy_session_mark(route, &group);
                            users.insert(
                                username.to_owned(),
                                crate::node::proxy::ProxyUser {
                                    username: username.to_owned(),
                                    password: password.to_owned(),
                                    subscription_id: user.subscription_id,
                                    fwmark,
                                },
                            );
                        }
                    }
                    if users.is_empty() {
                        continue;
                    }
                }
                let subscriptions: BTreeSet<u64> =
                    users.values().map(|user| user.subscription_id).collect();
                let config = crate::node::proxy::ProxySettings {
                    protocol,
                    listen: listen.clone(),
                    port: group.port,
                    auth,
                    udp,
                    fwmark: u32::try_from(group.fwmark).unwrap_or(0),
                    users: Arc::new(Mutex::new(users.clone())),
                    sessions: crate::node::proxy::SessionRegistry::default(),
                    usage: self.proxy_usage.clone(),
                };
                let listener_signature = config.listener_signature();
                let users_signature = config.users_signature();
                let key = format!("{}\u{0}{}", inbound.id, group.outbound_id);
                if let Some(mut existing) = self.proxy_groups.remove(&key) {
                    if existing.listener_signature == listener_signature {
                        if existing.users_signature != users_signature
                            && let Some(handle) = existing.handle.as_ref()
                        {
                            // Update auth in place and terminate sessions for
                            // users that are no longer allowed on this group.
                            handle.set_users(users.clone());
                            handle.retain_subscriptions(&subscriptions);
                            existing.users_signature = users_signature;
                        }
                        next.insert(key, existing);
                        continue;
                    }
                    if let Some(handle) = existing.handle {
                        handle.stop();
                    }
                }
                let handle = crate::node::proxy::spawn(config)?;
                next.insert(
                    key,
                    ProxyGroup {
                        listener_signature,
                        users_signature,
                        handle: Some(handle),
                    },
                );
            }
        }
        self.stop_proxy();
        self.proxy_groups = next;
        Ok(())
    }

    fn stop_proxy(&mut self) {
        for (_, group) in std::mem::take(&mut self.proxy_groups) {
            if let Some(handle) = group.handle {
                handle.stop();
            }
        }
    }

    /// Shared per-subscription bytes counted by the native proxy listeners.
    pub fn proxy_usage(&self) -> crate::node::shadowsocks_stats::SharedUsage {
        self.proxy_usage.clone()
    }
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
mod tunnel_usage_tests {
    use super::usage::accumulate_tunnel_usage;
    use std::collections::BTreeMap;

    #[test]
    fn first_observation_only_seeds_the_baseline() {
        let (mut totals, mut last) = (BTreeMap::new(), BTreeMap::new());
        accumulate_tunnel_usage(&mut totals, &mut last, BTreeMap::from([(1, 500)]), true);
        assert!(totals.is_empty());
        assert_eq!(last[&1], 500);
    }

    #[test]
    fn later_observations_add_only_the_delta() {
        let (mut totals, mut last) = (BTreeMap::new(), BTreeMap::new());
        accumulate_tunnel_usage(&mut totals, &mut last, BTreeMap::from([(1, 500)]), true);
        accumulate_tunnel_usage(&mut totals, &mut last, BTreeMap::from([(1, 900)]), true);
        assert_eq!(totals[&1], 400);
    }

    #[test]
    fn counter_resets_are_treated_as_new_usage() {
        let (mut totals, mut last) = (BTreeMap::new(), BTreeMap::new());
        accumulate_tunnel_usage(&mut totals, &mut last, BTreeMap::from([(1, 500)]), true);
        accumulate_tunnel_usage(&mut totals, &mut last, BTreeMap::from([(1, 100)]), true);
        assert_eq!(totals[&1], 100);
    }

    #[test]
    fn unseeded_first_observation_counts_from_zero() {
        let (mut totals, mut last) = (BTreeMap::new(), BTreeMap::new());
        accumulate_tunnel_usage(&mut totals, &mut last, BTreeMap::from([(1, 500)]), false);
        assert_eq!(totals[&1], 500);
        accumulate_tunnel_usage(&mut totals, &mut last, BTreeMap::from([(1, 900)]), false);
        assert_eq!(totals[&1], 900);
    }
}
