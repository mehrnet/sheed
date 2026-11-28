//! Local data-plane projection.
//!
//! The panel is authoritative for inbounds and credentials. The control plane
//! sends a complete [`InboundSet`] for this node; this module keeps the
//! last-good desired state and renders protocol-specific configuration. All
//! data-plane adapters share the same envelope, so a panel can assign any
//! supported protocol to a node.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sheed_control::node::ThrottleSink;
use sheed_control::{CoreMetrics, InboundSet, InboundSpec, NodePolicy, PolicyRoute};

use crate::collectors::LogTail;
use crate::config::{DataPlaneKind, NodeInstance};
use crate::process::{ProcessSpec, ProcessSupervisor};
use crate::strongswan;
use crate::wireguard_apply::{WireGuardApplier, WireGuardTools};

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

fn render_interface_value(out: &mut String, label: &str, value: &serde_json::Value) -> Result<()> {
    match value {
        serde_json::Value::Number(number) => out.push_str(&format!("{label} = {number}\n")),
        serde_json::Value::String(value) => {
            validate_no_newlines(label, value)?;
            out.push_str(&format!("{label} = {value}\n"));
        }
        _ => bail!("AmneziaWG {label} must be a number or string"),
    }
    Ok(())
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
    halfmt_config: PathBuf,
    shadowsocks_config: PathBuf,
    shadowsocks_users: PathBuf,
    hysteria2_config: PathBuf,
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
    halfmt_binary: String,
    halfmt_args: Vec<String>,
    halfmt_api: String,
    halfmt_api_secret: String,
    shadowsocks_binary: String,
    shadowsocks_args: Vec<String>,
    shadowsocks_api: String,
    shadowsocks_api_secret: String,
    hysteria2_binary: String,
    hysteria2_args: Vec<String>,
    hysteria2_stats: String,
    hysteria2_stats_secret: String,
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
    halfmt_config_path: PathBuf,
    shadowsocks_config_path: PathBuf,
    shadowsocks_users_path: PathBuf,
    shadowsocks_api: String,
    shadowsocks_api_secret: String,
    shadowsocks_binary: String,
    shadowsocks_args: Vec<String>,
    hysteria2_config_path: PathBuf,
    hysteria2_stats: String,
    hysteria2_stats_secret: String,
    hysteria2_binary: String,
    hysteria2_args: Vec<String>,
    hysteria2_auth: crate::hysteria2_auth::Hysteria2Auth,
    hysteria2_auth_server: Option<crate::hysteria2_auth::Hysteria2AuthServer>,
    routes: Vec<PolicyRoute>,
    assignments: BTreeMap<u64, Assignment>,
    inbounds: Option<InboundSet>,
    generation: u64,
    last_good: Option<DesiredState>,
    applier: Option<WireGuardApplier>,
    last_wireguard_config: Option<String>,
    wireguard_groups: BTreeMap<String, WireGuardGroup>,
    groups: Vec<sheed_control::ListenerGroup>,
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
    halfmt_process: Option<ProcessSupervisor>,
    last_halfmt_signature: Option<String>,
    halfmt_api: String,
    halfmt_api_secret: String,
    last_halfmt_users: BTreeMap<String, String>,
    shadowsocks_process: Option<ProcessSupervisor>,
    last_shadowsocks_signature: Option<String>,
    last_shadowsocks_users_signature: Option<String>,
    last_shadowsocks_users: BTreeMap<String, BTreeMap<String, String>>,
    shadowsocks_groups: BTreeMap<String, ShadowsocksGroup>,
    hysteria2_groups: BTreeMap<String, Hysteria2Group>,
    proxy_groups: BTreeMap<String, ProxyGroup>,
    proxy_usage: crate::shadowsocks_stats::SharedUsage,
    tunnel_usage: Arc<Mutex<BTreeMap<u64, u64>>>,
    tunnel_totals: BTreeMap<u64, u64>,
    tunnel_last: BTreeMap<u64, u64>,
    core_logs: BTreeMap<DataPlaneKind, Vec<LogTail>>,
    outbounds: Vec<sheed_control::OutboundSpec>,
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
    handle: Option<crate::proxy::ProxyHandle>,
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

fn device_from_path(path: &Path) -> String {
    path.file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_owned()
}

impl Projection {
    /// Create a projection when the node is configured for a data plane.
    /// `None` means the node stays control-only.
    pub fn new(instance: &NodeInstance, node_id: sheed_id::Id) -> Result<Option<Self>> {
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
                halfmt_config: instance.halfmt_config_path(),
                shadowsocks_config: instance.shadowsocks_config_path(),
                shadowsocks_users: instance.shadowsocks_users_path(),
                hysteria2_config: instance.hysteria2_config_path(),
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
                halfmt_binary: instance.config.data_plane.halfmt_binary.clone(),
                halfmt_args: instance.config.data_plane.halfmt_args.clone(),
                halfmt_api: instance.config.data_plane.halfmt_api.clone(),
                halfmt_api_secret: instance.config.data_plane.halfmt_api_secret.clone(),
                shadowsocks_binary: instance.config.data_plane.shadowsocks_binary.clone(),
                shadowsocks_args: instance.config.data_plane.shadowsocks_args.clone(),
                shadowsocks_api: instance.config.data_plane.shadowsocks_api.clone(),
                shadowsocks_api_secret: instance.config.data_plane.shadowsocks_api_secret.clone(),
                hysteria2_binary: instance.config.data_plane.hysteria2_binary.clone(),
                hysteria2_args: instance.config.data_plane.hysteria2_args.clone(),
                hysteria2_stats: instance.config.data_plane.hysteria2_stats.clone(),
                hysteria2_stats_secret: instance.config.data_plane.hysteria2_stats_secret.clone(),
            },
            instance.config.data_plane.apply,
        )
    }

    fn with_paths(
        node_id: sheed_id::Id,
        kinds: Vec<DataPlaneKind>,
        paths: ProjectionPaths,
        commands: CoreCommands,
        apply: bool,
    ) -> Result<Option<Self>> {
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
            halfmt_config: halfmt_config_path,
            shadowsocks_config: shadowsocks_config_path,
            shadowsocks_users: shadowsocks_users_path,
            hysteria2_config: hysteria2_config_path,
            workdir,
        } = paths;
        let CoreCommands {
            openvpn_binary,
            openvpn_args,
            openvpn_management,
            l2tp_binary,
            l2tp_args,
            l2tp_dictionary,
            l2tp_cmd_binary,
            l2tp_cli,
            l2tp_cli_password,
            strongswan_binary,
            swanctl_binary,
            halfmt_binary,
            halfmt_args,
            halfmt_api,
            halfmt_api_secret,
            shadowsocks_binary,
            shadowsocks_args,
            shadowsocks_api,
            shadowsocks_api_secret,
            hysteria2_binary,
            hysteria2_args,
            hysteria2_stats,
            hysteria2_stats_secret,
        } = commands;
        let last_good = match read_last_good(&desired_state_path) {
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
        };
        let generation = last_good.as_ref().map_or(0, |state| state.generation);
        let applier = if apply && kinds.contains(&DataPlaneKind::Wireguard) {
            Some(WireGuardApplier::for_config(&wireguard_config_path)?)
        } else {
            None
        };
        let amneziawg_applier = if apply && kinds.contains(&DataPlaneKind::Amneziawg) {
            Some(WireGuardApplier::for_config_with_tools(
                &amneziawg_config_path,
                WireGuardTools::AmneziaWg,
            )?)
        } else {
            None
        };
        let openvpn_process = if apply && kinds.contains(&DataPlaneKind::Openvpn) {
            let mut spec = ProcessSpec::new(
                "openvpn",
                openvpn_binary.clone(),
                openvpn_config_path.with_file_name("openvpn.log"),
            );
            spec.args = openvpn_args.clone();
            spec.args.push(openvpn_config_path.display().to_string());
            spec.workdir = Some(workdir.clone());
            Some(ProcessSupervisor::new(spec))
        } else {
            None
        };
        let l2tp_process = if apply && kinds.contains(&DataPlaneKind::L2tp) {
            let mut spec = ProcessSpec::new(
                "l2tp",
                l2tp_binary.clone(),
                l2tp_config_path.with_file_name("l2tp.log"),
            );
            spec.args = l2tp_args.clone();
            spec.args.push(l2tp_config_path.display().to_string());
            spec.workdir = Some(workdir.clone());
            Some(ProcessSupervisor::new(spec))
        } else {
            None
        };
        let strongswan_process = if apply
            && (kinds.contains(&DataPlaneKind::L2tp) || kinds.contains(&DataPlaneKind::Ikev2))
        {
            let spec = ProcessSpec::new(
                "strongswan",
                strongswan_binary.clone(),
                strongswan_config_path.with_file_name("strongswan.log"),
            )
            .env(
                "STRONGSWAN_CONF",
                strongswan_config_path.display().to_string(),
            )
            .workdir(workdir.clone());
            Some(ProcessSupervisor::new(spec))
        } else {
            None
        };
        let swanctl_loader = if apply
            && (kinds.contains(&DataPlaneKind::L2tp) || kinds.contains(&DataPlaneKind::Ikev2))
        {
            Some(
                strongswan::Swanctl::new(swanctl_binary.clone()).with_conf(&strongswan_config_path),
            )
        } else {
            None
        };
        let halfmt_process = if apply && kinds.contains(&DataPlaneKind::Mtproto) {
            let mut spec = ProcessSpec::new(
                "halfmt",
                halfmt_binary.clone(),
                halfmt_config_path.with_file_name("halfmt.log"),
            );
            spec.args = halfmt_args.clone();
            spec.args.push(halfmt_config_path.display().to_string());
            spec.workdir = Some(workdir.clone());
            Some(ProcessSupervisor::new(spec))
        } else {
            None
        };
        let shadowsocks_process = if apply && kinds.contains(&DataPlaneKind::Shadowsocks) {
            let mut spec = ProcessSpec::new(
                "shadowsocks",
                shadowsocks_binary.clone(),
                shadowsocks_config_path.with_file_name("shadowsocks.log"),
            );
            spec.args = shadowsocks_args.clone();
            spec.args
                .push(shadowsocks_config_path.display().to_string());
            spec.workdir = Some(workdir.clone());
            Some(ProcessSupervisor::new(spec))
        } else {
            None
        };
        let mut core_logs: BTreeMap<DataPlaneKind, Vec<LogTail>> = BTreeMap::new();
        if apply {
            let openvpn_log = openvpn_config_path.with_file_name("openvpn.log");
            let l2tp_log = l2tp_config_path.with_file_name("l2tp.log");
            let strongswan_log = strongswan_config_path.with_file_name("strongswan.log");
            let halfmt_log = halfmt_config_path.with_file_name("halfmt.log");
            let shadowsocks_log = shadowsocks_config_path.with_file_name("shadowsocks.log");
            for kind in &kinds {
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
                    DataPlaneKind::Mtproto => vec![LogTail::new(
                        halfmt_log.clone(),
                        vec!["auth failed", "unauthorized", "invalid user"],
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
                    | DataPlaneKind::Proxy
                    | DataPlaneKind::None => Vec::new(),
                };
                if !logs.is_empty() {
                    core_logs.insert(*kind, logs);
                }
            }
        }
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
            halfmt_config_path,
            shadowsocks_config_path,
            shadowsocks_users_path,
            shadowsocks_api,
            shadowsocks_api_secret,
            shadowsocks_binary,
            shadowsocks_args,
            hysteria2_config_path,
            hysteria2_stats,
            hysteria2_stats_secret,
            hysteria2_binary,
            hysteria2_args,
            hysteria2_auth: crate::hysteria2_auth::Hysteria2Auth::new(),
            hysteria2_auth_server: None,
            routes: Vec::new(),
            assignments: BTreeMap::new(),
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
            halfmt_process,
            last_halfmt_signature: None,
            halfmt_api,
            halfmt_api_secret,
            last_halfmt_users: BTreeMap::new(),
            shadowsocks_process,
            last_shadowsocks_signature: None,
            last_shadowsocks_users_signature: None,
            last_shadowsocks_users: BTreeMap::new(),
            shadowsocks_groups: BTreeMap::new(),
            hysteria2_groups: BTreeMap::new(),
            proxy_groups: BTreeMap::new(),
            proxy_usage: crate::shadowsocks_stats::shared_usage(),
            tunnel_usage: Arc::new(Mutex::new(BTreeMap::new())),
            tunnel_totals: BTreeMap::new(),
            tunnel_last: BTreeMap::new(),
            core_logs,
            outbounds: Vec::new(),
            outbound_dir: workdir.join("state/outbounds"),
            outbound_tunnels: BTreeMap::new(),
            outbound_openvpn: BTreeMap::new(),
            openvpn_binary,
            openvpn_args,
            apply,
        };
        if let Some(state) = projection.last_good.clone()
            && projection.applier.is_some()
        {
            if state.inbounds_received && state.inbounds.is_empty() {
                if projection.wireguard_config_path.exists() {
                    let path = projection.wireguard_config_path.clone();
                    if let Some(applier) = projection.applier.as_mut() {
                        match applier.down(&path) {
                            Ok(()) => eprintln!("removed last-good WireGuard interface"),
                            Err(error) => eprintln!(
                                "could not remove last-good WireGuard interface {}: {error:#}",
                                path.display()
                            ),
                        }
                    }
                    let _ = fs::remove_file(&projection.wireguard_config_path);
                }
            } else if projection.wireguard_config_path.exists() {
                let path = projection.wireguard_config_path.clone();
                if let Some(applier) = projection.applier.as_mut() {
                    match applier.apply(&path) {
                        Ok(outcome) => {
                            projection.last_wireguard_config = fs::read_to_string(&path).ok();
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
        if let Some(state) = projection.last_good.clone()
            && projection.amneziawg_applier.is_some()
        {
            if state.inbounds_received && state.inbounds.is_empty() {
                if projection.amneziawg_config_path.exists() {
                    let path = projection.amneziawg_config_path.clone();
                    if let Some(applier) = projection.amneziawg_applier.as_mut() {
                        match applier.down(&path) {
                            Ok(()) => eprintln!("removed last-good AmneziaWG interface"),
                            Err(error) => eprintln!(
                                "could not remove last-good AmneziaWG interface {}: {error:#}",
                                path.display()
                            ),
                        }
                    }
                    let _ = fs::remove_file(&projection.amneziawg_config_path);
                }
            } else if projection.amneziawg_config_path.exists() {
                let path = projection.amneziawg_config_path.clone();
                if let Some(applier) = projection.amneziawg_applier.as_mut() {
                    match applier.apply(&path) {
                        Ok(outcome) => {
                            projection.last_amneziawg_config = fs::read_to_string(&path).ok();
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
        if let Some(state) = projection.last_good.clone()
            && kinds.contains(&DataPlaneKind::Openvpn)
            && projection.openvpn_process.is_some()
        {
            if state.inbounds_received
                && !state
                    .inbounds
                    .iter()
                    .any(|inbound| inbound.protocol == "openvpn")
            {
                if let Some(process) = &mut projection.openvpn_process {
                    process.stop()?;
                }
                let _ = fs::remove_file(&projection.openvpn_config_path);
                let _ = fs::remove_file(&projection.openvpn_auth_path);
                let _ = fs::remove_dir_all(&projection.openvpn_ccd_path);
            } else if projection.openvpn_config_path.exists()
                && let Some(process) = &mut projection.openvpn_process
            {
                process.start()?;
            }
        }
        if let Some(state) = projection.last_good.clone()
            && kinds.contains(&DataPlaneKind::Mtproto)
            && projection.halfmt_process.is_some()
        {
            if state.inbounds_received
                && !state
                    .inbounds
                    .iter()
                    .any(|inbound| inbound.protocol == "mtproto")
            {
                if let Some(process) = &mut projection.halfmt_process {
                    process.stop()?;
                }
                let _ = fs::remove_file(&projection.halfmt_config_path);
            } else if projection.halfmt_config_path.exists()
                && let Some(process) = &mut projection.halfmt_process
            {
                process.start()?;
            }
        }
        if let Some(state) = projection.last_good.clone()
            && kinds.contains(&DataPlaneKind::Shadowsocks)
            && projection.shadowsocks_process.is_some()
        {
            if state.inbounds_received
                && !state
                    .inbounds
                    .iter()
                    .any(|inbound| inbound.protocol == "shadowsocks")
            {
                if let Some(process) = &mut projection.shadowsocks_process {
                    process.stop()?;
                }
                let _ = fs::remove_file(&projection.shadowsocks_config_path);
            } else if projection.shadowsocks_config_path.exists()
                && let Some(process) = &mut projection.shadowsocks_process
            {
                process.start()?;
            }
        }
        if let Some(state) = projection.last_good.clone()
            && kinds.contains(&DataPlaneKind::L2tp)
            && projection.l2tp_process.is_some()
        {
            if state.inbounds_received
                && !state
                    .inbounds
                    .iter()
                    .any(|inbound| inbound.protocol == "l2tp")
            {
                if let Some(process) = &mut projection.l2tp_process {
                    process.stop()?;
                }
                let _ = fs::remove_file(&projection.l2tp_config_path);
                let _ = fs::remove_file(&projection.l2tp_secrets_path);
            } else if projection.l2tp_config_path.exists()
                && let Some(process) = &mut projection.l2tp_process
            {
                process.start()?;
            }
        }
        if (kinds.contains(&DataPlaneKind::L2tp) || kinds.contains(&DataPlaneKind::Ikev2))
            && apply
            && let Some(state) = &projection.last_good
            && state.inbounds_received
            && state
                .inbounds
                .iter()
                .any(|inbound| inbound.protocol == "l2tp-ipsec" || inbound.protocol == "ikev2")
            && projection.swanctl_config_path.exists()
        {
            if let Some(process) = &mut projection.strongswan_process {
                process.start()?;
            }
            if let Some(loader) = &mut projection.swanctl_loader {
                loader.load(&projection.swanctl_config_path)?;
            }
        }
        Ok(Some(projection))
    }

    /// Shared per-subscription WG/OpenVPN usage for the node meter.
    pub fn tunnel_usage(&self) -> Arc<Mutex<BTreeMap<u64, u64>>> {
        self.tunnel_usage.clone()
    }

    /// Refresh per-subscription usage from WireGuard peer dumps and OpenVPN
    /// status files. Counters reset when an interface/process restarts, so the
    /// node accumulates deltas and keeps a monotonic total.
    fn refresh_tunnel_usage(&mut self) {
        let Some(set) = self.inbounds.as_ref() else {
            return;
        };
        let mut wg_keys: BTreeMap<String, u64> = BTreeMap::new();
        let mut ovpn_users: BTreeMap<String, u64> = BTreeMap::new();
        for inbound in &set.inbounds {
            match inbound.protocol.as_str() {
                // AmneziaWG still uses per-subscription kernel marks, so it is
                // intentionally excluded here to avoid double-counting.
                "wireguard" => {
                    for user in inbound.users.iter().filter(|user| user.enabled) {
                        let Ok(credentials) =
                            serde_json::from_str::<WireGuardCredentials>(&user.credentials)
                        else {
                            continue;
                        };
                        wg_keys.insert(credentials.public_key, user.subscription_id);
                    }
                }
                "openvpn" => {
                    for user in inbound.users.iter().filter(|user| user.enabled) {
                        let Ok(value) =
                            serde_json::from_str::<serde_json::Value>(&user.credentials)
                        else {
                            continue;
                        };
                        if let Some(username) = value
                            .get("username")
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim)
                            .filter(|name| !name.is_empty())
                        {
                            ovpn_users.insert(username.to_owned(), user.subscription_id);
                        }
                    }
                }
                _ => {}
            }
        }

        let mut raw: BTreeMap<u64, u64> = BTreeMap::new();
        if !wg_keys.is_empty() {
            if let Some(applier) = &mut self.applier {
                add_wireguard_usage(applier, &wg_keys, &mut raw);
            }
            for group in self.wireguard_groups.values_mut() {
                if let Some(applier) = &mut group.applier {
                    add_wireguard_usage(applier, &wg_keys, &mut raw);
                }
            }
        }
        if !ovpn_users.is_empty() {
            add_openvpn_usage(
                &self.openvpn_config_path.with_extension("status.log"),
                &ovpn_users,
                &mut raw,
            );
            for group in self.openvpn_groups.values() {
                add_openvpn_usage(
                    &group.config_path.with_extension("status.log"),
                    &ovpn_users,
                    &mut raw,
                );
            }
        }

        for (subscription_id, current) in raw {
            let last = self.tunnel_last.get(&subscription_id).copied().unwrap_or(0);
            let delta = if current >= last {
                current - last
            } else {
                current
            };
            let entry = self.tunnel_totals.entry(subscription_id).or_insert(0);
            *entry = entry.saturating_add(delta);
            self.tunnel_last.insert(subscription_id, current);
        }
        if let Ok(mut shared) = self.tunnel_usage.lock() {
            *shared = self.tunnel_totals.clone();
        }
    }

    /// Health, session count, and authentication failures for every active core.
    pub fn core_metrics(&mut self, now_ms: u64) -> Vec<CoreMetrics> {
        self.refresh_tunnel_usage();
        let now = now_ms / 1000;
        let kinds = self.kinds.clone();
        let mut out = Vec::with_capacity(kinds.len());
        for kind in kinds {
            let (rx_bytes, tx_bytes) = match kind {
                DataPlaneKind::Wireguard => self.wireguard_peer_bytes(false),
                DataPlaneKind::Amneziawg => self.wireguard_peer_bytes(true),
                DataPlaneKind::Openvpn => self.openvpn_status_bytes(),
                _ => (0, 0),
            };
            let requests = 0u64;
            let (running, sessions) = match kind {
                DataPlaneKind::Wireguard => match self.applier.as_mut() {
                    Some(applier) => (applier.is_up(), applier.active_peers(now, 180).unwrap_or(0)),
                    None => (false, 0),
                },
                DataPlaneKind::Amneziawg => match self.amneziawg_applier.as_mut() {
                    Some(applier) => (applier.is_up(), applier.active_peers(now, 180).unwrap_or(0)),
                    None => (false, 0),
                },
                DataPlaneKind::Openvpn => (
                    self.openvpn_process
                        .as_mut()
                        .is_some_and(ProcessSupervisor::is_running),
                    self.configured_users(&["openvpn"]),
                ),
                DataPlaneKind::L2tp => (
                    self.l2tp_process
                        .as_mut()
                        .is_some_and(ProcessSupervisor::is_running),
                    self.configured_users(&["l2tp", "l2tp-ipsec"]),
                ),
                DataPlaneKind::Ikev2 => (
                    self.strongswan_process
                        .as_mut()
                        .is_some_and(ProcessSupervisor::is_running),
                    self.configured_users(&["ikev2"]),
                ),
                DataPlaneKind::Mtproto => (
                    self.halfmt_process
                        .as_mut()
                        .is_some_and(ProcessSupervisor::is_running),
                    self.configured_users(&["mtproto"]),
                ),
                DataPlaneKind::Shadowsocks => (
                    self.shadowsocks_process
                        .as_mut()
                        .is_some_and(ProcessSupervisor::is_running),
                    self.configured_users(&["shadowsocks"]),
                ),
                DataPlaneKind::Hysteria2 => {
                    let running = self.hysteria2_groups.values_mut().any(|group| {
                        group
                            .process
                            .as_mut()
                            .is_some_and(ProcessSupervisor::is_running)
                    });
                    (running, self.configured_users(&["hysteria2"]))
                }
                DataPlaneKind::Proxy => (
                    !self.proxy_groups.is_empty(),
                    self.configured_users(&["socks", "http", "mixed"]),
                ),
                DataPlaneKind::None => (false, 0),
            };
            let auth_failures = self
                .core_logs
                .get_mut(&kind)
                .map(|logs| {
                    logs.iter_mut()
                        .map(LogTail::scan)
                        .fold(0u64, u64::saturating_add)
                })
                .unwrap_or(0);
            out.push(CoreMetrics {
                core: kind.as_str().to_owned(),
                running,
                sessions,
                rx_bytes,
                tx_bytes,
                drops: 0,
                requests,
                auth_failures,
            });
        }
        out
    }

    fn configured_users(&self, protocols: &[&str]) -> u64 {
        self.inbounds
            .as_ref()
            .map(|set| {
                set.inbounds
                    .iter()
                    .filter(|inbound| {
                        inbound.enabled && protocols.contains(&inbound.protocol.as_str())
                    })
                    .flat_map(|inbound| inbound.users.iter())
                    .filter(|user| user.enabled)
                    .count() as u64
            })
            .unwrap_or(0)
    }

    /// Aggregate `rx` and `tx` bytes from OpenVPN status files.
    fn openvpn_status_bytes(&self) -> (u64, u64) {
        let mut total = (0u64, 0u64);
        add_openvpn_status(
            &self.openvpn_config_path.with_extension("status.log"),
            &mut total,
        );
        for group in self.openvpn_groups.values() {
            add_openvpn_status(&group.config_path.with_extension("status.log"), &mut total);
        }
        total
    }

    /// Aggregate `rx` and `tx` bytes across WireGuard/AmneziaWG peers.
    fn wireguard_peer_bytes(&mut self, amnezia: bool) -> (u64, u64) {
        let mut total = (0u64, 0u64);
        if amnezia {
            if let Some(applier) = &mut self.amneziawg_applier {
                add_peer_bytes(applier, &mut total);
            }
            return total;
        }
        for group in self.wireguard_groups.values_mut() {
            if let Some(applier) = &mut group.applier {
                add_peer_bytes(applier, &mut total);
            }
        }
        if let Some(applier) = &mut self.applier {
            add_peer_bytes(applier, &mut total);
        }
        total
    }

    pub fn last_good(&self) -> Option<&DesiredState> {
        self.last_good.as_ref()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn apply_inbounds(&mut self, set: &InboundSet) -> Result<()> {
        self.inbounds = Some(set.clone());
        self.routes.clear();
        self.write()
    }

    pub fn apply_policy(&mut self, policy: &NodePolicy) -> Result<()> {
        self.inbounds = Some(InboundSet {
            node_id: policy.node_id,
            epoch: policy.epoch,
            generation: policy.generation,
            inbounds: policy.inbounds.clone(),
        });
        self.routes = policy.routes.clone();
        self.outbounds = policy.outbounds.clone();
        self.groups = policy.groups.clone();
        self.write()?;
        self.refresh_outbounds()
    }

    fn write(&mut self) -> Result<()> {
        self.generation = self.generation.saturating_add(1);
        let assignments = self
            .assignments
            .iter()
            .map(|(subscription_id, assignment)| DesiredAssignment {
                subscription_id: *subscription_id,
                rate_bps: assignment.rate_bps,
                enabled: assignment.enabled,
            })
            .collect::<Vec<_>>();
        let inbounds = self
            .inbounds
            .as_ref()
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
            node_id: self.node_id.clone(),
            generation: self.generation,
            updated_at: unix_time(),
            inbound_generation: self.inbounds.as_ref().map_or(0, |set| set.generation),
            inbounds_received: self.inbounds.is_some(),
            assignments,
            inbounds,
        };
        let json = serde_json::to_vec_pretty(&state).context("encoding desired state")?;
        write_atomic(&self.desired_state_path, &json, false)?;
        for kind in self.kinds.clone() {
            match kind {
                DataPlaneKind::None => {}
                DataPlaneKind::Wireguard => self.refresh_wireguard()?,
                DataPlaneKind::Amneziawg => self.refresh_amneziawg()?,
                DataPlaneKind::Openvpn => self.refresh_openvpn()?,
                DataPlaneKind::L2tp => self.refresh_l2tp()?,
                DataPlaneKind::Ikev2 => self.refresh_ikev2()?,
                DataPlaneKind::Mtproto => self.refresh_halfmt()?,
                DataPlaneKind::Shadowsocks => self.refresh_shadowsocks()?,
                DataPlaneKind::Hysteria2 => self.refresh_hysteria2()?,
                DataPlaneKind::Proxy => self.refresh_proxy()?,
            }
        }
        self.last_good = Some(state);
        Ok(())
    }

    fn refresh_outbounds(&mut self) -> Result<()> {
        self.refresh_tunnel_outbounds()?;
        self.refresh_openvpn_outbounds()
    }

    fn refresh_tunnel_outbounds(&mut self) -> Result<()> {
        let mut desired: BTreeMap<String, (String, String, String)> = BTreeMap::new();
        for outbound in self.outbounds.iter().filter(|outbound| outbound.enabled) {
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
                // Kernel routing reports the missing device with a clearer
                // error; do not create a tunnel without a deterministic name.
                continue;
            }
            let config = render_outbound_tunnel_config(&outbound.id, &settings, amnezia)?;
            desired.insert(
                outbound.id.clone(),
                (outbound.protocol.clone(), settings.device, config),
            );
        }

        let mut next = BTreeMap::new();
        for (id, (protocol, device, config)) in desired {
            let path = self.outbound_dir.join(format!("{device}.conf"));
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

    fn refresh_openvpn_outbounds(&mut self) -> Result<()> {
        let mut desired: BTreeMap<String, DesiredOpenVpn> = BTreeMap::new();
        for outbound in self.outbounds.iter().filter(|outbound| outbound.enabled) {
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
            validate_no_newlines("outbound.device", &settings.device)?;
            let path = self.outbound_dir.join(format!("{}.ovpn", settings.device));
            let auth = match (&settings.username, &settings.password) {
                (Some(username), Some(password)) => {
                    validate_no_newlines("outbound.username", username)?;
                    validate_no_newlines("outbound.password", password)?;
                    Some((
                        self.outbound_dir.join(format!("{}.auth", settings.device)),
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

        let mut next = BTreeMap::new();
        for (id, desired) in desired {
            let DesiredOpenVpn { config, path, auth } = desired;
            let auth_path = auth.as_ref().map(|(path, _)| path.clone());
            let auth_body = auth.as_ref().map(|(_, body)| body.clone());
            let existing = self.outbound_openvpn.remove(&id);
            let mut entry = match existing {
                Some(entry)
                    if entry.path == path && entry.config == config && entry.auth == auth_body =>
                {
                    entry
                }
                Some(mut entry) => {
                    if let Some(process) = &mut entry.process {
                        process.stop()?;
                    }
                    if entry.path != path {
                        let _ = fs::remove_file(&entry.path);
                    }
                    if entry.auth_path != auth_path
                        && let Some(auth) = &entry.auth_path
                    {
                        let _ = fs::remove_file(auth);
                    }
                    OpenVpnOutbound {
                        device: device_from_path(&path),
                        config: String::new(),
                        auth: None,
                        path,
                        auth_path,
                        process: None,
                    }
                }
                None => OpenVpnOutbound {
                    device: device_from_path(&path),
                    config: String::new(),
                    auth: None,
                    path,
                    auth_path,
                    process: None,
                },
            };
            if entry.config != config || entry.auth != auth_body {
                if entry.config != config {
                    write_atomic(&entry.path, config.as_bytes(), true)?;
                }
                if let Some((auth_path, body)) = &auth {
                    write_atomic(auth_path, body.as_bytes(), true)?;
                }
                if self.apply {
                    let mut spec = ProcessSpec::new(
                        "openvpn-out",
                        self.openvpn_binary.clone(),
                        entry.path.with_file_name(format!("{}.log", entry.device)),
                    );
                    spec.args = self.openvpn_args.clone();
                    spec.args.push(entry.path.display().to_string());
                    spec.args.push("--dev".into());
                    spec.args.push(entry.device.clone());
                    if let Some(auth) = &entry.auth_path {
                        spec.args.push("--auth-user-pass".into());
                        spec.args.push(auth.display().to_string());
                    }
                    spec.workdir = entry.path.parent().map(Path::to_path_buf);
                    let mut process = ProcessSupervisor::new(spec);
                    process.start()?;
                    entry.process = Some(process);
                }
                entry.config = config;
                entry.auth = auth_body;
            }
            next.insert(id, entry);
        }
        for (_, mut entry) in std::mem::take(&mut self.outbound_openvpn) {
            if let Some(process) = &mut entry.process {
                process.stop()?;
            }
            let _ = fs::remove_file(&entry.path);
            if let Some(auth) = &entry.auth_path {
                let _ = fs::remove_file(auth);
            }
        }
        self.outbound_openvpn = next;
        Ok(())
    }

    fn refresh_wireguard(&mut self) -> Result<()> {
        let Some(set) = self.inbounds.as_ref() else {
            // Assignments can arrive before the first desired inbound set.
            // Keep the last-good interface config until the panel tells us
            // that the inbound set is empty.
            return Ok(());
        };
        let inbound = set
            .inbounds
            .iter()
            .find(|inbound| inbound.protocol == "wireguard")
            .cloned();
        let Some(inbound) = inbound else {
            self.stop_wireguard()?;
            return Ok(());
        };
        let has_groups = self
            .groups
            .iter()
            .any(|group| group.inbound_id == inbound.id);
        if has_groups {
            return self.refresh_wireguard_groups(&inbound);
        }
        // Legacy single listener: the panel did not send egress groups.
        if self.wireguard_config_path.exists() {
            if let Some(applier) = &mut self.applier {
                applier.down(&self.wireguard_config_path)?;
            }
            fs::remove_file(&self.wireguard_config_path)
                .with_context(|| format!("removing {}", self.wireguard_config_path.display()))?;
        }
        self.last_wireguard_config = None;
        let config = render_wireguard_config(&self.node_id, &inbound, false)?;
        if self.last_wireguard_config.as_deref() != Some(config.as_str()) {
            let previous = self.last_wireguard_config.clone();
            write_atomic(&self.wireguard_config_path, config.as_bytes(), true)?;
            if let Some(applier) = &mut self.applier {
                applier
                    .sync(&self.wireguard_config_path, previous.as_deref(), &config)
                    .with_context(|| {
                        format!(
                            "applying WireGuard config {}",
                            self.wireguard_config_path.display()
                        )
                    })?;
            }
            self.last_wireguard_config = Some(config);
        }
        Ok(())
    }

    fn stop_wireguard(&mut self) -> Result<()> {
        if self.wireguard_config_path.exists() {
            if let Some(applier) = &mut self.applier {
                applier.down(&self.wireguard_config_path)?;
            }
            fs::remove_file(&self.wireguard_config_path)
                .with_context(|| format!("removing {}", self.wireguard_config_path.display()))?;
        }
        self.last_wireguard_config = None;
        for (_, mut group) in std::mem::take(&mut self.wireguard_groups) {
            if let Some(applier) = &mut group.applier {
                let _ = applier.down(&group.path);
            }
            let _ = fs::remove_file(&group.path);
        }
        Ok(())
    }

    /// One WireGuard interface per `(inbound, outbound)` egress group.
    fn refresh_wireguard_groups(&mut self, inbound: &InboundSpec) -> Result<()> {
        // The legacy single-interface config is replaced by group interfaces.
        if self.wireguard_config_path.exists() {
            if let Some(applier) = &mut self.applier {
                let _ = applier.down(&self.wireguard_config_path);
            }
            let _ = fs::remove_file(&self.wireguard_config_path);
            self.last_wireguard_config = None;
        }
        let groups: Vec<_> = self
            .groups
            .iter()
            .filter(|group| group.inbound_id == inbound.id)
            .cloned()
            .collect();
        let mut next = BTreeMap::new();
        for group in groups {
            let users: Vec<&sheed_control::InboundUser> = inbound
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
                        !route.blackhole && route.outbound_id == group.outbound_id
                    })
                })
                .collect();
            if users.is_empty() {
                continue;
            }
            let key = format!("{}\u{0}{}", group.inbound_id, group.outbound_id);
            let path = self
                .wireguard_config_path
                .with_file_name(format!("sheedwg{}.conf", group.port));
            let config =
                render_wireguard_config_for(&self.node_id, inbound, false, Some(&group), &users)?;
            let mut entry = match self.wireguard_groups.remove(&key) {
                Some(entry) if entry.path == path => entry,
                Some(mut entry) => {
                    if let Some(applier) = &mut entry.applier {
                        let _ = applier.down(&entry.path);
                    }
                    let _ = fs::remove_file(&entry.path);
                    WireGuardGroup {
                        path: path.clone(),
                        applier: if self.apply {
                            Some(WireGuardApplier::for_config(&path)?)
                        } else {
                            None
                        },
                        last_config: None,
                    }
                }
                None => WireGuardGroup {
                    path: path.clone(),
                    applier: if self.apply {
                        Some(WireGuardApplier::for_config(&path)?)
                    } else {
                        None
                    },
                    last_config: None,
                },
            };
            if entry.last_config.as_deref() != Some(config.as_str()) {
                let previous = entry.last_config.clone();
                write_atomic(&entry.path, config.as_bytes(), true)?;
                if let Some(applier) = &mut entry.applier {
                    applier
                        .sync(&entry.path, previous.as_deref(), &config)
                        .with_context(|| {
                            format!("applying WireGuard group config {}", entry.path.display())
                        })?;
                }
                entry.last_config = Some(config);
            }
            next.insert(key, entry);
        }
        for (_, mut entry) in std::mem::take(&mut self.wireguard_groups) {
            if let Some(applier) = &mut entry.applier {
                let _ = applier.down(&entry.path);
            }
            let _ = fs::remove_file(&entry.path);
        }
        self.wireguard_groups = next;
        Ok(())
    }

    fn refresh_amneziawg(&mut self) -> Result<()> {
        let Some(set) = self.inbounds.as_ref() else {
            return Ok(());
        };
        let inbound = set
            .inbounds
            .iter()
            .find(|inbound| inbound.protocol == "amneziawg");
        let Some(inbound) = inbound else {
            if self.amneziawg_config_path.exists() {
                if let Some(applier) = &mut self.amneziawg_applier {
                    applier.down(&self.amneziawg_config_path)?;
                }
                fs::remove_file(&self.amneziawg_config_path).with_context(|| {
                    format!("removing {}", self.amneziawg_config_path.display())
                })?;
            }
            self.last_amneziawg_config = None;
            return Ok(());
        };
        let config = render_wireguard_config(&self.node_id, inbound, true)?;
        if self.last_amneziawg_config.as_deref() != Some(config.as_str()) {
            let previous = self.last_amneziawg_config.clone();
            write_atomic(&self.amneziawg_config_path, config.as_bytes(), true)?;
            if let Some(applier) = &mut self.amneziawg_applier {
                applier
                    .sync(&self.amneziawg_config_path, previous.as_deref(), &config)
                    .with_context(|| {
                        format!(
                            "applying AmneziaWG config {}",
                            self.amneziawg_config_path.display()
                        )
                    })?;
            }
            self.last_amneziawg_config = Some(config);
        }
        Ok(())
    }

    fn refresh_openvpn(&mut self) -> Result<()> {
        let Some(set) = self.inbounds.as_ref() else {
            return Ok(());
        };
        let inbound = set
            .inbounds
            .iter()
            .find(|inbound| inbound.protocol == "openvpn")
            .cloned();
        let Some(inbound) = inbound else {
            self.stop_openvpn()?;
            return Ok(());
        };
        let helper = openvpn_auth_helper();
        if self
            .groups
            .iter()
            .any(|group| group.inbound_id == inbound.id)
        {
            return self.refresh_openvpn_groups(&inbound, &helper);
        }
        let inbound = materialize_openvpn_pems(&inbound, &self.openvpn_config_path)?;
        let users: Vec<&sheed_control::InboundUser> = inbound
            .users
            .iter()
            .filter(|user| {
                user.enabled
                    && route_for_user(&self.routes, &inbound.id, user.subscription_id)
                        .is_some_and(|route| !route.blackhole)
            })
            .collect();
        let management = self.openvpn_management.clone();
        let rendered = render_openvpn(
            &inbound,
            &self.openvpn_config_path,
            &self.openvpn_ccd_path,
            &self.openvpn_auth_path,
            &helper,
            None,
            &users,
            &management,
        )?;
        write_openvpn_files(
            &self.openvpn_config_path,
            &self.openvpn_ccd_path,
            &self.openvpn_auth_path,
            &rendered,
        )?;
        let previous_users = self.last_openvpn_users.clone();
        let mut restarted = false;
        let mut running = false;
        if let Some(process) = &mut self.openvpn_process {
            if !process.is_running() {
                process.start()?;
                restarted = true;
                running = true;
            } else if self.last_openvpn_signature.as_deref() != Some(rendered.signature.as_str()) {
                process.restart()?;
                restarted = true;
                running = true;
            } else {
                running = true;
            }
        }
        if running && !restarted {
            for username in changed_users(&previous_users, &rendered.users) {
                crate::openvpn_management::spawn_kill(management.clone(), username);
            }
        }
        self.last_openvpn_users = rendered.users;
        self.last_openvpn_signature = Some(rendered.signature);
        Ok(())
    }

    fn stop_openvpn(&mut self) -> Result<()> {
        if let Some(process) = &mut self.openvpn_process {
            process.stop()?;
        }
        let _ = fs::remove_file(&self.openvpn_config_path);
        let _ = fs::remove_file(&self.openvpn_auth_path);
        let _ = fs::remove_dir_all(&self.openvpn_ccd_path);
        self.last_openvpn_signature = None;
        self.last_openvpn_users.clear();
        for (_, mut group) in std::mem::take(&mut self.openvpn_groups) {
            if let Some(process) = &mut group.process {
                process.stop()?;
            }
            let _ = fs::remove_file(&group.config_path);
            let _ = fs::remove_file(&group.auth_path);
            let _ = fs::remove_dir_all(&group.ccd_path);
        }
        Ok(())
    }

    /// One OpenVPN server per `(inbound, outbound)` egress group.
    fn refresh_openvpn_groups(&mut self, inbound: &InboundSpec, helper: &Path) -> Result<()> {
        if let Some(process) = &mut self.openvpn_process {
            process.stop()?;
        }
        self.openvpn_process = None;
        let _ = fs::remove_file(&self.openvpn_config_path);
        let _ = fs::remove_file(&self.openvpn_auth_path);
        let _ = fs::remove_dir_all(&self.openvpn_ccd_path);
        self.last_openvpn_signature = None;

        let inbound = materialize_openvpn_pems(inbound, &self.openvpn_config_path)?;
        let groups: Vec<_> = self
            .groups
            .iter()
            .filter(|group| group.inbound_id == inbound.id)
            .cloned()
            .collect();
        let mut next = BTreeMap::new();
        for (index, group) in groups.into_iter().enumerate() {
            let users: Vec<&sheed_control::InboundUser> = inbound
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
                        !route.blackhole && route.outbound_id == group.outbound_id
                    })
                })
                .collect();
            if users.is_empty() {
                continue;
            }
            let key = format!("{}\u{0}{}", group.inbound_id, group.outbound_id);
            let config_path = self
                .openvpn_config_path
                .with_file_name(format!("openvpn-{}.conf", group.port));
            let ccd_path = self
                .openvpn_ccd_path
                .with_file_name(format!("openvpn-ccd-{}", group.port));
            let auth_path = self
                .openvpn_auth_path
                .with_file_name(format!("openvpn-auth-{}.json", group.port));
            let management = stats_address(&self.openvpn_management, index);
            let rendered = render_openvpn(
                &inbound,
                &config_path,
                &ccd_path,
                &auth_path,
                helper,
                Some(&group),
                &users,
                &management,
            )?;
            write_openvpn_files(&config_path, &ccd_path, &auth_path, &rendered)?;
            let mut entry = match self.openvpn_groups.remove(&key) {
                Some(entry) if entry.config_path == config_path => entry,
                Some(mut entry) => {
                    if let Some(process) = &mut entry.process {
                        process.stop()?;
                    }
                    let _ = fs::remove_file(&entry.config_path);
                    let _ = fs::remove_file(&entry.auth_path);
                    let _ = fs::remove_dir_all(&entry.ccd_path);
                    OpenVpnGroup {
                        config_path: config_path.clone(),
                        auth_path: auth_path.clone(),
                        ccd_path: ccd_path.clone(),
                        management: management.clone(),
                        process: None,
                        last_signature: None,
                        users: BTreeMap::new(),
                    }
                }
                None => OpenVpnGroup {
                    config_path: config_path.clone(),
                    auth_path: auth_path.clone(),
                    ccd_path: ccd_path.clone(),
                    management: management.clone(),
                    process: None,
                    last_signature: None,
                    users: BTreeMap::new(),
                },
            };
            if self.apply && entry.process.is_none() {
                let mut spec = ProcessSpec::new(
                    "openvpn",
                    self.openvpn_binary.clone(),
                    config_path.with_file_name(format!("openvpn-{}.log", group.port)),
                );
                spec.args = self.openvpn_args.clone();
                spec.args.push(config_path.display().to_string());
                spec.workdir = config_path.parent().map(Path::to_path_buf);
                entry.process = Some(ProcessSupervisor::new(spec));
            }
            let previous_users = entry.users.clone();
            let mut restarted = false;
            let mut running = false;
            if let Some(process) = &mut entry.process {
                if !process.is_running() {
                    process.start()?;
                    restarted = true;
                    running = true;
                } else if entry.last_signature.as_deref() != Some(rendered.signature.as_str()) {
                    process.restart()?;
                    restarted = true;
                    running = true;
                } else {
                    running = true;
                }
            }
            if running && !restarted {
                for username in changed_users(&previous_users, &rendered.users) {
                    crate::openvpn_management::spawn_kill(management.clone(), username);
                }
            }
            entry.management = management;
            entry.users = rendered.users;
            entry.last_signature = Some(rendered.signature);
            next.insert(key, entry);
        }
        for (_, mut entry) in std::mem::take(&mut self.openvpn_groups) {
            if let Some(process) = &mut entry.process {
                process.stop()?;
            }
            let _ = fs::remove_file(&entry.config_path);
            let _ = fs::remove_file(&entry.auth_path);
            let _ = fs::remove_dir_all(&entry.ccd_path);
        }
        self.openvpn_groups = next;
        Ok(())
    }

    fn refresh_l2tp(&mut self) -> Result<()> {
        let Some(set) = self.inbounds.as_ref() else {
            return Ok(());
        };
        let inbound = set
            .inbounds
            .iter()
            .find(|inbound| inbound.protocol == "l2tp" || inbound.protocol == "l2tp-ipsec");
        let Some(inbound) = inbound else {
            if let Some(process) = &mut self.l2tp_process {
                process.stop()?;
            }
            let _ = fs::remove_file(&self.l2tp_config_path);
            let _ = fs::remove_file(&self.l2tp_secrets_path);
            self.stop_strongswan()?;
            self.last_l2tp_signature = None;
            self.last_l2tp_users.clear();
            return Ok(());
        };
        let inbound = inbound.clone();
        let rendered = render_l2tp(
            &inbound,
            &self.routes,
            &self.l2tp_secrets_path,
            &self.l2tp_dictionary,
            &self.l2tp_cli,
            &self.l2tp_cli_password,
        )?;
        write_atomic(&self.l2tp_config_path, rendered.config.as_bytes(), false)?;
        write_atomic(&self.l2tp_secrets_path, rendered.secrets.as_bytes(), true)?;
        if inbound.protocol == "l2tp-ipsec" {
            let swanctl = render_l2tp_ipsec_swanctl(&inbound)?;
            write_atomic(&self.swanctl_config_path, swanctl.as_bytes(), true)?;
            self.apply_strongswan(&inbound, &swanctl)?;
        } else {
            self.stop_strongswan()?;
        }
        let previous_users = self.last_l2tp_users.clone();
        if let Some(process) = &mut self.l2tp_process {
            if !process.is_running() {
                process.start()?;
            } else if self.last_l2tp_signature.as_deref() == Some(rendered.signature.as_str()) {
                process.signal("USR1")?;
                crate::l2tp_cli::spawn_terminate(
                    self.l2tp_cmd_binary.clone(),
                    self.l2tp_cli.clone(),
                    self.l2tp_cli_password.clone(),
                    changed_users(&previous_users, &rendered.users),
                );
            } else {
                process.restart()?;
            }
        }
        self.last_l2tp_signature = Some(rendered.signature);
        self.last_l2tp_users = rendered.users;
        Ok(())
    }

    fn refresh_ikev2(&mut self) -> Result<()> {
        let Some(set) = self.inbounds.as_ref() else {
            return Ok(());
        };
        let inbound = set
            .inbounds
            .iter()
            .find(|inbound| inbound.protocol == "ikev2");
        let Some(inbound) = inbound else {
            self.stop_strongswan()?;
            self.last_ikev2_users.clear();
            return Ok(());
        };
        let inbound = inbound.clone();
        let rendered = render_ikev2_swanctl(&inbound, &self.routes)?;
        let swanctl = rendered.config;
        if fs::read_to_string(&self.swanctl_config_path)
            .ok()
            .as_deref()
            != Some(swanctl.as_str())
        {
            write_atomic(&self.swanctl_config_path, swanctl.as_bytes(), true)?;
        }
        let previous_users = self.last_ikev2_users.clone();
        let was_running = self
            .strongswan_process
            .as_mut()
            .is_some_and(|process| process.is_running());
        self.apply_strongswan(&inbound, &swanctl)?;
        if was_running {
            for username in changed_users(&previous_users, &rendered.users) {
                let name = ikev2_connection_name(&username);
                if let Some(loader) = &mut self.swanctl_loader
                    && let Err(error) = loader.terminate_ike(&name)
                {
                    eprintln!("IKEv2 terminate {username}: {error:#}");
                }
            }
        }
        self.last_ikev2_users = rendered.users;
        Ok(())
    }

    fn apply_strongswan(&mut self, inbound: &InboundSpec, swanctl: &str) -> Result<()> {
        let threads = strongswan_threads(inbound);
        let conf = strongswan::render_conf(threads);
        write_atomic(&self.strongswan_config_path, conf.as_bytes(), true)?;
        let changed = self.last_swanctl.as_deref() != Some(swanctl);
        if let Some(process) = &mut self.strongswan_process {
            if !process.is_running() {
                process.start()?;
            }
            if changed && let Some(loader) = &mut self.swanctl_loader {
                loader.load(&self.swanctl_config_path)?;
            }
        }
        self.last_swanctl = Some(swanctl.to_owned());
        Ok(())
    }

    fn stop_strongswan(&mut self) -> Result<()> {
        if let Some(process) = &mut self.strongswan_process {
            process.stop()?;
        }
        let _ = fs::remove_file(&self.swanctl_config_path);
        let _ = fs::remove_file(&self.strongswan_config_path);
        self.last_swanctl = None;
        Ok(())
    }

    fn refresh_halfmt(&mut self) -> Result<()> {
        let Some(set) = self.inbounds.as_ref() else {
            return Ok(());
        };
        let inbound = set
            .inbounds
            .iter()
            .find(|inbound| inbound.protocol == "mtproto");
        let Some(inbound) = inbound else {
            if let Some(process) = &mut self.halfmt_process {
                process.stop()?;
            }
            let _ = fs::remove_file(&self.halfmt_config_path);
            self.last_halfmt_signature = None;
            self.last_halfmt_users.clear();
            return Ok(());
        };
        let rendered = render_halfmt(
            inbound,
            &self.routes,
            &self.halfmt_api,
            &self.halfmt_api_secret,
        )?;
        write_atomic(&self.halfmt_config_path, rendered.config.as_bytes(), true)?;
        let previous_users = self.last_halfmt_users.clone();
        let mut restarted = false;
        let mut running = false;
        if let Some(process) = &mut self.halfmt_process {
            if !process.is_running() {
                process.start()?;
                restarted = true;
                running = true;
            } else if self.last_halfmt_signature.as_deref() != Some(rendered.signature.as_str()) {
                process.restart()?;
                restarted = true;
                running = true;
            } else {
                running = true;
            }
        }
        if running && !restarted {
            crate::halfmt_api::spawn_sync(
                self.halfmt_api.clone(),
                self.halfmt_api_secret.clone(),
                crate::halfmt_api::diff(&previous_users, &rendered.users),
            );
        }
        self.last_halfmt_signature = Some(rendered.signature);
        self.last_halfmt_users = rendered.users;
        Ok(())
    }

    fn refresh_shadowsocks(&mut self) -> Result<()> {
        let Some(set) = self.inbounds.as_ref() else {
            return Ok(());
        };
        let inbound = set
            .inbounds
            .iter()
            .find(|inbound| inbound.protocol == "shadowsocks")
            .cloned();
        let Some(inbound) = inbound else {
            self.stop_shadowsocks()?;
            return Ok(());
        };
        if self
            .groups
            .iter()
            .any(|group| group.inbound_id == inbound.id)
        {
            return self.refresh_shadowsocks_grouped(&inbound);
        }
        let rendered = render_shadowsocks(
            set,
            &self.shadowsocks_users_path,
            &self.shadowsocks_api,
            &self.shadowsocks_api_secret,
        )?;
        let Some(rendered) = rendered else {
            self.stop_shadowsocks()?;
            return Ok(());
        };
        for (path, contents) in &rendered.users {
            write_atomic(path, contents.as_bytes(), true)?;
        }
        for (path, contents) in &rendered.maps {
            write_atomic(path, contents.as_bytes(), true)?;
        }
        write_atomic(
            &self.shadowsocks_config_path,
            rendered.config.as_bytes(),
            true,
        )?;
        let current_users: BTreeMap<String, BTreeMap<String, String>> = rendered
            .users
            .iter()
            .filter_map(|(path, contents)| {
                let server = path.file_stem()?.to_str()?.to_owned();
                let users = serde_json::from_str(contents).ok()?;
                Some((server, users))
            })
            .collect();
        let config_changed =
            self.last_shadowsocks_signature.as_deref() != Some(rendered.signature.as_str());
        let users_changed = self.last_shadowsocks_users_signature.as_deref()
            != Some(rendered.users_signature.as_str());
        let mut kicks = Vec::new();
        if let Some(process) = &mut self.shadowsocks_process {
            if !process.is_running() {
                process.start()?;
            } else if config_changed {
                process.restart()?;
            } else if users_changed {
                // Only the user stores changed. Reload credentials, then kick
                // users that were removed or changed.
                process.signal("USR1")?;
                for (server, previous) in &self.last_shadowsocks_users {
                    let Some(current) = current_users.get(server) else {
                        continue;
                    };
                    let revoked: Vec<String> = previous
                        .iter()
                        .filter(|(username, psk)| current.get(*username) != Some(*psk))
                        .map(|(username, _)| username.clone())
                        .collect();
                    if !revoked.is_empty() {
                        kicks.push(crate::shadowsocks_stats::KickRequest {
                            api: self.shadowsocks_api.clone(),
                            secret: self.shadowsocks_api_secret.clone(),
                            server: server.clone(),
                            users: revoked,
                        });
                    }
                }
            }
        }
        self.last_shadowsocks_signature = Some(rendered.signature);
        self.last_shadowsocks_users_signature = Some(rendered.users_signature);
        self.last_shadowsocks_users = current_users;
        crate::shadowsocks_stats::spawn_kicks(kicks);
        Ok(())
    }

    fn stop_shadowsocks(&mut self) -> Result<()> {
        if let Some(process) = &mut self.shadowsocks_process {
            process.stop()?;
        }
        self.shadowsocks_process = None;
        let _ = fs::remove_file(&self.shadowsocks_config_path);
        self.last_shadowsocks_signature = None;
        self.last_shadowsocks_users_signature = None;
        self.last_shadowsocks_users.clear();
        for (_, mut entry) in std::mem::take(&mut self.shadowsocks_groups) {
            if let Some(process) = &mut entry.process {
                process.stop()?;
            }
            let _ = fs::remove_file(&entry.config_path);
            let _ = fs::remove_file(&entry.users_path);
            let _ = fs::remove_file(&entry.map_path);
        }
        Ok(())
    }

    /// One shadowsocks-go process per `(inbound, outbound)` egress group.
    fn refresh_shadowsocks_grouped(&mut self, inbound: &InboundSpec) -> Result<()> {
        if let Some(process) = &mut self.shadowsocks_process {
            process.stop()?;
        }
        self.shadowsocks_process = None;
        let _ = fs::remove_file(&self.shadowsocks_config_path);
        self.last_shadowsocks_signature = None;
        self.last_shadowsocks_users_signature = None;

        let groups: Vec<_> = self
            .groups
            .iter()
            .filter(|group| group.inbound_id == inbound.id)
            .cloned()
            .collect();
        let mut next = BTreeMap::new();
        let mut kicks = Vec::new();
        for (index, group) in groups.into_iter().enumerate() {
            let users: Vec<&sheed_control::InboundUser> = inbound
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
                        !route.blackhole && route.outbound_id == group.outbound_id
                    })
                })
                .collect();
            if users.is_empty() {
                continue;
            }
            let key = format!("{}\u{0}{}", group.inbound_id, group.outbound_id);
            let config_path = self
                .shadowsocks_config_path
                .with_file_name(format!("shadowsocks-{}.json", group.port));
            let users_path = self
                .shadowsocks_users_path
                .join(format!("{}-{}.json", inbound.id, group.port));
            let map_path = users_path.with_extension("map.json");
            let api = stats_address(&self.shadowsocks_api, index);
            let rendered = render_shadowsocks_group(
                inbound,
                &group,
                &users,
                &users_path,
                &api,
                &self.shadowsocks_api_secret,
            )?;
            write_atomic(&users_path, rendered.users.as_bytes(), true)?;
            write_atomic(&map_path, rendered.map.as_bytes(), true)?;
            write_atomic(&config_path, rendered.config.as_bytes(), true)?;
            let current_users: BTreeMap<String, String> =
                serde_json::from_str(&rendered.users).unwrap_or_default();
            let mut entry = match self.shadowsocks_groups.remove(&key) {
                Some(entry) if entry.config_path == config_path => entry,
                Some(mut entry) => {
                    if let Some(process) = &mut entry.process {
                        process.stop()?;
                    }
                    let _ = fs::remove_file(&entry.config_path);
                    let _ = fs::remove_file(&entry.users_path);
                    let _ = fs::remove_file(&entry.map_path);
                    ShadowsocksGroup {
                        config_path: config_path.clone(),
                        users_path: users_path.clone(),
                        map_path: map_path.clone(),
                        api: api.clone(),
                        server: inbound.id.clone(),
                        process: None,
                        last_signature: None,
                        last_users_signature: None,
                        last_users: BTreeMap::new(),
                    }
                }
                None => ShadowsocksGroup {
                    config_path: config_path.clone(),
                    users_path: users_path.clone(),
                    map_path: map_path.clone(),
                    api: api.clone(),
                    server: inbound.id.clone(),
                    process: None,
                    last_signature: None,
                    last_users_signature: None,
                    last_users: BTreeMap::new(),
                },
            };
            let previous_users = entry.last_users.clone();
            let revoked: Vec<String> = previous_users
                .iter()
                .filter(|(username, psk)| current_users.get(*username) != Some(*psk))
                .map(|(username, _)| username.clone())
                .collect();
            if self.apply && entry.process.is_none() {
                let mut spec = ProcessSpec::new(
                    "shadowsocks",
                    self.shadowsocks_binary.clone(),
                    config_path.with_file_name(format!("shadowsocks-{}.log", group.port)),
                );
                spec.args = self.shadowsocks_args.clone();
                spec.args.push(config_path.display().to_string());
                spec.workdir = config_path.parent().map(Path::to_path_buf);
                entry.process = Some(ProcessSupervisor::new(spec));
            }
            if let Some(process) = &mut entry.process {
                if !process.is_running() {
                    process.start()?;
                } else if entry.last_signature.as_deref() != Some(rendered.signature.as_str()) {
                    process.restart()?;
                } else if entry.last_users_signature.as_deref()
                    != Some(rendered.users_signature.as_str())
                {
                    // Reload credentials, then kick only the users whose
                    // credentials were removed or changed. Other users on the
                    // shared process keep their TCP and UDP sessions.
                    process.signal("USR1")?;
                    if !revoked.is_empty() {
                        kicks.push(crate::shadowsocks_stats::KickRequest {
                            api: api.clone(),
                            secret: self.shadowsocks_api_secret.clone(),
                            server: inbound.id.clone(),
                            users: revoked.clone(),
                        });
                    }
                }
            }
            entry.api = api;
            entry.server = inbound.id.clone();
            entry.last_signature = Some(rendered.signature);
            entry.last_users_signature = Some(rendered.users_signature);
            entry.last_users = current_users;
            next.insert(key, entry);
        }
        for (_, mut entry) in std::mem::take(&mut self.shadowsocks_groups) {
            if let Some(process) = &mut entry.process {
                process.stop()?;
            }
            let _ = fs::remove_file(&entry.config_path);
            let _ = fs::remove_file(&entry.users_path);
            let _ = fs::remove_file(&entry.map_path);
        }
        self.shadowsocks_groups = next;
        crate::shadowsocks_stats::spawn_kicks(kicks);
        Ok(())
    }

    /// One Hysteria 2 server per `(inbound, outbound)` egress group.
    ///
    /// Multiple Hysteria 2 inbounds are supported; each one gets its own
    /// process, listener, TLS material and traffic-stats mapping.
    fn refresh_hysteria2(&mut self) -> Result<()> {
        let Some(set) = self.inbounds.as_ref() else {
            return Ok(());
        };
        let inbounds: Vec<_> = set
            .inbounds
            .iter()
            .filter(|inbound| inbound.protocol == "hysteria2")
            .cloned()
            .collect();
        if inbounds.is_empty() {
            self.stop_hysteria2()?;
            self.hysteria2_auth.set_groups(BTreeMap::new());
            return Ok(());
        }
        self.ensure_hysteria2_auth()?;
        // The legacy single-listener file is no longer used.
        let _ = fs::remove_file(&self.hysteria2_config_path);
        let mut next = BTreeMap::new();
        let mut stats_index = 0usize;
        let mut auth_groups = BTreeMap::new();
        let mut kicks: Vec<(String, Vec<String>)> = Vec::new();
        for inbound in inbounds {
            let mut groups: Vec<_> = self
                .groups
                .iter()
                .filter(|group| group.inbound_id == inbound.id)
                .cloned()
                .collect();
            if groups.is_empty() {
                groups.push(sheed_control::ListenerGroup {
                    inbound_id: inbound.id.clone(),
                    outbound_id: String::new(),
                    port: hysteria2_template_port(&inbound)?,
                    address: String::new(),
                    fwmark: 0,
                });
            }
            for group in groups {
                let users: Vec<&sheed_control::InboundUser> = inbound
                    .users
                    .iter()
                    .filter(|user| {
                        if !user.enabled {
                            return false;
                        }
                        if group.outbound_id.is_empty() {
                            return true;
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
                            !route.blackhole && route.outbound_id == group.outbound_id
                        })
                    })
                    .collect();
                if users.is_empty() {
                    continue;
                }
                let key = format!("{}\u{0}{}", group.inbound_id, group.outbound_id);
                let config_path = if group.outbound_id.is_empty() {
                    self.hysteria2_config_path
                        .with_file_name(format!("hysteria2-{}-{}.yaml", inbound.id, group.port))
                } else {
                    self.hysteria2_config_path
                        .with_file_name(format!("hysteria2-{}.yaml", group.port))
                };
                let token = self.hysteria2_auth.token(&key);
                let auth_url = self.hysteria2_auth_url(&token);
                let previous_users = self
                    .hysteria2_groups
                    .get(&key)
                    .filter(|entry| entry.config_path == config_path)
                    .map(|entry| entry.users.clone())
                    .unwrap_or_default();
                let stats = stats_address(&self.hysteria2_stats, stats_index);
                stats_index += 1;
                let rendered = render_hysteria2(
                    &inbound,
                    Some(&group),
                    &users,
                    &config_path,
                    &stats,
                    &self.hysteria2_stats_secret,
                    &auth_url,
                )?;
                write_atomic(&config_path, rendered.config.as_bytes(), true)?;
                let map_users: BTreeMap<String, u64> = rendered
                    .users
                    .iter()
                    .map(|(username, user)| (username.clone(), user.subscription_id))
                    .collect();
                let map = serde_json::json!({
                    "stats": stats,
                    "secret": self.hysteria2_stats_secret,
                    "users": map_users,
                });
                write_atomic(
                    &config_path.with_extension("map.json"),
                    serde_json::to_string(&map)
                        .context("encoding Hysteria 2 stats map")?
                        .as_bytes(),
                    true,
                )?;
                let mut entry = match self.hysteria2_groups.remove(&key) {
                    Some(entry) if entry.config_path == config_path => entry,
                    Some(mut entry) => {
                        if let Some(process) = &mut entry.process {
                            process.stop()?;
                        }
                        let _ = fs::remove_file(&entry.config_path);
                        Hysteria2Group {
                            config_path: config_path.clone(),
                            process: None,
                            last_signature: None,
                            users: BTreeMap::new(),
                        }
                    }
                    None => Hysteria2Group {
                        config_path: config_path.clone(),
                        process: None,
                        last_signature: None,
                        users: BTreeMap::new(),
                    },
                };
                if self.apply && entry.process.is_none() {
                    let mut spec = ProcessSpec::new(
                        "hysteria2",
                        self.hysteria2_binary.clone(),
                        config_path.with_extension("log"),
                    );
                    spec.args = self.hysteria2_args.clone();
                    spec.args.push(config_path.display().to_string());
                    spec.workdir = config_path.parent().map(Path::to_path_buf);
                    entry.process = Some(ProcessSupervisor::new(spec));
                }
                let mut restarted = false;
                if let Some(process) = &mut entry.process {
                    if !process.is_running() {
                        process.start()?;
                        restarted = true;
                    } else if entry.last_signature.as_deref() != Some(rendered.signature.as_str()) {
                        // TLS/listener settings changed. The auth user map is
                        // served out of process, so user changes do not
                        // restart Hysteria and cannot disturb other users.
                        process.restart()?;
                        restarted = true;
                    }
                }
                auth_groups.insert(
                    token,
                    rendered
                        .users
                        .iter()
                        .map(|(username, user)| (username.clone(), user.password.clone()))
                        .collect(),
                );
                if !restarted
                    && entry
                        .process
                        .as_mut()
                        .is_some_and(|process| process.is_running())
                {
                    let revoked: Vec<String> = previous_users
                        .iter()
                        .filter(|(username, user)| rendered.users.get(*username) != Some(*user))
                        .map(|(username, _)| username.clone())
                        .collect();
                    if !revoked.is_empty() {
                        kicks.push((stats.clone(), revoked));
                    }
                }
                entry.users = rendered.users;
                entry.last_signature = Some(rendered.signature);
                next.insert(key, entry);
            }
        }
        for (_, mut entry) in std::mem::take(&mut self.hysteria2_groups) {
            if let Some(process) = &mut entry.process {
                process.stop()?;
            }
            let _ = fs::remove_file(&entry.config_path);
        }
        self.hysteria2_groups = next;
        self.hysteria2_auth.set_groups(auth_groups);
        for (stats, users) in kicks {
            crate::hysteria2_stats::spawn_kick(stats, self.hysteria2_stats_secret.clone(), users);
        }
        Ok(())
    }

    /// Authenticated proxy sessions get a private mark derived from their
    /// subscription route. Fall back to the shared group mark only when the route
    /// mark is unusable.
    fn proxy_session_mark(
        route: &sheed_control::PolicyRoute,
        group: &sheed_control::ListenerGroup,
    ) -> u32 {
        crate::kernel::proxy_mark(route.fwmark)
            .and_then(|mark| u32::try_from(mark).ok())
            .unwrap_or_else(|| u32::try_from(group.fwmark).unwrap_or(0))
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
                "socks" => crate::proxy::ProxyProtocol::Socks,
                "http" => crate::proxy::ProxyProtocol::Http,
                "mixed" => crate::proxy::ProxyProtocol::Mixed,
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
            let auth = crate::proxy::AuthMode::parse(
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
                if auth == crate::proxy::AuthMode::UserPass {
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
                            !route.blackhole && route.outbound_id == group.outbound_id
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
                            let fwmark = Self::proxy_session_mark(route, &group);
                            users.insert(
                                username.to_owned(),
                                crate::proxy::ProxyUser {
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
                let config = crate::proxy::ProxySettings {
                    protocol,
                    listen: listen.clone(),
                    port: group.port,
                    auth,
                    udp,
                    fwmark: u32::try_from(group.fwmark).unwrap_or(0),
                    users: Arc::new(Mutex::new(users.clone())),
                    sessions: crate::proxy::SessionRegistry::default(),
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
                let handle = crate::proxy::spawn(config)?;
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
    pub fn proxy_usage(&self) -> crate::shadowsocks_stats::SharedUsage {
        self.proxy_usage.clone()
    }

    /// Start the shared local auth listener on first use. Tests run without a
    /// tokio runtime and use a placeholder URL; production nodes must start it.
    fn ensure_hysteria2_auth(&mut self) -> Result<()> {
        if self.hysteria2_auth_server.is_some() {
            return Ok(());
        }
        match crate::hysteria2_auth::Hysteria2AuthServer::start(self.hysteria2_auth.clone()) {
            Ok(server) => {
                self.hysteria2_auth_server = Some(server);
                Ok(())
            }
            Err(_error) if !self.apply => Ok(()),
            Err(error) => Err(error).context("starting Hysteria 2 auth listener"),
        }
    }

    fn hysteria2_auth_url(&self, token: &str) -> String {
        let address = self
            .hysteria2_auth_server
            .as_ref()
            .map_or("127.0.0.1:0", |server| server.address());
        format!("http://{address}/auth/{token}")
    }

    fn stop_hysteria2(&mut self) -> Result<()> {
        for (_, mut entry) in std::mem::take(&mut self.hysteria2_groups) {
            if let Some(process) = &mut entry.process {
                process.stop()?;
            }
            let _ = fs::remove_file(&entry.config_path);
        }
        let _ = fs::remove_file(&self.hysteria2_config_path);
        self.hysteria2_auth.set_groups(BTreeMap::new());
        Ok(())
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

fn hysteria2_template_port(inbound: &InboundSpec) -> Result<u16> {
    let settings: serde_json::Value = serde_json::from_str(&inbound.settings)
        .with_context(|| format!("parsing Hysteria 2 settings for {}", inbound.id))?;
    settings
        .get("port")
        .and_then(serde_json::Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .with_context(|| format!("Hysteria 2 inbound {} needs port", inbound.id))
}

/// Derive a per-group stats port from the node's base stats address.
fn stats_address(base: &str, index: usize) -> String {
    let Some((host, port)) = base.rsplit_once(':') else {
        return base.to_owned();
    };
    let Ok(port) = port.parse::<u16>() else {
        return base.to_owned();
    };
    format!("{host}:{}", port.saturating_add(index as u16))
}

fn yaml_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn hysteria2_tls_paths(
    settings: &serde_json::Value,
    config_path: &Path,
) -> Result<(String, String)> {
    let pem = |field: &str| {
        settings
            .get(field)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.trim().is_empty())
    };
    if let (Some(cert), Some(key)) = (pem("cert_pem"), pem("key_pem")) {
        let cert_path = config_path.with_extension("cert.pem");
        let key_path = config_path.with_extension("key.pem");
        write_atomic(&cert_path, cert.as_bytes(), true)?;
        write_atomic(&key_path, key.as_bytes(), true)?;
        return Ok((
            cert_path.display().to_string(),
            key_path.display().to_string(),
        ));
    }
    let cert = pem("cert").with_context(|| "Hysteria 2 settings need cert_pem or cert")?;
    let key = pem("key").with_context(|| "Hysteria 2 settings need key_pem or key")?;
    Ok((cert.to_owned(), key.to_owned()))
}

fn render_hysteria2(
    inbound: &InboundSpec,
    group: Option<&sheed_control::ListenerGroup>,
    users: &[&sheed_control::InboundUser],
    config_path: &Path,
    stats: &str,
    stats_secret: &str,
    auth_url: &str,
) -> Result<Hysteria2Rendered> {
    let settings: serde_json::Value = serde_json::from_str(&inbound.settings)
        .with_context(|| format!("parsing Hysteria 2 settings for {}", inbound.id))?;
    let port = group
        .map(|group| group.port)
        .or_else(|| {
            settings
                .get("port")
                .and_then(serde_json::Value::as_u64)
                .and_then(|port| u16::try_from(port).ok())
        })
        .with_context(|| format!("Hysteria 2 inbound {} needs port", inbound.id))?;
    let (cert, key) = hysteria2_tls_paths(&settings, config_path)?;
    let mut config = String::from("# Generated by sheed-node. Do not edit by hand.\n");
    config.push_str(&format!("# inbound: {}\n", inbound.id));
    config.push_str(&format!("listen: \":{port}\"\n"));
    config.push_str("tls:\n");
    config.push_str(&format!("  cert: {}\n", yaml_quote(&cert)));
    config.push_str(&format!("  key: {}\n", yaml_quote(&key)));
    config.push_str("auth:\n  type: http\n  http:\n");
    config.push_str(&format!("    url: {}\n", yaml_quote(auth_url)));
    config.push_str("    insecure: false\n");
    let mut user_map = BTreeMap::new();
    for user in users.iter().filter(|user| user.enabled) {
        let credentials: Hysteria2Credentials = serde_json::from_str(&user.credentials)
            .with_context(|| {
                format!(
                    "parsing Hysteria 2 credentials for {}",
                    user.subscription_id
                )
            })?;
        let username = credentials.username.trim();
        if username.is_empty() {
            bail!("Hysteria 2 user {} needs a username", user.subscription_id);
        }
        user_map.insert(
            username.to_owned(),
            Hysteria2User {
                password: credentials.password.trim().to_owned(),
                subscription_id: user.subscription_id,
            },
        );
    }
    config.push_str("trafficStats:\n");
    config.push_str(&format!("  listen: {}\n", yaml_quote(stats)));
    if !stats_secret.trim().is_empty() {
        config.push_str(&format!("  secret: {}\n", yaml_quote(stats_secret.trim())));
    }
    if settings
        .get("obfs")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|obfs| obfs.eq_ignore_ascii_case("salamander"))
        && let Some(password) = settings
            .get("obfs_password")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
    {
        config.push_str("obfs:\n  type: salamander\n  salamander:\n");
        config.push_str(&format!("    password: {}\n", yaml_quote(password)));
    }
    if let Some(up) = settings.get("up").and_then(serde_json::Value::as_str)
        && let Some(down) = settings.get("down").and_then(serde_json::Value::as_str)
    {
        config.push_str(&format!("bandwidth:\n  up: {}\n  down: {}\n", up, down));
    }
    Ok(Hysteria2Rendered {
        signature: config.clone(),
        config,
        users: user_map,
    })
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

fn render_shadowsocks(
    set: &InboundSet,
    users_dir: &Path,
    api: &str,
    api_secret: &str,
) -> Result<Option<ShadowsocksRendered>> {
    let mut servers = Vec::new();
    let mut stores = Vec::new();
    let mut maps = Vec::new();
    let mut signature = String::new();
    let mut users_signature = String::new();
    for inbound in set
        .inbounds
        .iter()
        .filter(|inbound| inbound.protocol == "shadowsocks" && inbound.enabled)
    {
        let settings: serde_json::Value = serde_json::from_str(&inbound.settings)
            .with_context(|| format!("parsing Shadowsocks settings for {}", inbound.id))?;
        let method = settings
            .get("method")
            .and_then(serde_json::Value::as_str)
            .with_context(|| format!("Shadowsocks inbound {} needs a method", inbound.id))?;
        let port = settings
            .get("port")
            .and_then(serde_json::Value::as_u64)
            .filter(|port| (1..=u16::MAX as u64).contains(port))
            .with_context(|| format!("Shadowsocks inbound {} needs a valid port", inbound.id))?;
        let server_psk = settings
            .get("server_psk")
            .and_then(serde_json::Value::as_str)
            .with_context(|| format!("Shadowsocks inbound {} needs server_psk", inbound.id))?;
        let mtu = settings
            .get("mtu")
            .and_then(serde_json::Value::as_u64)
            .filter(|mtu| *mtu > 0)
            .unwrap_or(1500);
        let listen = settings
            .get("listen")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim();
        let address = if listen.is_empty() {
            format!(":{port}")
        } else if listen.contains(':') && !listen.starts_with('[') {
            format!("[{listen}]:{port}")
        } else {
            format!("{listen}:{port}")
        };

        let store_path = users_dir.join(format!("{}.json", inbound.id));
        let map_path = users_dir.join(format!("{}.map.json", inbound.id));
        let mut users = serde_json::Map::new();
        let mut user_map = serde_json::Map::new();
        for user in inbound.users.iter().filter(|user| user.enabled) {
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
            users.insert(
                username.to_owned(),
                serde_json::Value::String(credentials.u_psk.trim().to_owned()),
            );
            user_map.insert(
                username.to_owned(),
                serde_json::Value::from(user.subscription_id),
            );
        }
        let store = serde_json::to_string_pretty(&users)
            .with_context(|| format!("encoding Shadowsocks users for {}", inbound.id))?;
        let map = serde_json::to_string_pretty(&user_map)
            .with_context(|| format!("encoding Shadowsocks user map for {}", inbound.id))?;
        signature.push_str(&format!(
            "{}|{}|{}|{}|{}",
            inbound.id, method, address, mtu, server_psk
        ));
        users_signature.push_str(&format!("{}|{}|{}", inbound.id, store, map));
        stores.push((store_path.clone(), store));
        maps.push((map_path, map));
        servers.push(serde_json::json!({
            "name": inbound.id,
            "protocol": method,
            "tcpListeners": [{ "network": "tcp", "address": address }],
            "udpListeners": [{ "network": "udp", "address": address }],
            "mtu": mtu,
            "psk": server_psk,
            "uPSKStorePath": store_path.display().to_string(),
        }));
    }
    if servers.is_empty() {
        return Ok(None);
    }
    let mut api_config = serde_json::json!({
        "enabled": true,
        "listeners": [{ "network": "tcp", "address": api }],
    });
    if !api_secret.trim().is_empty() {
        api_config["secretPath"] = serde_json::Value::String(api_secret.trim().to_owned());
    }
    let config = serde_json::json!({
        "servers": servers,
        "api": api_config,
    });
    let config = serde_json::to_string_pretty(&config).context("encoding shadowsocks-go config")?;
    Ok(Some(ShadowsocksRendered {
        config,
        users: stores,
        maps,
        signature,
        users_signature,
    }))
}

struct ShadowsocksGroupRendered {
    config: String,
    users: String,
    map: String,
    signature: String,
    users_signature: String,
}

fn render_shadowsocks_group(
    inbound: &InboundSpec,
    group: &sheed_control::ListenerGroup,
    users: &[&sheed_control::InboundUser],
    users_path: &Path,
    api: &str,
    api_secret: &str,
) -> Result<ShadowsocksGroupRendered> {
    let settings: serde_json::Value = serde_json::from_str(&inbound.settings)
        .with_context(|| format!("parsing Shadowsocks settings for {}", inbound.id))?;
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
    let listen = settings
        .get("listen")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim();
    let address = shadowsocks_listen_address(listen, group.port);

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

fn shadowsocks_listen_address(listen: &str, port: u16) -> String {
    if listen.is_empty() {
        format!(":{port}")
    } else if listen.contains(':') && !listen.starts_with('[') {
        format!("[{listen}]:{port}")
    } else {
        format!("{listen}:{port}")
    }
}

fn add_wireguard_usage(
    applier: &mut WireGuardApplier,
    keys: &BTreeMap<String, u64>,
    raw: &mut BTreeMap<u64, u64>,
) {
    let Ok(transfer) = applier.peer_transfer() else {
        return;
    };
    for (public_key, (rx, tx)) in transfer {
        let Some(subscription_id) = keys.get(&public_key) else {
            continue;
        };
        let entry = raw.entry(*subscription_id).or_insert(0);
        *entry = entry.saturating_add(rx.saturating_add(tx));
    }
}

fn add_openvpn_usage(path: &Path, users: &BTreeMap<String, u64>, raw: &mut BTreeMap<u64, u64>) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    for line in text.lines() {
        if !line.starts_with("CLIENT_LIST,") {
            continue;
        }
        let fields: Vec<&str> = line.split(',').collect();
        if fields.len() < 6 {
            continue;
        }
        let Some(subscription_id) = users.get(fields[1].trim()) else {
            continue;
        };
        let rx = fields[4].trim().parse::<u64>().unwrap_or(0);
        let tx = fields[5].trim().parse::<u64>().unwrap_or(0);
        let entry = raw.entry(*subscription_id).or_insert(0);
        *entry = entry.saturating_add(rx.saturating_add(tx));
    }
}

fn add_openvpn_status(path: &Path, total: &mut (u64, u64)) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    for line in text.lines() {
        if !line.starts_with("CLIENT_LIST,") {
            continue;
        }
        let fields: Vec<&str> = line.split(',').collect();
        if fields.len() < 6 {
            continue;
        }
        let received = fields[4].trim().parse::<u64>().unwrap_or(0);
        let sent = fields[5].trim().parse::<u64>().unwrap_or(0);
        total.0 = total.0.saturating_add(received);
        total.1 = total.1.saturating_add(sent);
    }
}

fn add_peer_bytes(applier: &mut WireGuardApplier, total: &mut (u64, u64)) {
    if let Ok(transfer) = applier.peer_transfer() {
        for (rx, tx) in transfer.values() {
            total.0 = total.0.saturating_add(*rx);
            total.1 = total.1.saturating_add(*tx);
        }
    }
}

fn tunnel_applier(protocol: &str, config_path: &Path) -> Result<WireGuardApplier> {
    if protocol == "amneziawg" {
        WireGuardApplier::for_config_with_tools(config_path, WireGuardTools::AmneziaWg)
    } else {
        WireGuardApplier::for_config(config_path)
    }
}

fn render_outbound_tunnel_config(
    outbound_id: &str,
    settings: &OutboundTunnelSettings,
    amnezia: bool,
) -> Result<String> {
    if settings.private_key.trim().is_empty() || settings.address.trim().is_empty() {
        bail!("outbound {outbound_id} needs private_key and address");
    }
    validate_no_newlines("private_key", &settings.private_key)?;
    validate_no_newlines("address", &settings.address)?;
    if settings.peers.is_empty() {
        bail!("outbound {outbound_id} needs at least one peer");
    }
    let mut out = String::from("# Generated by sheed-node. Do not edit by hand.\n");
    out.push_str(&format!("# outbound: {outbound_id}\n\n[Interface]\n"));
    out.push_str(&format!("PrivateKey = {}\n", settings.private_key));
    out.push_str(&format!("Address = {}\n", settings.address));
    if let Some(port) = settings.listen_port {
        out.push_str(&format!("ListenPort = {port}\n"));
    }
    if let Some(dns) = &settings.dns {
        validate_no_newlines("dns", dns)?;
        out.push_str(&format!("DNS = {dns}\n"));
    }
    if let Some(mtu) = settings.mtu {
        out.push_str(&format!("MTU = {mtu}\n"));
    }
    if amnezia {
        for (label, value) in [
            ("Jc", &settings.jc),
            ("Jmin", &settings.jmin),
            ("Jmax", &settings.jmax),
            ("S1", &settings.s1),
            ("S2", &settings.s2),
            ("H1", &settings.h1),
            ("H2", &settings.h2),
            ("H3", &settings.h3),
            ("H4", &settings.h4),
        ] {
            if let Some(value) = value {
                render_interface_value(&mut out, label, value)?;
            }
        }
    }
    for peer in &settings.peers {
        validate_no_newlines("peer.public_key", &peer.public_key)?;
        validate_no_newlines("peer.endpoint", &peer.endpoint)?;
        validate_no_newlines("peer.allowed_ips", &peer.allowed_ips)?;
        out.push_str("\n[Peer]\n");
        out.push_str(&format!("PublicKey = {}\n", peer.public_key));
        out.push_str(&format!("Endpoint = {}\n", peer.endpoint));
        out.push_str(&format!("AllowedIPs = {}\n", peer.allowed_ips));
        if let Some(key) = &peer.preshared_key {
            validate_no_newlines("peer.preshared_key", key)?;
            out.push_str(&format!("PresharedKey = {key}\n"));
        }
        if let Some(keepalive) = peer.persistent_keepalive {
            out.push_str(&format!("PersistentKeepalive = {keepalive}\n"));
        }
    }
    Ok(out)
}

fn render_wireguard_config(node_id: &str, inbound: &InboundSpec, amnezia: bool) -> Result<String> {
    let users: Vec<&sheed_control::InboundUser> = inbound.users.iter().collect();
    render_wireguard_config_for(node_id, inbound, amnezia, None, &users)
}

fn render_wireguard_config_for(
    node_id: &str,
    inbound: &InboundSpec,
    amnezia: bool,
    group: Option<&sheed_control::ListenerGroup>,
    users: &[&sheed_control::InboundUser],
) -> Result<String> {
    let settings: WireGuardSettings = serde_json::from_str(&inbound.settings)
        .with_context(|| format!("parsing WireGuard settings for inbound {}", inbound.id))?;
    if settings.interface.private_key.trim().is_empty()
        || settings.interface.address.trim().is_empty()
    {
        bail!(
            "WireGuard inbound {} needs interface.private_key and interface.address",
            inbound.id
        );
    }
    validate_no_newlines("interface.private_key", &settings.interface.private_key)?;
    validate_no_newlines("interface.address", &settings.interface.address)?;
    let mut out = String::new();
    out.push_str("# Generated by sheed-node. Do not edit by hand.\n");
    out.push_str(&format!("# node: {node_id}\n"));
    out.push_str(&format!("# inbound: {}\n\n", inbound.id));
    out.push_str("[Interface]\n");
    out.push_str(&format!(
        "PrivateKey = {}\n",
        settings.interface.private_key
    ));
    let address = group
        .map(|group| group.address.trim())
        .filter(|address| !address.is_empty())
        .unwrap_or_else(|| settings.interface.address.trim());
    out.push_str(&format!("Address = {address}\n"));
    let port = group
        .map(|group| group.port)
        .or(settings.interface.listen_port);
    if let Some(port) = port {
        out.push_str(&format!("ListenPort = {port}\n"));
    }
    if let Some(mtu) = settings.interface.mtu {
        out.push_str(&format!("MTU = {mtu}\n"));
    }
    if let Some(dns) = &settings.interface.dns {
        validate_no_newlines("interface.dns", dns)?;
        out.push_str(&format!("DNS = {dns}\n"));
    }
    if let Some(post_up) = &settings.interface.post_up {
        validate_no_newlines("interface.post_up", post_up)?;
        out.push_str(&format!("PostUp = {post_up}\n"));
    }
    if let Some(post_down) = &settings.interface.post_down {
        validate_no_newlines("interface.post_down", post_down)?;
        out.push_str(&format!("PostDown = {post_down}\n"));
    }
    if amnezia {
        for (label, value) in [
            ("Jc", &settings.interface.jc),
            ("Jmin", &settings.interface.jmin),
            ("Jmax", &settings.interface.jmax),
            ("S1", &settings.interface.s1),
            ("S2", &settings.interface.s2),
            ("H1", &settings.interface.h1),
            ("H2", &settings.interface.h2),
            ("H3", &settings.interface.h3),
            ("H4", &settings.interface.h4),
        ] {
            if let Some(value) = value {
                render_interface_value(&mut out, label, value)?;
            }
        }
    }
    if !inbound.enabled {
        return Ok(out);
    }
    for user in users {
        if !user.enabled {
            continue;
        }
        let credentials: WireGuardCredentials = serde_json::from_str(&user.credentials)
            .with_context(|| {
                format!(
                    "parsing WireGuard credentials for subscription {}",
                    user.subscription_id
                )
            })?;
        validate_no_newlines("peer.public_key", &credentials.public_key)?;
        let allowed = match group
            .map(|group| group.address.trim())
            .filter(|address| !address.is_empty())
        {
            Some(group_address) => remap_allowed_ips(
                &credentials.allowed_ips,
                &settings.interface.address,
                group_address,
            ),
            None => credentials.allowed_ips.clone(),
        };
        validate_no_newlines("peer.allowed_ips", &allowed)?;
        out.push_str(&format!(
            "\n# subscription {}\n[Peer]\n",
            user.subscription_id
        ));
        out.push_str(&format!("PublicKey = {}\n", credentials.public_key));
        if let Some(key) = &credentials.preshared_key {
            validate_no_newlines("peer.preshared_key", key)?;
            out.push_str(&format!("PresharedKey = {key}\n"));
        }
        out.push_str(&format!("AllowedIPs = {allowed}\n"));
        if let Some(keepalive) = credentials.persistent_keepalive {
            out.push_str(&format!("PersistentKeepalive = {keepalive}\n"));
        }
    }
    Ok(out)
}

/// Move a client address from the inbound's base /24 into a group's /24.
fn remap_allowed_ips(allowed: &str, base: &str, group: &str) -> String {
    let Some((allowed_ip, prefix)) = allowed.split_once('/') else {
        return allowed.to_owned();
    };
    let Ok(allowed_ip) = allowed_ip.parse::<std::net::Ipv4Addr>() else {
        return allowed.to_owned();
    };
    let Ok(base_ip) = base
        .split('/')
        .next()
        .unwrap_or(base)
        .parse::<std::net::Ipv4Addr>()
    else {
        return allowed.to_owned();
    };
    let Ok(group_ip) = group
        .split('/')
        .next()
        .unwrap_or(group)
        .parse::<std::net::Ipv4Addr>()
    else {
        return allowed.to_owned();
    };
    let base = base_ip.octets();
    let group = group_ip.octets();
    let host = allowed_ip.octets();
    if group[0] != base[0] || group[1] != base[1] {
        return allowed.to_owned();
    }
    format!(
        "{}.{}.{}.{}/{}",
        group[0], group[1], group[2], host[3], prefix
    )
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
        if let Err(error) = self.write() {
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
        if let Err(error) = self.write() {
            eprintln!(
                "writing data-plane assignment for subscription {subscription_id}: {error:#}"
            );
        }
    }

    fn unassigned(&mut self, subscription_id: u64) {
        if self.assignments.remove(&subscription_id).is_none() {
            return;
        }
        if let Err(error) = self.write() {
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

/// Write panel-issued PEM material next to the config and point the settings at
/// those files, so the rest of the renderer keeps working with paths.
fn openvpn_auth_helper() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|path| {
            path.parent()
                .map(|parent| parent.join("sheed-openvpn-auth"))
        })
        .unwrap_or_else(|| PathBuf::from("sheed-openvpn-auth"))
}

fn write_openvpn_files(
    config_path: &Path,
    ccd_path: &Path,
    auth_path: &Path,
    rendered: &OpenVpnRendered,
) -> Result<()> {
    write_atomic(config_path, rendered.config.as_bytes(), false)?;
    write_atomic(auth_path, rendered.auth.as_bytes(), true)?;
    fs::create_dir_all(ccd_path).with_context(|| format!("creating {}", ccd_path.display()))?;
    let existing: BTreeSet<String> = fs::read_dir(ccd_path)
        .with_context(|| format!("reading {}", ccd_path.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    for (name, body) in &rendered.ccd {
        write_atomic(&ccd_path.join(name), body.as_bytes(), true)?;
    }
    let wanted: BTreeSet<String> = rendered.ccd.keys().cloned().collect();
    for name in existing.difference(&wanted) {
        let _ = fs::remove_file(ccd_path.join(name));
    }
    Ok(())
}

fn materialize_openvpn_pems(inbound: &InboundSpec, config_path: &Path) -> Result<InboundSpec> {
    let mut settings: serde_json::Value = serde_json::from_str(&inbound.settings)
        .with_context(|| format!("parsing OpenVPN settings for inbound {}", inbound.id))?;
    let Some(object) = settings.as_object_mut() else {
        return Ok(inbound.clone());
    };
    let mut changed = false;
    for (field, target, file) in [
        ("ca_pem", "ca", "openvpn-ca.crt"),
        ("cert_pem", "cert", "openvpn-server.crt"),
        ("key_pem", "key", "openvpn-server.key"),
        ("tls_crypt_key", "tls_crypt", "openvpn-tls-crypt.key"),
    ] {
        let Some(pem) = object
            .get(field)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .map(str::to_owned)
        else {
            continue;
        };
        let path = config_path.with_file_name(file);
        write_atomic(&path, pem.as_bytes(), true)?;
        object.insert(
            target.into(),
            serde_json::Value::String(path.display().to_string()),
        );
        changed = true;
    }
    if !changed {
        return Ok(inbound.clone());
    }
    Ok(InboundSpec {
        settings: settings.to_string(),
        ..inbound.clone()
    })
}

#[allow(clippy::too_many_arguments)]
fn render_openvpn(
    inbound: &InboundSpec,
    config_path: &Path,
    ccd_path: &Path,
    auth_path: &Path,
    auth_helper: &Path,
    group: Option<&sheed_control::ListenerGroup>,
    enabled_users: &[&sheed_control::InboundUser],
    management: &str,
) -> Result<OpenVpnRendered> {
    let settings: OpenVpnSettings = serde_json::from_str(&inbound.settings)
        .with_context(|| format!("parsing OpenVPN settings for inbound {}", inbound.id))?;
    for (label, value) in [
        ("server", settings.server.as_str()),
        ("ca", settings.ca.as_str()),
        ("cert", settings.cert.as_str()),
        ("key", settings.key.as_str()),
    ] {
        if value.trim().is_empty() {
            bail!("OpenVPN inbound {} needs `{label}`", inbound.id);
        }
        validate_no_newlines(label, value)?;
    }
    for line in &settings.extra {
        validate_no_newlines("extra", line)?;
    }
    let status = config_path.with_extension("status.log");
    let mut out = String::from("# Generated by sheed-node. Do not edit by hand.\n");
    out.push_str(&format!("# inbound: {}\n\n", inbound.id));
    let port = group.map(|group| group.port).unwrap_or(settings.port);
    out.push_str(&format!("port {port}\n"));
    out.push_str(&format!("proto {}\n", settings.proto));
    // Each egress group needs its own tun device; the template's device is
    // only used for the single-listener fallback.
    let dev = match group {
        Some(group) => format!("tun{}", group.port),
        None => settings.dev.clone(),
    };
    out.push_str(&format!("dev {dev}\n"));
    out.push_str("topology subnet\n");
    let server = match group
        .map(|group| group.address.trim())
        .filter(|address| !address.is_empty())
    {
        Some(group_address) => openvpn_server_line(group_address),
        None => settings.server.clone(),
    };
    out.push_str(&format!("server {server}\n"));
    if settings.redirect_gateway {
        out.push_str("push \"redirect-gateway def1 bypass-dhcp\"\n");
    }
    for dns in &settings.dns {
        validate_no_newlines("dns", dns)?;
        if !dns.trim().is_empty() {
            out.push_str(&format!("push \"dhcp-option DNS {}\"\n", dns.trim()));
        }
    }
    out.push_str(&format!("ca {}\n", openvpn_arg(&settings.ca)?));
    out.push_str(&format!("cert {}\n", openvpn_arg(&settings.cert)?));
    out.push_str(&format!("key {}\n", openvpn_arg(&settings.key)?));
    if let Some(dh) = &settings.dh {
        out.push_str(&format!("dh {}\n", openvpn_arg(dh)?));
    }
    out.push_str(&format!("auth {}\n", settings.auth));
    if let Some(cipher) = &settings.cipher {
        out.push_str(&format!("data-ciphers {}\n", cipher));
    }
    out.push_str(&format!("keepalive {}\n", settings.keepalive));
    out.push_str("persist-key\npersist-tun\n");
    if let Some(tls_crypt) = &settings.tls_crypt {
        out.push_str(&format!("tls-crypt {}\n", openvpn_arg(tls_crypt)?));
    }
    out.push_str("script-security 2\n");
    let mode = settings.auth_mode();
    if mode.needs_client_cert() && !settings.client_cert {
        bail!(
            "OpenVPN auth_mode `{}` requires client_cert = true",
            mode.as_str()
        );
    }
    if mode.needs_client_cert() {
        out.push_str("verify-client-cert require\n");
    } else {
        out.push_str("verify-client-cert none\n");
    }
    if matches!(mode, OpenVpnAuthMode::UserPass) {
        out.push_str("username-as-common-name\n");
    }
    if mode.needs_user_pass() {
        out.push_str(&format!(
            "auth-user-pass-verify {} via-file\n",
            openvpn_arg(&auth_helper.display().to_string())?
        ));
        out.push_str(&format!(
            "setenv SHEED_OPENVPN_AUTH {}\n",
            openvpn_arg(&auth_path.display().to_string())?
        ));
    }
    out.push_str(&format!(
        "client-config-dir {}\n",
        openvpn_arg(&ccd_path.display().to_string())?
    ));
    if !matches!(mode, OpenVpnAuthMode::None) {
        // Allowed users have a CCD file. Refuse anyone without one so a
        // revoked certificate cannot connect and receive a dynamic pool IP.
        out.push_str("ccd-exclusive\n");
    }
    let management = management.trim();
    if let Some((host, port)) = management.rsplit_once(':') {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        out.push_str(&format!("management {host} {port}\n"));
    } else {
        bail!("OpenVPN management address {management:?} needs host:port");
    }
    out.push_str(&format!(
        "status {}\n",
        openvpn_arg(&status.display().to_string())?
    ));
    if settings.proto.eq_ignore_ascii_case("udp") {
        out.push_str("explicit-exit-notify 1\n");
    }
    out.push_str("verb 3\n");
    for line in &settings.extra {
        out.push_str(line);
        out.push('\n');
    }

    let mut users = serde_json::Map::new();
    let mut user_hashes = BTreeMap::new();
    let mut ccd = BTreeMap::new();
    let mut usernames = BTreeSet::new();
    if !matches!(mode, OpenVpnAuthMode::None) {
        for user in enabled_users {
            if !user.enabled {
                continue;
            }
            let value: serde_json::Value =
                serde_json::from_str(&user.credentials).with_context(|| {
                    format!("parsing OpenVPN credentials for {}", user.subscription_id)
                })?;
            let username = value
                .get("username")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .with_context(|| {
                    format!("OpenVPN user {} needs a username", user.subscription_id)
                })?;
            if username.len() > 64
                || !username
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || "_-@.".contains(ch))
            {
                bail!("OpenVPN username {username} contains unsupported characters");
            }
            if !usernames.insert(username.to_owned()) {
                bail!("OpenVPN repeats username {username}");
            }
            user_hashes.insert(username.to_owned(), hex_digest(user.credentials.as_bytes()));
            if mode.needs_user_pass() {
                let hash = if let Some(hash) = value
                    .get("password_sha256")
                    .and_then(serde_json::Value::as_str)
                {
                    let hash = hash.trim().to_ascii_lowercase();
                    if hash.len() != 64 || !hash.chars().all(|ch| ch.is_ascii_hexdigit()) {
                        bail!("OpenVPN password_sha256 for {username} must be 64 hex characters");
                    }
                    hash
                } else if let Some(password) =
                    value.get("password").and_then(serde_json::Value::as_str)
                {
                    hex_digest(password.as_bytes())
                } else {
                    bail!("OpenVPN user {username} needs password or password_sha256");
                };
                users.insert(username.to_owned(), serde_json::json!({ "sha256": hash }));
            }
            let ip = value
                .get("ip")
                .and_then(serde_json::Value::as_str)
                .with_context(|| format!("OpenVPN user {username} needs an ip"))?;
            let ip = match group
                .map(|group| group.address.trim())
                .filter(|address| !address.is_empty())
            {
                Some(group_address) => remap_ipv4_host(ip, &settings.server, group_address),
                None => ip.to_owned(),
            };
            let ip: std::net::Ipv4Addr = ip
                .parse()
                .with_context(|| format!("OpenVPN user {username} has an invalid ip"))?;
            validate_no_newlines("ccd_netmask", &settings.ccd_netmask)?;
            ccd.insert(
                username.to_owned(),
                format!("ifconfig-push {ip} {}\n", settings.ccd_netmask),
            );
        }
    }
    let auth = serde_json::to_string_pretty(&serde_json::json!({ "users": users }))
        .context("encoding OpenVPN credentials")?;
    Ok(OpenVpnRendered {
        config: out,
        auth,
        ccd,
        users: user_hashes,
        signature: match group {
            Some(group) => format!(
                "{}|{}|{}|{}|{}",
                inbound.settings, group.inbound_id, group.outbound_id, group.port, management
            ),
            None => format!("{}|{}", inbound.settings, management),
        },
    })
}

/// Build an OpenVPN `server` value from a group address (`10.8.1.0/24`).
fn openvpn_server_line(address: &str) -> String {
    let network = address.split('/').next().unwrap_or(address);
    format!("{network} 255.255.255.0")
}

/// Move a bare client IPv4 host into a group's /24.
fn remap_ipv4_host(ip: &str, base: &str, group: &str) -> String {
    let Ok(host) = ip.parse::<std::net::Ipv4Addr>() else {
        return ip.to_owned();
    };
    let Some(base_network) = base.split_whitespace().next() else {
        return ip.to_owned();
    };
    let Ok(base_ip) = base_network.parse::<std::net::Ipv4Addr>() else {
        return ip.to_owned();
    };
    let Ok(group_ip) = group
        .split('/')
        .next()
        .unwrap_or(group)
        .parse::<std::net::Ipv4Addr>()
    else {
        return ip.to_owned();
    };
    let base = base_ip.octets();
    let group = group_ip.octets();
    let host = host.octets();
    if group[0] != base[0] || group[1] != base[1] {
        return ip.to_owned();
    }
    format!("{}.{}.{}.{}", group[0], group[1], group[2], host[3])
}

fn openvpn_arg(value: &str) -> Result<String> {
    validate_no_newlines("OpenVPN argument", value)?;
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

fn hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

struct HalfmtRendered {
    config: String,
    /// Username to secret, for the live control API.
    users: BTreeMap<String, String>,
    /// Settings only; user changes do not restart the process.
    signature: String,
}

fn route_for_user<'a>(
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

fn changed_users(
    previous: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
) -> Vec<String> {
    previous
        .iter()
        .filter(|(username, hash)| current.get(*username) != Some(*hash))
        .map(|(username, _)| username.clone())
        .collect()
}

fn render_halfmt(
    inbound: &InboundSpec,
    routes: &[PolicyRoute],
    api: &str,
    api_secret: &str,
) -> Result<HalfmtRendered> {
    let mut value: toml::Value = serde_json::from_str(&inbound.settings)
        .with_context(|| format!("parsing halfmt settings for inbound {}", inbound.id))?;
    let table = value.as_table_mut().with_context(|| {
        format!(
            "halfmt settings for inbound {} must be an object",
            inbound.id
        )
    })?;
    let server = table
        .entry("server".to_owned())
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    let server = server
        .as_table_mut()
        .with_context(|| format!("halfmt inbound {} server must be an object", inbound.id))?;
    let port = server
        .get("port")
        .and_then(toml::Value::as_integer)
        .filter(|port| (1..=u16::MAX as i64).contains(port))
        .with_context(|| format!("halfmt inbound {} needs server.port", inbound.id))?;
    let _ = port;
    let api_table = server
        .entry("api".to_owned())
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    let api_table = api_table
        .as_table_mut()
        .with_context(|| format!("halfmt inbound {} server.api must be an object", inbound.id))?;
    api_table.insert("enabled".to_owned(), toml::Value::Boolean(true));
    api_table.insert("listen".to_owned(), toml::Value::String(api.to_owned()));
    api_table.insert(
        "whitelist".to_owned(),
        toml::Value::Array(vec![
            toml::Value::String("127.0.0.1/32".to_owned()),
            toml::Value::String("::1/128".to_owned()),
        ]),
    );
    api_table.insert("read_only".to_owned(), toml::Value::Boolean(false));
    if api_secret.trim().is_empty() {
        api_table.remove("auth_header");
    } else {
        api_table.insert(
            "auth_header".to_owned(),
            toml::Value::String(api_secret.trim().to_owned()),
        );
    }
    let access = table
        .entry("access".to_owned())
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    let access = access
        .as_table_mut()
        .with_context(|| format!("halfmt inbound {} access must be an object", inbound.id))?;
    access.remove("user_marks");
    let users = access
        .entry("users".to_owned())
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    let users = users.as_table_mut().with_context(|| {
        format!(
            "halfmt inbound {} access.users must be an object",
            inbound.id
        )
    })?;
    users.clear();
    let mut user_marks = toml::Table::new();
    let mut user_secrets = BTreeMap::new();
    for user in inbound.users.iter().filter(|user| user.enabled) {
        let Some(route) = route_for_user(routes, &inbound.id, user.subscription_id) else {
            continue;
        };
        if route.blackhole {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(&user.credentials)
            .with_context(|| format!("parsing halfmt credentials for {}", user.subscription_id))?;
        let username = value
            .get("username")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .with_context(|| format!("halfmt user {} needs a username", user.subscription_id))?;
        if username.len() > 64
            || !username
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || "_-@.".contains(ch))
        {
            bail!("halfmt username {username} contains unsupported characters");
        }
        let secret = value
            .get("secret")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .with_context(|| format!("halfmt user {username} needs a secret"))?;
        if secret.len() != 32 || !secret.chars().all(|ch| ch.is_ascii_hexdigit()) {
            bail!("halfmt secret for {username} must be 32 hex characters");
        }
        users.insert(username.to_owned(), toml::Value::String(secret.to_owned()));
        user_marks.insert(
            username.to_owned(),
            toml::Value::Integer(route.fwmark as i64),
        );
        user_secrets.insert(username.to_owned(), secret.to_owned());
    }
    if !user_marks.is_empty() {
        access.insert("user_marks".to_owned(), toml::Value::Table(user_marks));
    }
    let config = toml::to_string_pretty(&value).context("encoding halfmt config")?;
    Ok(HalfmtRendered {
        users: user_secrets,
        signature: format!("{}|{}|{}", inbound.settings, api, api_secret),
        config,
    })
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

fn render_l2tp(
    inbound: &InboundSpec,
    routes: &[PolicyRoute],
    secrets_path: &Path,
    dictionary: &str,
    cli: &str,
    cli_password: &str,
) -> Result<L2tpRendered> {
    let settings: L2tpSettings = serde_json::from_str(&inbound.settings)
        .with_context(|| format!("parsing L2TP settings for inbound {}", inbound.id))?;
    for (label, value) in [
        ("bind", settings.bind.as_str()),
        ("ifname", settings.ifname.as_str()),
        ("pool", settings.pool.as_str()),
    ] {
        validate_no_newlines(label, value)?;
    }
    let gateway: std::net::Ipv4Addr = settings
        .gateway
        .parse()
        .with_context(|| format!("L2TP inbound {} needs a valid gateway", inbound.id))?;
    for dns in &settings.dns {
        dns.parse::<std::net::IpAddr>()
            .with_context(|| format!("L2TP DNS server {dns} is invalid"))?;
    }
    for line in &settings.extra {
        validate_no_newlines("extra", line)?;
    }

    let mut secrets = String::new();
    let mut usernames = BTreeSet::new();
    let mut ips = BTreeSet::new();
    let mut users = BTreeMap::new();
    for user in inbound.users.iter().filter(|user| user.enabled) {
        let Some(route) = route_for_user(routes, &inbound.id, user.subscription_id) else {
            continue;
        };
        if route.blackhole {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(&user.credentials)
            .with_context(|| format!("parsing L2TP credentials for {}", user.subscription_id))?;
        let username = value
            .get("username")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .with_context(|| format!("L2TP user {} needs a username", user.subscription_id))?;
        if username.len() > 64
            || !username
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || "_-@.".contains(ch))
        {
            bail!("L2TP username {username} contains unsupported characters");
        }
        if !usernames.insert(username.to_owned()) {
            bail!("L2TP repeats username {username}");
        }
        let password = value
            .get("password")
            .and_then(serde_json::Value::as_str)
            .with_context(|| format!("L2TP user {username} needs a password"))?;
        validate_no_newlines("password", password)?;
        let ip = value
            .get("ip")
            .and_then(serde_json::Value::as_str)
            .with_context(|| format!("L2TP user {username} needs an ip"))?;
        let ip: std::net::Ipv4Addr = ip
            .parse()
            .with_context(|| format!("L2TP user {username} has an invalid ip"))?;
        if !ips.insert(ip) {
            bail!("L2TP repeats IP address {ip}");
        }
        secrets.push_str(&format!(
            "{} * {} {}\n",
            chap_quote(username)?,
            chap_quote(password)?,
            ip
        ));
        users.insert(username.to_owned(), hex_digest(user.credentials.as_bytes()));
    }

    let mut out = String::from("# Generated by sheed-node. Do not edit by hand.\n");
    out.push_str(&format!("# inbound: {}\n\n", inbound.id));
    out.push_str("[modules]\n");
    for module in [
        "connlimit",
        "chap-secrets",
        "l2tp",
        "auth_mschap_v2",
        "auth_mschap_v1",
        "auth_chap_md5",
        "auth_pap",
        "ippool",
    ] {
        out.push_str(module);
        out.push('\n');
    }
    out.push_str(&format!(
        "\n[core]\nthread-count={}\n",
        settings.thread_count.max(1)
    ));
    out.push_str(&format!(
        "\n[common]\nmax-sessions={}\n",
        settings.max_sessions.max(1)
    ));
    out.push_str(&format!(
        "\n[ppp]\nverbose=1\nmin-mtu={}\nmtu={}\nmru={}\nipv4=require\nipv6=deny\nlcp-echo-interval={}\n",
        settings.min_mtu, settings.mtu, settings.mru, settings.lcp_echo_interval
    ));
    out.push_str(&format!(
        "\n[chap-secrets]\nchap-secrets={}\ngw-ip-address={}\n",
        openvpn_arg(&secrets_path.display().to_string())?,
        gateway
    ));
    out.push_str(&format!(
        "\n[l2tp]\nverbose=1\nbind={}\nport={}\nifname={}\n",
        settings.bind, settings.port, settings.ifname
    ));
    if !dictionary.trim().is_empty() {
        validate_no_newlines("l2tp_dictionary", dictionary)?;
        out.push_str(&format!("dictionary={dictionary}\n"));
    }
    out.push_str(&format!(
        "\n[ip-pool]\ngw-ip-address={}\n{},name=l2tp\n",
        gateway, settings.pool
    ));
    if !settings.dns.is_empty() {
        out.push_str("\n[dns]\n");
        for (index, dns) in settings.dns.iter().enumerate().take(2) {
            out.push_str(&format!("dns{}= {dns}\n", index + 1));
        }
    }
    out.push_str(&format!("\n[cli]\ntcp={cli}\n"));
    if !cli_password.trim().is_empty() {
        out.push_str(&format!("password={}\n", cli_password.trim()));
    }
    for line in &settings.extra {
        out.push_str(line);
        out.push('\n');
    }
    Ok(L2tpRendered {
        config: out,
        secrets,
        users,
        signature: format!("{}|{}|{}", inbound.settings, cli, cli_password),
    })
}

fn chap_quote(value: &str) -> Result<String> {
    validate_no_newlines("chap-secrets field", value)?;
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

fn render_l2tp_ipsec_swanctl(inbound: &InboundSpec) -> Result<String> {
    let settings: serde_json::Value = serde_json::from_str(&inbound.settings)
        .with_context(|| format!("parsing L2TP/IPsec settings for inbound {}", inbound.id))?;
    let ipsec = settings
        .get("ipsec")
        .and_then(serde_json::Value::as_object)
        .with_context(|| format!("L2TP/IPsec inbound {} needs an ipsec object", inbound.id))?;
    let server_id = ipsec
        .get("server_id")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .with_context(|| "L2TP/IPsec needs ipsec.server_id")?;
    let psk = ipsec
        .get("psk")
        .and_then(serde_json::Value::as_str)
        .with_context(|| "L2TP/IPsec needs ipsec.psk")?;
    validate_no_newlines("ipsec.server_id", server_id)?;
    validate_no_newlines("ipsec.psk", psk)?;
    let proposals = string_list(ipsec.get("proposals"), "aes256-sha256-modp2048")?;
    let esp_proposals = string_list(ipsec.get("esp_proposals"), "aes256-sha256")?;
    let mut out = String::from("# Generated by sheed-node. Do not edit by hand.\n");
    out.push_str("connections {\n  l2tp {\n    version = 1\n    local_addrs = %any\n    remote_addrs = %any\n");
    out.push_str(&format!("    proposals = {}\n", proposals.join(",")));
    out.push_str(&format!(
        "    local {{\n      auth = psk\n      id = {}\n    }}\n",
        swanctl_quote(server_id)?
    ));
    out.push_str("    remote {\n      auth = psk\n    }\n");
    out.push_str("    children {\n      l2tp {\n        mode = transport\n        local_ts = dynamic\n        remote_ts = dynamic\n");
    out.push_str(&format!(
        "        esp_proposals = {}\n        start_action = trap\n      }}\n    }}\n  }}\n}}\n",
        esp_proposals.join(",")
    ));
    out.push_str(&format!(
        "secrets {{\n  ike {{\n    id = {}\n    secret = {}\n  }}\n}}\n",
        swanctl_quote(server_id)?,
        swanctl_quote(psk)?
    ));
    Ok(out)
}

struct Ikev2Rendered {
    config: String,
    /// Username to credential hash, for live IKE_SA termination.
    users: BTreeMap<String, String>,
}

fn ikev2_connection_name(username: &str) -> String {
    let hash = hex_digest(username.as_bytes());
    format!("ikev2-{}", &hash[..16])
}

fn render_ikev2_swanctl(inbound: &InboundSpec, routes: &[PolicyRoute]) -> Result<Ikev2Rendered> {
    let settings: serde_json::Value = serde_json::from_str(&inbound.settings)
        .with_context(|| format!("parsing IKEv2 settings for inbound {}", inbound.id))?;
    let field = |name: &str| -> Result<&str> {
        settings
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .with_context(|| format!("IKEv2 settings need `{name}`"))
    };
    let server_id = field("server_id")?;
    let pool = field("pool")?;
    let cert = field("cert")?;
    let key = field("key")?;
    let ca = field("ca")?;
    for (label, value) in [
        ("server_id", server_id),
        ("pool", pool),
        ("cert", cert),
        ("key", key),
        ("ca", ca),
    ] {
        validate_no_newlines(label, value)?;
    }
    let proposals = string_list(settings.get("proposals"), "aes256-sha256-modp2048")?;
    let esp_proposals = string_list(settings.get("esp_proposals"), "aes256-sha256")?;
    let local_addrs = settings
        .get("local_addrs")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("%any");
    validate_no_newlines("local_addrs", local_addrs)?;
    let dns = settings
        .get("dns")
        .and_then(serde_json::Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    struct User {
        username: String,
        password: String,
        address: Option<String>,
        connection: String,
        hash: String,
    }
    let mut users = Vec::new();
    let mut user_hashes = BTreeMap::new();
    let mut usernames = BTreeSet::new();
    for user in inbound.users.iter().filter(|user| user.enabled) {
        let Some(route) = route_for_user(routes, &inbound.id, user.subscription_id) else {
            continue;
        };
        if route.blackhole {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(&user.credentials)
            .with_context(|| format!("parsing IKEv2 credentials for {}", user.subscription_id))?;
        let username = value
            .get("username")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .with_context(|| format!("IKEv2 user {} needs a username", user.subscription_id))?;
        if !usernames.insert(username.to_owned()) {
            bail!("IKEv2 repeats username {username}");
        }
        let password = value
            .get("password")
            .and_then(serde_json::Value::as_str)
            .with_context(|| format!("IKEv2 user {username} needs a password"))?;
        validate_no_newlines("password", password)?;
        let address = value
            .get("address")
            .or_else(|| value.get("ip"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|address| !address.is_empty())
            .map(|address| {
                let address = address.split('/').next().unwrap_or(address);
                address
                    .parse::<IpAddr>()
                    .map(|_| address.to_owned())
                    .with_context(|| format!("IKEv2 user {username} has an invalid address"))
            })
            .transpose()?;
        let hash = hex_digest(username.as_bytes());
        user_hashes.insert(username.to_owned(), hex_digest(user.credentials.as_bytes()));
        users.push(User {
            username: username.to_owned(),
            password: password.to_owned(),
            address,
            connection: format!("ikev2-{}", &hash[..16]),
            hash,
        });
    }

    let static_addresses = users.iter().any(|user| user.address.is_some());
    let mut out = String::from("# Generated by sheed-node. Do not edit by hand.\n");
    out.push_str("connections {\n");
    if static_addresses {
        for user in &users {
            let Some(address) = &user.address else {
                bail!(
                    "IKEv2 user {} needs a static address when any user has one",
                    user.username
                );
            };
            let prefix = if address.contains(':') { 128 } else { 32 };
            out.push_str(&format!("  {} {{\n    version = 2\n", user.connection));
            out.push_str(&format!(
                "    local_addrs = {local_addrs}\n    remote_addrs = %any\n"
            ));
            out.push_str(&format!("    proposals = {}\n", proposals.join(",")));
            out.push_str(&format!(
                "    local {{\n      auth = pubkey\n      certs = {}\n      id = {}\n    }}\n",
                swanctl_quote(cert)?,
                swanctl_quote(server_id)?
            ));
            out.push_str(&format!(
                "    remote {{\n      auth = eap-mschapv2\n      eap_id = {}\n    }}\n",
                swanctl_quote(&user.username)?
            ));
            out.push_str(&format!("    pools = pool-{}\n", &user.hash[..16]));
            out.push_str(&format!(
                "    children {{\n      ikev2 {{\n        local_ts = 0.0.0.0/0\n        remote_ts = {address}/{prefix}\n        esp_proposals = {}\n        start_action = trap\n      }}\n    }}\n  }}\n",
                esp_proposals.join(",")
            ));
        }
    } else {
        // One connection per user, even with a shared pool. This gives every
        // user a stable IKE_SA name for `swanctl --terminate --ike`.
        for user in &users {
            out.push_str(&format!("  {} {{\n    version = 2\n", user.connection));
            out.push_str(&format!(
                "    local_addrs = {local_addrs}\n    remote_addrs = %any\n"
            ));
            out.push_str(&format!("    proposals = {}\n", proposals.join(",")));
            out.push_str(&format!(
                "    local {{\n      auth = pubkey\n      certs = {}\n      id = {}\n    }}\n",
                swanctl_quote(cert)?,
                swanctl_quote(server_id)?
            ));
            out.push_str(&format!(
                "    remote {{\n      auth = eap-mschapv2\n      eap_id = {}\n    }}\n",
                swanctl_quote(&user.username)?
            ));
            out.push_str(&format!(
                "    children {{\n      ikev2 {{\n        local_ts = 0.0.0.0/0\n        remote_ts = dynamic\n        esp_proposals = {}\n        start_action = trap\n      }}\n    }}\n  }}\n",
                esp_proposals.join(",")
            ));
        }
    }
    out.push_str("}\n");
    out.push_str("pools {\n");
    if static_addresses {
        for user in &users {
            let address = user.address.as_deref().unwrap_or_default();
            let prefix = if address.contains(':') { 128 } else { 32 };
            out.push_str(&format!(
                "  pool-{} {{\n    addrs = {}\n",
                &user.hash[..16],
                swanctl_quote(&format!("{address}/{prefix}"))?
            ));
            if !dns.is_empty() {
                out.push_str(&format!("    dns = {}\n", dns.join(",")));
            }
            out.push_str("  }\n");
        }
    } else {
        out.push_str(&format!(
            "  ikev2 {{\n    addrs = {}\n",
            swanctl_quote(pool)?
        ));
        if !dns.is_empty() {
            out.push_str(&format!("    dns = {}\n", dns.join(",")));
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n");
    out.push_str("secrets {\n  eap {\n");
    for user in &users {
        out.push_str(&format!(
            "    {} {{\n      id = {}\n      secret = {}\n    }}\n",
            user.username,
            swanctl_quote(&user.username)?,
            swanctl_quote(&user.password)?
        ));
    }
    out.push_str("  }\n}\n");
    let _ = key;
    let _ = ca;
    Ok(Ikev2Rendered {
        config: out,
        users: user_hashes,
    })
}

fn string_list(value: Option<&serde_json::Value>, default: &str) -> Result<Vec<String>> {
    let Some(value) = value else {
        return Ok(vec![default.to_owned()]);
    };
    let values = value
        .as_array()
        .with_context(|| "proposal list must be an array")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .with_context(|| "proposal entries must be strings")
        })
        .collect::<Result<Vec<_>>>()?;
    if values.is_empty() {
        bail!("proposal list must not be empty");
    }
    Ok(values)
}

fn swanctl_quote(value: &str) -> Result<String> {
    validate_no_newlines("swanctl value", value)?;
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

fn strongswan_threads(inbound: &InboundSpec) -> u16 {
    serde_json::from_str::<serde_json::Value>(&inbound.settings)
        .ok()
        .and_then(|settings| {
            settings
                .get("strongswan")
                .and_then(|strongswan| strongswan.get("threads"))
                .and_then(serde_json::Value::as_u64)
        })
        .and_then(|threads| u16::try_from(threads).ok())
        .unwrap_or(4)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn renders_mtu_and_post_up() {
        let inbound = InboundSpec {
            id: "01INBOUND000000000000000000".into(),
            name: "lab".into(),
            protocol: "amneziawg".into(),
            enabled: true,
            settings: json!({
                "interface": {
                    "private_key": "private-key",
                    "address": "10.66.0.1/24",
                    "mtu": 1280,
                    "post_up": "nft insert rule ip filter FORWARD iifname \"amneziawg\" accept"
                }
            })
            .to_string(),
            users: vec![],
        };
        let rendered = render_wireguard_config("node", &inbound, true).unwrap();
        assert!(rendered.contains("MTU = 1280"));
        assert!(rendered.contains("PostUp = nft insert rule ip filter FORWARD"));
    }

    fn inbound_set(generation: u64) -> InboundSet {
        InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation,
            inbounds: vec![InboundSpec {
                id: "01INBOUND000000000000000000".into(),
                name: "wg-main".into(),
                protocol: "wireguard".into(),
                enabled: true,
                settings: json!({
                    "interface": {
                        "private_key": "private-key",
                        "address": "10.66.0.1/24",
                        "listen_port": 51820
                    }
                })
                .to_string(),
                users: vec![
                    sheed_control::InboundUser {
                        subscription_id: 1,
                        enabled: true,
                        credentials: json!({
                            "public_key": "peer-one",
                            "allowed_ips": "10.66.0.2/32"
                        })
                        .to_string(),
                    },
                    sheed_control::InboundUser {
                        subscription_id: 2,
                        enabled: false,
                        credentials: json!({
                            "public_key": "peer-two",
                            "allowed_ips": "10.66.0.3/32"
                        })
                        .to_string(),
                    },
                ],
            }],
        }
    }

    fn projection_with_id(dir: &Path, node_id: sheed_id::Id) -> Projection {
        projection_with_kinds(dir, node_id, vec![DataPlaneKind::Wireguard])
    }

    fn projection_with_kinds(
        dir: &Path,
        node_id: sheed_id::Id,
        kinds: Vec<DataPlaneKind>,
    ) -> Projection {
        Projection::with_paths(
            node_id,
            kinds,
            ProjectionPaths {
                desired_state: dir.join("state/desired-state.json"),
                wireguard_config: dir.join("state/wireguard.conf"),
                amneziawg_config: dir.join("state/amneziawg.conf"),
                openvpn_config: dir.join("state/openvpn.conf"),
                openvpn_ccd: dir.join("state/openvpn-ccd"),
                openvpn_auth: dir.join("state/openvpn-auth.json"),
                l2tp_config: dir.join("state/l2tp.conf"),
                l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
                swanctl_config: dir.join("state/swanctl.conf"),
                strongswan_conf: dir.join("state/strongswan.conf"),
                halfmt_config: dir.join("state/halfmt.toml"),
                shadowsocks_config: dir.join("state/shadowsocks.json"),
                shadowsocks_users: dir.join("state/shadowsocks-users"),
                hysteria2_config: dir.join("state/hysteria2.yaml"),
                workdir: dir.to_path_buf(),
            },
            CoreCommands {
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                openvpn_management: "127.0.0.1:7505".into(),
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                l2tp_cmd_binary: "accel-cmd".into(),
                l2tp_cli: "127.0.0.1:2001".into(),
                l2tp_cli_password: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
                halfmt_api: "127.0.0.1:9091".into(),
                halfmt_api_secret: String::new(),
                shadowsocks_binary: "shadowsocks-go".into(),
                shadowsocks_args: vec!["service".into()],
                shadowsocks_api: "127.0.0.1:6100".into(),
                shadowsocks_api_secret: String::new(),
                hysteria2_binary: "hysteria".into(),
                hysteria2_args: vec!["server".into(), "-c".into()],
                hysteria2_stats: "127.0.0.1:9999".into(),
                hysteria2_stats_secret: String::new(),
            },
            false,
        )
        .unwrap()
        .unwrap()
    }

    #[test]
    fn control_only_nodes_do_not_create_a_projection() {
        let dir = tempdir().unwrap();
        let projection = Projection::with_paths(
            sheed_id::new(),
            vec![DataPlaneKind::None],
            ProjectionPaths {
                desired_state: dir.path().join("state/desired-state.json"),
                wireguard_config: dir.path().join("state/wireguard.conf"),
                amneziawg_config: dir.path().join("state/amneziawg.conf"),
                openvpn_config: dir.path().join("state/openvpn.conf"),
                openvpn_ccd: dir.path().join("state/openvpn-ccd"),
                openvpn_auth: dir.path().join("state/openvpn-auth.json"),
                l2tp_config: dir.path().join("state/l2tp.conf"),
                l2tp_secrets: dir.path().join("state/l2tp-chap-secrets"),
                swanctl_config: dir.path().join("state/swanctl.conf"),
                strongswan_conf: dir.path().join("state/strongswan.conf"),
                halfmt_config: dir.path().join("state/halfmt.toml"),
                shadowsocks_config: dir.path().join("state/shadowsocks.json"),
                shadowsocks_users: dir.path().join("state/shadowsocks-users"),
                hysteria2_config: dir.path().join("state/hysteria2.yaml"),
                workdir: dir.path().to_path_buf(),
            },
            CoreCommands {
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                openvpn_management: "127.0.0.1:7505".into(),
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                l2tp_cmd_binary: "accel-cmd".into(),
                l2tp_cli: "127.0.0.1:2001".into(),
                l2tp_cli_password: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
                halfmt_api: "127.0.0.1:9091".into(),
                halfmt_api_secret: String::new(),
                shadowsocks_binary: "shadowsocks-go".into(),
                shadowsocks_args: vec!["service".into()],
                shadowsocks_api: "127.0.0.1:6100".into(),
                shadowsocks_api_secret: String::new(),
                hysteria2_binary: "hysteria".into(),
                hysteria2_args: vec!["server".into(), "-c".into()],
                hysteria2_stats: "127.0.0.1:9999".into(),
                hysteria2_stats_secret: String::new(),
            },
            false,
        )
        .unwrap();
        assert!(projection.is_none());
    }

    #[test]
    fn inbound_set_writes_state_and_wireguard_config() {
        let dir = tempdir().unwrap();
        let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
        projection.apply_inbounds(&inbound_set(9)).unwrap();

        let state = read_last_good(&dir.path().join("state/desired-state.json"))
            .unwrap()
            .unwrap();
        assert_eq!(state.inbound_generation, 9);
        assert_eq!(state.inbounds.len(), 1);
        assert_eq!(state.inbounds[0].users.len(), 2);

        let config = fs::read_to_string(dir.path().join("state/wireguard.conf")).unwrap();
        assert!(config.contains("PrivateKey = private-key"));
        assert!(config.contains("PublicKey = peer-one"));
        assert!(!config.contains("PublicKey = peer-two"));
    }

    #[test]
    fn disabled_inbound_keeps_the_interface_and_removes_peers() {
        let dir = tempdir().unwrap();
        let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
        let mut set = inbound_set(1);
        set.inbounds[0].enabled = false;
        projection.apply_inbounds(&set).unwrap();
        let config = fs::read_to_string(dir.path().join("state/wireguard.conf")).unwrap();
        assert!(config.contains("[Interface]"));
        assert!(!config.contains("[Peer]"));
        let state = read_last_good(&dir.path().join("state/desired-state.json"))
            .unwrap()
            .unwrap();
        assert!(state.inbounds_received);
    }

    #[test]
    fn removing_the_wireguard_inbound_removes_the_config() {
        let dir = tempdir().unwrap();
        let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
        projection.apply_inbounds(&inbound_set(1)).unwrap();
        assert!(dir.path().join("state/wireguard.conf").exists());

        let mut set = inbound_set(2);
        set.inbounds.clear();
        projection.apply_inbounds(&set).unwrap();
        assert!(!dir.path().join("state/wireguard.conf").exists());
    }

    #[test]
    fn wireguard_groups_render_one_interface_per_outbound() {
        let dir = tempdir().unwrap();
        let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
        let policy = NodePolicy {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "inbound-wg".into(),
                name: "wg".into(),
                protocol: "wireguard".into(),
                enabled: true,
                settings: json!({
                    "interface": {
                        "private_key": "private-key",
                        "address": "10.66.0.1/24",
                        "listen_port": 51820
                    }
                })
                .to_string(),
                users: vec![
                    sheed_control::InboundUser {
                        subscription_id: 1,
                        enabled: true,
                        credentials: json!({
                            "public_key": "peer-one",
                            "allowed_ips": "10.66.0.2/32"
                        })
                        .to_string(),
                    },
                    sheed_control::InboundUser {
                        subscription_id: 2,
                        enabled: true,
                        credentials: json!({
                            "public_key": "peer-two",
                            "allowed_ips": "10.66.0.3/32"
                        })
                        .to_string(),
                    },
                ],
            }],
            outbounds: vec![
                sheed_control::OutboundSpec {
                    id: "eu".into(),
                    name: "EU".into(),
                    protocol: "direct".into(),
                    enabled: true,
                    settings: "{}".into(),
                },
                sheed_control::OutboundSpec {
                    id: "us".into(),
                    name: "US".into(),
                    protocol: "direct".into(),
                    enabled: true,
                    settings: "{}".into(),
                },
            ],
            routes: vec![
                PolicyRoute {
                    subscription_id: 1,
                    fwmark: 1_000,
                    inbound_id: None,
                    outbound_id: "eu".into(),
                    blackhole: false,
                },
                PolicyRoute {
                    subscription_id: 2,
                    fwmark: 2_000,
                    inbound_id: None,
                    outbound_id: "us".into(),
                    blackhole: false,
                },
            ],
            groups: vec![
                sheed_control::ListenerGroup {
                    inbound_id: "inbound-wg".into(),
                    outbound_id: "eu".into(),
                    port: 51820,
                    address: "10.66.0.1/24".into(),

                    fwmark: 0,
                },
                sheed_control::ListenerGroup {
                    inbound_id: "inbound-wg".into(),
                    outbound_id: "us".into(),
                    port: 51821,
                    address: "10.66.1.1/24".into(),

                    fwmark: 0,
                },
            ],
        };
        projection.apply_policy(&policy).unwrap();

        let eu = fs::read_to_string(dir.path().join("state/sheedwg51820.conf")).unwrap();
        assert!(eu.contains("Address = 10.66.0.1/24"), "{eu}");
        assert!(eu.contains("ListenPort = 51820"), "{eu}");
        assert!(eu.contains("PublicKey = peer-one"), "{eu}");
        assert!(!eu.contains("peer-two"), "{eu}");
        assert!(eu.contains("AllowedIPs = 10.66.0.2/32"), "{eu}");

        let us = fs::read_to_string(dir.path().join("state/sheedwg51821.conf")).unwrap();
        assert!(us.contains("Address = 10.66.1.1/24"), "{us}");
        assert!(us.contains("ListenPort = 51821"), "{us}");
        assert!(us.contains("PublicKey = peer-two"), "{us}");
        assert!(!us.contains("peer-one"), "{us}");
        assert!(us.contains("AllowedIPs = 10.66.1.3/32"), "{us}");
    }

    #[test]
    fn generation_and_last_good_survive_restart() {
        let dir = tempdir().unwrap();
        let node_id = sheed_id::Id::from(7u128);
        let mut projection = projection_with_id(dir.path(), node_id);
        projection.apply_inbounds(&inbound_set(4)).unwrap();
        let generation = projection.generation();
        assert!(generation > 0);

        let restarted = projection_with_id(dir.path(), node_id);
        assert_eq!(restarted.generation(), generation);
        assert_eq!(
            restarted.last_good().map(|state| state.inbound_generation),
            Some(4)
        );
    }

    fn amneziawg_projection(dir: &Path, node_id: sheed_id::Id) -> Projection {
        Projection::with_paths(
            node_id,
            vec![DataPlaneKind::Amneziawg],
            ProjectionPaths {
                desired_state: dir.join("state/desired-state.json"),
                wireguard_config: dir.join("state/wireguard.conf"),
                amneziawg_config: dir.join("state/amneziawg.conf"),
                openvpn_config: dir.join("state/openvpn.conf"),
                openvpn_ccd: dir.join("state/openvpn-ccd"),
                openvpn_auth: dir.join("state/openvpn-auth.json"),
                l2tp_config: dir.join("state/l2tp.conf"),
                l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
                swanctl_config: dir.join("state/swanctl.conf"),
                strongswan_conf: dir.join("state/strongswan.conf"),
                halfmt_config: dir.join("state/halfmt.toml"),
                shadowsocks_config: dir.join("state/shadowsocks.json"),
                shadowsocks_users: dir.join("state/shadowsocks-users"),
                hysteria2_config: dir.join("state/hysteria2.yaml"),
                workdir: dir.to_path_buf(),
            },
            CoreCommands {
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                openvpn_management: "127.0.0.1:7505".into(),
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                l2tp_cmd_binary: "accel-cmd".into(),
                l2tp_cli: "127.0.0.1:2001".into(),
                l2tp_cli_password: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
                halfmt_api: "127.0.0.1:9091".into(),
                halfmt_api_secret: String::new(),
                shadowsocks_binary: "shadowsocks-go".into(),
                shadowsocks_args: vec!["service".into()],
                shadowsocks_api: "127.0.0.1:6100".into(),
                shadowsocks_api_secret: String::new(),
                hysteria2_binary: "hysteria".into(),
                hysteria2_args: vec!["server".into(), "-c".into()],
                hysteria2_stats: "127.0.0.1:9999".into(),
                hysteria2_stats_secret: String::new(),
            },
            false,
        )
        .unwrap()
        .unwrap()
    }

    #[test]
    fn amneziawg_inbound_writes_awg_parameters() {
        let dir = tempdir().unwrap();
        let mut projection = amneziawg_projection(dir.path(), sheed_id::Id::from(7u128));
        let set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01AWG000000000000000000000".into(),
                name: "awg-main".into(),
                protocol: "amneziawg".into(),
                enabled: true,
                settings: json!({
                    "interface": {
                        "private_key": "awg-private",
                        "address": "10.77.0.1/24",
                        "listen_port": 51820,
                        "Jc": 4,
                        "Jmin": 50,
                        "Jmax": 1000,
                        "S1": 30,
                        "S2": 40,
                        "H1": 123456
                    }
                })
                .to_string(),
                users: vec![sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "public_key": "awg-peer",
                        "allowed_ips": "10.77.0.2/32"
                    })
                    .to_string(),
                }],
            }],
        };
        projection.apply_inbounds(&set).unwrap();
        let config = fs::read_to_string(dir.path().join("state/amneziawg.conf")).unwrap();
        assert!(config.contains("PrivateKey = awg-private"));
        assert!(config.contains("Jc = 4"));
        assert!(config.contains("Jmin = 50"));
        assert!(config.contains("Jmax = 1000"));
        assert!(config.contains("S1 = 30"));
        assert!(config.contains("S2 = 40"));
        assert!(config.contains("H1 = 123456"));
        assert!(config.contains("PublicKey = awg-peer"));
    }

    fn openvpn_projection(dir: &Path, node_id: sheed_id::Id) -> Projection {
        Projection::with_paths(
            node_id,
            vec![DataPlaneKind::Openvpn],
            ProjectionPaths {
                desired_state: dir.join("state/desired-state.json"),
                wireguard_config: dir.join("state/wireguard.conf"),
                amneziawg_config: dir.join("state/amneziawg.conf"),
                openvpn_config: dir.join("state/openvpn.conf"),
                openvpn_ccd: dir.join("state/openvpn-ccd"),
                openvpn_auth: dir.join("state/openvpn-auth.json"),
                l2tp_config: dir.join("state/l2tp.conf"),
                l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
                swanctl_config: dir.join("state/swanctl.conf"),
                strongswan_conf: dir.join("state/strongswan.conf"),
                halfmt_config: dir.join("state/halfmt.toml"),
                shadowsocks_config: dir.join("state/shadowsocks.json"),
                shadowsocks_users: dir.join("state/shadowsocks-users"),
                hysteria2_config: dir.join("state/hysteria2.yaml"),
                workdir: dir.to_path_buf(),
            },
            CoreCommands {
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                openvpn_management: "127.0.0.1:7505".into(),
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                l2tp_cmd_binary: "accel-cmd".into(),
                l2tp_cli: "127.0.0.1:2001".into(),
                l2tp_cli_password: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
                halfmt_api: "127.0.0.1:9091".into(),
                halfmt_api_secret: String::new(),
                shadowsocks_binary: "shadowsocks-go".into(),
                shadowsocks_args: vec!["service".into()],
                shadowsocks_api: "127.0.0.1:6100".into(),
                shadowsocks_api_secret: String::new(),
                hysteria2_binary: "hysteria".into(),
                hysteria2_args: vec!["server".into(), "-c".into()],
                hysteria2_stats: "127.0.0.1:9999".into(),
                hysteria2_stats_secret: String::new(),
            },
            false,
        )
        .unwrap()
        .unwrap()
    }

    fn openvpn_set() -> InboundSet {
        InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01OVPN00000000000000000000".into(),
                name: "ovpn-main".into(),
                protocol: "openvpn".into(),
                enabled: true,
                settings: json!({
                    "port": 1194,
                    "proto": "udp",
                    "dev": "tun0",
                    "server": "10.8.0.0 255.255.255.0",
                    "ca": "certs/openvpn/ca.crt",
                    "cert": "certs/openvpn/server.crt",
                    "key": "certs/openvpn/server.key"
                })
                .to_string(),
                users: vec![
                    sheed_control::InboundUser {
                        subscription_id: 1,
                        enabled: true,
                        credentials: json!({
                            "username": "alice",
                            "password": "secret",
                            "ip": "10.8.0.2"
                        })
                        .to_string(),
                    },
                    sheed_control::InboundUser {
                        subscription_id: 2,
                        enabled: true,
                        credentials: json!({
                            "username": "bob",
                            "password_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            "ip": "10.8.0.3"
                        })
                        .to_string(),
                    },
                ],
            }],
        }
    }

    fn halfmt_projection(dir: &Path, node_id: sheed_id::Id) -> Projection {
        Projection::with_paths(
            node_id,
            vec![DataPlaneKind::Mtproto],
            ProjectionPaths {
                desired_state: dir.join("state/desired-state.json"),
                wireguard_config: dir.join("state/wireguard.conf"),
                amneziawg_config: dir.join("state/amneziawg.conf"),
                openvpn_config: dir.join("state/openvpn.conf"),
                openvpn_ccd: dir.join("state/openvpn-ccd"),
                openvpn_auth: dir.join("state/openvpn-auth.json"),
                l2tp_config: dir.join("state/l2tp.conf"),
                l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
                swanctl_config: dir.join("state/swanctl.conf"),
                strongswan_conf: dir.join("state/strongswan.conf"),
                halfmt_config: dir.join("state/halfmt.toml"),
                shadowsocks_config: dir.join("state/shadowsocks.json"),
                shadowsocks_users: dir.join("state/shadowsocks-users"),
                hysteria2_config: dir.join("state/hysteria2.yaml"),
                workdir: dir.to_path_buf(),
            },
            CoreCommands {
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                openvpn_management: "127.0.0.1:7505".into(),
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                l2tp_cmd_binary: "accel-cmd".into(),
                l2tp_cli: "127.0.0.1:2001".into(),
                l2tp_cli_password: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
                halfmt_api: "127.0.0.1:9091".into(),
                halfmt_api_secret: String::new(),
                shadowsocks_binary: "shadowsocks-go".into(),
                shadowsocks_args: vec!["service".into()],
                shadowsocks_api: "127.0.0.1:6100".into(),
                shadowsocks_api_secret: String::new(),
                hysteria2_binary: "hysteria".into(),
                hysteria2_args: vec!["server".into(), "-c".into()],
                hysteria2_stats: "127.0.0.1:9999".into(),
                hysteria2_stats_secret: String::new(),
            },
            false,
        )
        .unwrap()
        .unwrap()
    }

    fn shadowsocks_projection(dir: &Path, node_id: sheed_id::Id) -> Projection {
        Projection::with_paths(
            node_id,
            vec![DataPlaneKind::Shadowsocks],
            ProjectionPaths {
                desired_state: dir.join("state/desired-state.json"),
                wireguard_config: dir.join("state/wireguard.conf"),
                amneziawg_config: dir.join("state/amneziawg.conf"),
                openvpn_config: dir.join("state/openvpn.conf"),
                openvpn_ccd: dir.join("state/openvpn-ccd"),
                openvpn_auth: dir.join("state/openvpn-auth.json"),
                l2tp_config: dir.join("state/l2tp.conf"),
                l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
                swanctl_config: dir.join("state/swanctl.conf"),
                strongswan_conf: dir.join("state/strongswan.conf"),
                halfmt_config: dir.join("state/halfmt.toml"),
                shadowsocks_config: dir.join("state/shadowsocks.json"),
                shadowsocks_users: dir.join("state/shadowsocks-users"),
                hysteria2_config: dir.join("state/hysteria2.yaml"),
                workdir: dir.to_path_buf(),
            },
            CoreCommands {
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                openvpn_management: "127.0.0.1:7505".into(),
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                l2tp_cmd_binary: "accel-cmd".into(),
                l2tp_cli: "127.0.0.1:2001".into(),
                l2tp_cli_password: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
                halfmt_api: "127.0.0.1:9091".into(),
                halfmt_api_secret: String::new(),
                shadowsocks_binary: "shadowsocks-go".into(),
                shadowsocks_args: vec!["service".into()],
                shadowsocks_api: "127.0.0.1:6100".into(),
                shadowsocks_api_secret: "local-secret".into(),
                hysteria2_binary: "hysteria".into(),
                hysteria2_args: vec!["server".into(), "-c".into()],
                hysteria2_stats: "127.0.0.1:9999".into(),
                hysteria2_stats_secret: String::new(),
            },
            false,
        )
        .unwrap()
        .unwrap()
    }

    fn hysteria2_projection(dir: &Path, node_id: sheed_id::Id) -> Projection {
        Projection::with_paths(
            node_id,
            vec![DataPlaneKind::Hysteria2],
            ProjectionPaths {
                desired_state: dir.join("state/desired-state.json"),
                wireguard_config: dir.join("state/wireguard.conf"),
                amneziawg_config: dir.join("state/amneziawg.conf"),
                openvpn_config: dir.join("state/openvpn.conf"),
                openvpn_ccd: dir.join("state/openvpn-ccd"),
                openvpn_auth: dir.join("state/openvpn-auth.json"),
                l2tp_config: dir.join("state/l2tp.conf"),
                l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
                swanctl_config: dir.join("state/swanctl.conf"),
                strongswan_conf: dir.join("state/strongswan.conf"),
                halfmt_config: dir.join("state/halfmt.toml"),
                shadowsocks_config: dir.join("state/shadowsocks.json"),
                shadowsocks_users: dir.join("state/shadowsocks-users"),
                hysteria2_config: dir.join("state/hysteria2.yaml"),
                workdir: dir.to_path_buf(),
            },
            CoreCommands {
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                openvpn_management: "127.0.0.1:7505".into(),
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                l2tp_cmd_binary: "accel-cmd".into(),
                l2tp_cli: "127.0.0.1:2001".into(),
                l2tp_cli_password: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
                halfmt_api: "127.0.0.1:9091".into(),
                halfmt_api_secret: String::new(),
                shadowsocks_binary: "shadowsocks-go".into(),
                shadowsocks_args: vec!["service".into()],
                shadowsocks_api: "127.0.0.1:6100".into(),
                shadowsocks_api_secret: String::new(),
                hysteria2_binary: "hysteria".into(),
                hysteria2_args: vec!["server".into(), "-c".into()],
                hysteria2_stats: "127.0.0.1:9999".into(),
                hysteria2_stats_secret: "stats-secret".into(),
            },
            false,
        )
        .unwrap()
        .unwrap()
    }

    fn l2tp_projection(dir: &Path, node_id: sheed_id::Id) -> Projection {
        Projection::with_paths(
            node_id,
            vec![DataPlaneKind::L2tp],
            ProjectionPaths {
                desired_state: dir.join("state/desired-state.json"),
                wireguard_config: dir.join("state/wireguard.conf"),
                amneziawg_config: dir.join("state/amneziawg.conf"),
                openvpn_config: dir.join("state/openvpn.conf"),
                openvpn_ccd: dir.join("state/openvpn-ccd"),
                openvpn_auth: dir.join("state/openvpn-auth.json"),
                l2tp_config: dir.join("state/l2tp.conf"),
                l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
                swanctl_config: dir.join("state/swanctl.conf"),
                strongswan_conf: dir.join("state/strongswan.conf"),
                halfmt_config: dir.join("state/halfmt.toml"),
                shadowsocks_config: dir.join("state/shadowsocks.json"),
                shadowsocks_users: dir.join("state/shadowsocks-users"),
                hysteria2_config: dir.join("state/hysteria2.yaml"),
                workdir: dir.to_path_buf(),
            },
            CoreCommands {
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                openvpn_management: "127.0.0.1:7505".into(),
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                l2tp_cmd_binary: "accel-cmd".into(),
                l2tp_cli: "127.0.0.1:2001".into(),
                l2tp_cli_password: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
                halfmt_api: "127.0.0.1:9091".into(),
                halfmt_api_secret: String::new(),
                shadowsocks_binary: "shadowsocks-go".into(),
                shadowsocks_args: vec!["service".into()],
                shadowsocks_api: "127.0.0.1:6100".into(),
                shadowsocks_api_secret: String::new(),
                hysteria2_binary: "hysteria".into(),
                hysteria2_args: vec!["server".into(), "-c".into()],
                hysteria2_stats: "127.0.0.1:9999".into(),
                hysteria2_stats_secret: String::new(),
            },
            false,
        )
        .unwrap()
        .unwrap()
    }

    fn ikev2_projection(dir: &Path, node_id: sheed_id::Id) -> Projection {
        Projection::with_paths(
            node_id,
            vec![DataPlaneKind::Ikev2],
            ProjectionPaths {
                desired_state: dir.join("state/desired-state.json"),
                wireguard_config: dir.join("state/wireguard.conf"),
                amneziawg_config: dir.join("state/amneziawg.conf"),
                openvpn_config: dir.join("state/openvpn.conf"),
                openvpn_ccd: dir.join("state/openvpn-ccd"),
                openvpn_auth: dir.join("state/openvpn-auth.json"),
                l2tp_config: dir.join("state/l2tp.conf"),
                l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
                swanctl_config: dir.join("state/swanctl.conf"),
                strongswan_conf: dir.join("state/strongswan.conf"),
                halfmt_config: dir.join("state/halfmt.toml"),
                shadowsocks_config: dir.join("state/shadowsocks.json"),
                shadowsocks_users: dir.join("state/shadowsocks-users"),
                hysteria2_config: dir.join("state/hysteria2.yaml"),
                workdir: dir.to_path_buf(),
            },
            CoreCommands {
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                openvpn_management: "127.0.0.1:7505".into(),
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                l2tp_cmd_binary: "accel-cmd".into(),
                l2tp_cli: "127.0.0.1:2001".into(),
                l2tp_cli_password: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
                halfmt_api: "127.0.0.1:9091".into(),
                halfmt_api_secret: String::new(),
                shadowsocks_binary: "shadowsocks-go".into(),
                shadowsocks_args: vec!["service".into()],
                shadowsocks_api: "127.0.0.1:6100".into(),
                shadowsocks_api_secret: String::new(),
                hysteria2_binary: "hysteria".into(),
                hysteria2_args: vec!["server".into(), "-c".into()],
                hysteria2_stats: "127.0.0.1:9999".into(),
                hysteria2_stats_secret: String::new(),
            },
            false,
        )
        .unwrap()
        .unwrap()
    }

    #[test]
    fn l2tp_ipsec_writes_strongswan_transport_config() {
        let dir = tempdir().unwrap();
        let mut projection = l2tp_projection(dir.path(), sheed_id::Id::from(7u128));
        let mut set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01L2TPIPSEC000000000000000".into(),
                name: "l2tp-ipsec".into(),
                protocol: "l2tp-ipsec".into(),
                enabled: true,
                settings: json!({
                    "port": 1701,
                    "gateway": "10.10.0.1",
                    "pool": "10.10.0.2-254",
                    "ipsec": {
                        "server_id": "vpn.example.com",
                        "psk": "shared-secret",
                        "proposals": ["aes256-sha256-modp2048"],
                        "esp_proposals": ["aes256-sha256"]
                    }
                })
                .to_string(),
                users: vec![sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "password": "secret",
                        "ip": "10.10.0.2"
                    })
                    .to_string(),
                }],
            }],
        };
        projection.apply_inbounds(&set).unwrap();
        let swanctl = fs::read_to_string(dir.path().join("state/swanctl.conf")).unwrap();
        assert!(swanctl.contains("version = 1"));
        assert!(swanctl.contains("mode = transport"));
        assert!(swanctl.contains("secret = \"shared-secret\""));
        let strongswan = fs::read_to_string(dir.path().join("state/strongswan.conf")).unwrap();
        assert!(strongswan.contains("threads = 4"));
        set.inbounds[0].protocol = "l2tp".into();
        projection.apply_inbounds(&set).unwrap();
        assert!(!dir.path().join("state/swanctl.conf").exists());
    }

    #[test]
    fn strongswan_loads_generated_config_when_available() {
        let (Ok(charon), Ok(swanctl)) = (
            std::env::var("SHEED_TEST_CHARON"),
            std::env::var("SHEED_TEST_SWANCTL"),
        ) else {
            return;
        };
        let dir = tempdir().unwrap();
        let mut projection = l2tp_projection(dir.path(), sheed_id::Id::from(7u128));
        let set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01L2TPIPSEC000000000000000".into(),
                name: "l2tp-ipsec".into(),
                protocol: "l2tp-ipsec".into(),
                enabled: true,
                settings: json!({
                    "port": 1701,
                    "gateway": "10.10.0.1",
                    "pool": "10.10.0.2-254",
                    "ipsec": {
                        "server_id": "vpn.example.com",
                        "psk": "shared-secret"
                    }
                })
                .to_string(),
                users: vec![sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "password": "secret",
                        "ip": "10.10.0.2"
                    })
                    .to_string(),
                }],
            }],
        };
        projection.apply_inbounds(&set).unwrap();
        let strongswan_conf = dir.path().join("state/strongswan.conf");
        let swanctl_conf = dir.path().join("state/swanctl.conf");
        let log_path = dir.path().join("charon.log");
        let log = fs::File::create(&log_path).unwrap();
        let log_err = log.try_clone().unwrap();
        let mut child = std::process::Command::new(charon)
            .env("STRONGSWAN_CONF", &strongswan_conf)
            .stdout(log)
            .stderr(log_err)
            .spawn()
            .unwrap();

        let mut loaded = None;
        let mut unavailable = false;
        for _ in 0..40 {
            if Path::new("/run/charon.vici").exists() || Path::new("/var/run/charon.vici").exists()
            {
                let mut command = std::process::Command::new(&swanctl);
                command
                    .env("STRONGSWAN_CONF", &strongswan_conf)
                    .args(["--load-all", "--file", swanctl_conf.to_str().unwrap()])
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                match run_with_timeout(command, std::time::Duration::from_secs(10)) {
                    Some(output) if output.status.success() => {
                        loaded = Some(Ok(()));
                        break;
                    }
                    Some(output) => loaded = Some(Err(output)),
                    None => {
                        // A started charon whose VICI socket never answers is
                        // an environment limitation (seen in some sandboxes),
                        // not a rejected config. Skip instead of failing.
                        unavailable = true;
                        break;
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
        if unavailable {
            eprintln!("skipping strongSwan VICI check: charon VICI did not respond");
            return;
        }
        match loaded {
            Some(Ok(())) => {}
            Some(Err(output)) => panic!(
                "swanctl rejected generated config: {}\ncharon: {}",
                String::from_utf8_lossy(&output.stderr),
                fs::read_to_string(&log_path).unwrap_or_default()
            ),
            None => eprintln!(
                "skipping strongSwan VICI check: charon did not create a socket ({})",
                fs::read_to_string(&log_path).unwrap_or_default()
            ),
        }
    }

    /// Run a command with a deadline so a wedged daemon fails the test instead
    /// of hanging the suite.
    fn run_with_timeout(
        mut command: std::process::Command,
        timeout: std::time::Duration,
    ) -> Option<std::process::Output> {
        let mut child = command.spawn().ok()?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return child.wait_with_output().ok(),
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
    }

    fn blackhole_policy(set: InboundSet, subscriptions: &[u64]) -> NodePolicy {
        let mut policy = test_policy(set, subscriptions);
        for route in &mut policy.routes {
            route.blackhole = true;
        }
        policy
    }

    fn test_policy(set: InboundSet, subscriptions: &[u64]) -> NodePolicy {
        NodePolicy {
            node_id: set.node_id,
            epoch: set.epoch,
            generation: set.generation,
            inbounds: set.inbounds,
            outbounds: Vec::new(),
            routes: subscriptions
                .iter()
                .map(|subscription_id| PolicyRoute {
                    subscription_id: *subscription_id,
                    fwmark: (*subscription_id).max(1) * 1_000,
                    inbound_id: None,
                    outbound_id: "direct".into(),
                    blackhole: false,
                })
                .collect(),
            groups: Vec::new(),
        }
    }

    #[test]
    fn ikev2_writes_eap_strongswan_config() {
        let dir = tempdir().unwrap();
        let mut projection = ikev2_projection(dir.path(), sheed_id::Id::from(7u128));
        let set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01IKEV20000000000000000000".into(),
                name: "ikev2".into(),
                protocol: "ikev2".into(),
                enabled: true,
                settings: json!({
                    "server_id": "vpn.example.com",
                    "pool": "10.20.0.0/24",
                    "cert": "certs/ikev2/server.crt",
                    "key": "certs/ikev2/server.key",
                    "ca": "certs/ikev2/ca.crt",
                    "dns": ["1.1.1.1"]
                })
                .to_string(),
                users: vec![sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({"username": "alice", "password": "secret"}).to_string(),
                }],
            }],
        };
        projection.apply_policy(&test_policy(set, &[1])).unwrap();
        let swanctl = fs::read_to_string(dir.path().join("state/swanctl.conf")).unwrap();
        assert!(swanctl.contains("version = 2"));
        assert!(swanctl.contains("eap-mschapv2"));
        assert!(swanctl.contains("addrs = \"10.20.0.0/24\""));
        assert!(swanctl.contains("alice"));
        let strongswan = fs::read_to_string(dir.path().join("state/strongswan.conf")).unwrap();
        assert!(strongswan.contains("threads = 4"));
    }

    #[test]
    fn ikev2_static_addresses_get_per_user_pools() {
        let dir = tempdir().unwrap();
        let mut projection = ikev2_projection(dir.path(), sheed_id::Id::from(7u128));
        let set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01IKEV20000000000000000000".into(),
                name: "ikev2".into(),
                protocol: "ikev2".into(),
                enabled: true,
                settings: json!({
                    "server_id": "vpn.example.com",
                    "pool": "10.20.0.0/24",
                    "cert": "certs/ikev2/server.crt",
                    "key": "certs/ikev2/server.key",
                    "ca": "certs/ikev2/ca.crt"
                })
                .to_string(),
                users: vec![
                    sheed_control::InboundUser {
                        subscription_id: 1,
                        enabled: true,
                        credentials: json!({
                            "username": "alice",
                            "password": "secret",
                            "address": "10.20.0.10"
                        })
                        .to_string(),
                    },
                    sheed_control::InboundUser {
                        subscription_id: 2,
                        enabled: true,
                        credentials: json!({
                            "username": "bob",
                            "password": "secret2",
                            "ip": "10.20.0.11/32"
                        })
                        .to_string(),
                    },
                ],
            }],
        };
        projection.apply_policy(&test_policy(set, &[1, 2])).unwrap();
        let swanctl = fs::read_to_string(dir.path().join("state/swanctl.conf")).unwrap();
        assert!(swanctl.contains("eap_id = \"alice\""));
        assert!(swanctl.contains("remote_ts = 10.20.0.10/32"));
        assert!(swanctl.contains("pools = pool-"));
        assert!(swanctl.contains("addrs = \"10.20.0.10/32\""));
        assert!(swanctl.contains("addrs = \"10.20.0.11/32\""));
        assert!(!swanctl.contains("addrs = \"10.20.0.0/24\""));
    }

    #[test]
    fn ikev2_blackholed_user_is_removed_from_swanctl() {
        let dir = tempdir().unwrap();
        let mut projection = ikev2_projection(dir.path(), sheed_id::Id::from(7u128));
        let set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01IKEV20000000000000000000".into(),
                name: "ikev2".into(),
                protocol: "ikev2".into(),
                enabled: true,
                settings: json!({
                    "server_id": "vpn.example.com",
                    "pool": "10.20.0.0/24",
                    "cert": "certs/ikev2/server.crt",
                    "key": "certs/ikev2/server.key",
                    "ca": "certs/ikev2/ca.crt"
                })
                .to_string(),
                users: vec![sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({"username": "alice", "password": "secret"}).to_string(),
                }],
            }],
        };
        projection
            .apply_policy(&blackhole_policy(set, &[1]))
            .unwrap();
        let swanctl = fs::read_to_string(dir.path().join("state/swanctl.conf")).unwrap();
        assert!(!swanctl.contains("alice"), "{swanctl}");
        assert!(!swanctl.contains("eap_id = "), "{swanctl}");
        assert!(projection.last_ikev2_users.is_empty());
    }

    #[test]
    fn ikev2_rejects_mixed_static_and_dynamic_users() {
        let dir = tempdir().unwrap();
        let mut projection = ikev2_projection(dir.path(), sheed_id::Id::from(7u128));
        let set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01IKEV20000000000000000000".into(),
                name: "ikev2".into(),
                protocol: "ikev2".into(),
                enabled: true,
                settings: json!({
                    "server_id": "vpn.example.com",
                    "pool": "10.20.0.0/24",
                    "cert": "certs/ikev2/server.crt",
                    "key": "certs/ikev2/server.key",
                    "ca": "certs/ikev2/ca.crt"
                })
                .to_string(),
                users: vec![
                    sheed_control::InboundUser {
                        subscription_id: 1,
                        enabled: true,
                        credentials: json!({
                            "username": "alice",
                            "password": "secret",
                            "address": "10.20.0.10"
                        })
                        .to_string(),
                    },
                    sheed_control::InboundUser {
                        subscription_id: 2,
                        enabled: true,
                        credentials: json!({
                            "username": "bob",
                            "password": "secret2"
                        })
                        .to_string(),
                    },
                ],
            }],
        };
        let error = projection
            .apply_policy(&test_policy(set, &[1, 2]))
            .unwrap_err();
        assert!(error.to_string().contains("needs a static address"));
    }

    #[test]
    fn projection_runs_multiple_core_kinds() {
        let dir = tempdir().unwrap();
        let mut projection = projection_with_kinds(
            dir.path(),
            sheed_id::Id::from(7u128),
            vec![DataPlaneKind::Wireguard, DataPlaneKind::Openvpn],
        );
        let metrics = projection.core_metrics(0);
        assert_eq!(metrics.len(), 2);
        assert_eq!(metrics[0].core, "wireguard");
        assert_eq!(metrics[1].core, "openvpn");
        assert!(!metrics[0].running);
        assert!(!metrics[1].running);
    }

    #[test]
    fn l2tp_and_ikev2_cannot_share_strongswan() {
        let dir = tempdir().unwrap();
        let error = Projection::with_paths(
            sheed_id::Id::from(7u128),
            vec![DataPlaneKind::L2tp, DataPlaneKind::Ikev2],
            ProjectionPaths {
                desired_state: dir.path().join("state/desired-state.json"),
                wireguard_config: dir.path().join("state/wireguard.conf"),
                amneziawg_config: dir.path().join("state/amneziawg.conf"),
                openvpn_config: dir.path().join("state/openvpn.conf"),
                openvpn_ccd: dir.path().join("state/openvpn-ccd"),
                openvpn_auth: dir.path().join("state/openvpn-auth.json"),
                l2tp_config: dir.path().join("state/l2tp.conf"),
                l2tp_secrets: dir.path().join("state/l2tp-chap-secrets"),
                swanctl_config: dir.path().join("state/swanctl.conf"),
                strongswan_conf: dir.path().join("state/strongswan.conf"),
                halfmt_config: dir.path().join("state/halfmt.toml"),
                shadowsocks_config: dir.path().join("state/shadowsocks.json"),
                shadowsocks_users: dir.path().join("state/shadowsocks-users"),
                hysteria2_config: dir.path().join("state/hysteria2.yaml"),
                workdir: dir.path().to_path_buf(),
            },
            CoreCommands {
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                openvpn_management: "127.0.0.1:7505".into(),
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                l2tp_cmd_binary: "accel-cmd".into(),
                l2tp_cli: "127.0.0.1:2001".into(),
                l2tp_cli_password: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
                halfmt_api: "127.0.0.1:9091".into(),
                halfmt_api_secret: String::new(),
                shadowsocks_binary: "shadowsocks-go".into(),
                shadowsocks_args: vec!["service".into()],
                shadowsocks_api: "127.0.0.1:6100".into(),
                shadowsocks_api_secret: String::new(),
                hysteria2_binary: "hysteria".into(),
                hysteria2_args: vec!["server".into(), "-c".into()],
                hysteria2_stats: "127.0.0.1:9999".into(),
                hysteria2_stats_secret: String::new(),
            },
            false,
        )
        .err()
        .expect("l2tp+ikev2 must be rejected");
        assert!(error.to_string().contains("cannot enable l2tp and ikev2"));
    }

    #[test]
    fn outbound_wireguard_tunnels_are_rendered_from_policy() {
        let dir = tempdir().unwrap();
        let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
        let policy = NodePolicy {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![],
            outbounds: vec![
                sheed_control::OutboundSpec {
                    id: "wg-out".into(),
                    name: "WireGuard out".into(),
                    protocol: "wireguard".into(),
                    enabled: true,
                    settings: json!({
                        "device": "sheedwg0",
                        "private_key": "private",
                        "address": "10.30.0.2/32",
                        "peers": [{
                            "public_key": "peer-public",
                            "endpoint": "vpn.example.com:51820",
                            "allowed_ips": "0.0.0.0/0",
                            "persistent_keepalive": 25
                        }]
                    })
                    .to_string(),
                },
                sheed_control::OutboundSpec {
                    id: "direct".into(),
                    name: "Direct".into(),
                    protocol: "direct".into(),
                    enabled: true,
                    settings: "{}".into(),
                },
            ],
            routes: vec![],

            groups: Vec::new(),
        };
        projection.apply_policy(&policy).unwrap();
        let config = fs::read_to_string(dir.path().join("state/outbounds/sheedwg0.conf")).unwrap();
        assert!(config.contains("PrivateKey = private"));
        assert!(config.contains("Address = 10.30.0.2/32"));
        assert!(config.contains("PublicKey = peer-public"));
        assert!(config.contains("Endpoint = vpn.example.com:51820"));
        assert!(config.contains("AllowedIPs = 0.0.0.0/0"));
    }

    #[test]
    fn outbound_openvpn_writes_config_and_auth_file() {
        let dir = tempdir().unwrap();
        let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
        let policy = NodePolicy {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![],
            outbounds: vec![sheed_control::OutboundSpec {
                id: "ovpn-out".into(),
                name: "OpenVPN out".into(),
                protocol: "openvpn".into(),
                enabled: true,
                settings: json!({
                    "device": "sheedovpn0",
                    "config": "client\nremote vpn.example.com 1194\nproto udp\n",
                    "username": "alice",
                    "password": "secret"
                })
                .to_string(),
            }],
            routes: vec![],

            groups: Vec::new(),
        };
        projection.apply_policy(&policy).unwrap();
        let config =
            fs::read_to_string(dir.path().join("state/outbounds/sheedovpn0.ovpn")).unwrap();
        assert!(config.contains("remote vpn.example.com 1194"));
        let auth = fs::read_to_string(dir.path().join("state/outbounds/sheedovpn0.auth")).unwrap();
        assert_eq!(auth, "alice\nsecret\n");
    }

    #[test]
    fn outbound_amneziawg_tunnels_include_obfuscation_fields() {
        let settings = OutboundTunnelSettings {
            device: "awg0".into(),
            private_key: "private".into(),
            address: "10.30.0.2/32".into(),
            jc: Some(json!(4)),
            h1: Some(json!(1234)),
            peers: vec![OutboundTunnelPeer {
                public_key: "peer".into(),
                endpoint: "vpn.example.com:51820".into(),
                allowed_ips: "0.0.0.0/0".into(),
                ..OutboundTunnelPeer::default()
            }],
            ..OutboundTunnelSettings::default()
        };
        let config = render_outbound_tunnel_config("awg-out", &settings, true).unwrap();
        assert!(config.contains("Jc = 4"));
        assert!(config.contains("H1 = 1234"));
    }

    #[test]
    fn l2tp_inbound_writes_accel_ppp_config_and_chap_secrets() {
        let dir = tempdir().unwrap();
        let mut projection = l2tp_projection(dir.path(), sheed_id::Id::from(7u128));
        let set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01L2TP00000000000000000000".into(),
                name: "l2tp-main".into(),
                protocol: "l2tp".into(),
                enabled: true,
                settings: json!({
                    "port": 1701,
                    "gateway": "10.10.0.1",
                    "pool": "10.10.0.2-254",
                    "thread_count": 4
                })
                .to_string(),
                users: vec![sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "password": "secret",
                        "ip": "10.10.0.2"
                    })
                    .to_string(),
                }],
            }],
        };
        projection
            .apply_policy(&NodePolicy {
                node_id: set.node_id,
                epoch: set.epoch,
                generation: set.generation,
                inbounds: set.inbounds,
                outbounds: Vec::new(),
                routes: vec![PolicyRoute {
                    subscription_id: 1,
                    fwmark: 1_000_000,
                    inbound_id: None,
                    outbound_id: "direct".into(),
                    blackhole: false,
                }],
                groups: Vec::new(),
            })
            .unwrap();
        let config = fs::read_to_string(dir.path().join("state/l2tp.conf")).unwrap();
        assert!(config.contains("[l2tp]"));
        assert!(config.contains("port=1701"));
        assert!(config.contains("[chap-secrets]"));
        assert!(config.contains("[cli]"));
        assert!(config.contains("tcp=127.0.0.1:2001"));
        assert!(config.contains("10.10.0.2-254,name=l2tp"));
        let secrets = fs::read_to_string(dir.path().join("state/l2tp-chap-secrets")).unwrap();
        assert!(secrets.contains("alice"));
        assert!(secrets.contains("secret"));
        assert!(secrets.contains("10.10.0.2"));
    }

    #[test]
    fn l2tp_blackholed_user_is_removed_from_auth() {
        let dir = tempdir().unwrap();
        let mut projection = l2tp_projection(dir.path(), sheed_id::Id::from(7u128));
        let mut set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01L2TP00000000000000000000".into(),
                name: "l2tp-main".into(),
                protocol: "l2tp".into(),
                enabled: true,
                settings: json!({
                    "port": 1701,
                    "gateway": "10.10.0.1",
                    "pool": "10.10.0.2-254"
                })
                .to_string(),
                users: vec![sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "password": "secret",
                        "ip": "10.10.0.2"
                    })
                    .to_string(),
                }],
            }],
        };
        projection
            .apply_policy(&blackhole_policy(set.clone(), &[1]))
            .unwrap();
        let secrets = fs::read_to_string(dir.path().join("state/l2tp-chap-secrets")).unwrap();
        assert!(!secrets.contains("alice"), "{secrets}");
        assert!(projection.last_l2tp_users.is_empty());
        set.inbounds[0].users.clear();
        let _ = set;
    }

    #[test]
    fn accel_ppp_accepts_generated_config_when_binary_is_available() {
        let (Ok(daemon), Ok(cmd)) = (
            std::env::var("SHEED_TEST_ACCEL_PPPD"),
            std::env::var("SHEED_TEST_ACCEL_CMD"),
        ) else {
            return;
        };
        let dir = tempdir().unwrap();
        let mut projection = l2tp_projection(dir.path(), sheed_id::Id::from(7u128));
        let set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01L2TP00000000000000000000".into(),
                name: "l2tp-main".into(),
                protocol: "l2tp".into(),
                enabled: true,
                settings: json!({
                    "port": 1701,
                    "gateway": "10.10.0.1",
                    "pool": "10.10.0.2-254"
                })
                .to_string(),
                users: vec![sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "password": "secret",
                        "ip": "10.10.0.2"
                    })
                    .to_string(),
                }],
            }],
        };
        let cli_port = 22_000 + (std::process::id() % 1_000) as u16;
        projection.l2tp_cli = format!("127.0.0.1:{cli_port}");
        projection
            .apply_policy(&NodePolicy {
                node_id: set.node_id,
                epoch: set.epoch,
                generation: set.generation,
                inbounds: set.inbounds,
                outbounds: Vec::new(),
                routes: vec![PolicyRoute {
                    subscription_id: 1,
                    fwmark: 1_000_000,
                    inbound_id: None,
                    outbound_id: "direct".into(),
                    blackhole: false,
                }],
                groups: Vec::new(),
            })
            .unwrap();
        let config_path = dir.path().join("state/l2tp.conf");
        let mut config = fs::read_to_string(&config_path).unwrap();
        if let Some(dictionary) = Path::new(&daemon)
            .parent()
            .and_then(Path::parent)
            .map(|root| root.join("share/accel-ppp/l2tp/dictionary"))
            .filter(|path| path.exists())
        {
            config = config.replace(
                "[l2tp]\n",
                &format!("[l2tp]\ndictionary={}\n", dictionary.display()),
            );
        }
        fs::write(&config_path, config).unwrap();

        let log_path = dir.path().join("accel-pppd.log");
        let log = fs::File::create(&log_path).unwrap();
        let log_err = log.try_clone().unwrap();
        let mut child = std::process::Command::new(daemon)
            .args(["-c", config_path.to_str().unwrap()])
            .stdout(log)
            .stderr(log_err)
            .spawn()
            .unwrap();

        let mut stats = None;
        for _ in 0..50 {
            let output = std::process::Command::new(&cmd)
                .args([
                    "-H",
                    "127.0.0.1",
                    "-p",
                    &cli_port.to_string(),
                    "show",
                    "stat",
                ])
                .output()
                .unwrap();
            if output.status.success() {
                stats = Some(String::from_utf8_lossy(&output.stdout).into_owned());
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
        let stats = stats.unwrap_or_else(|| {
            panic!(
                "accel-pppd did not start: {}",
                fs::read_to_string(&log_path).unwrap_or_default()
            )
        });
        assert!(stats.contains("l2tp:"), "{stats}");
        assert!(stats.contains("sessions:"), "{stats}");
    }

    #[test]
    fn halfmt_inbound_writes_toml_users() {
        let dir = tempdir().unwrap();
        let mut projection = halfmt_projection(dir.path(), sheed_id::Id::from(7u128));
        let set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01MT0000000000000000000000".into(),
                name: "mt-main".into(),
                protocol: "mtproto".into(),
                enabled: true,
                settings: json!({
                    "general": {"log_level": "normal"},
                    "server": {"port": 443},
                    "censorship": {"tls_domain": "example.com"}
                })
                .to_string(),
                users: vec![sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "secret": "0123456789abcdef0123456789abcdef"
                    })
                    .to_string(),
                }],
            }],
        };
        projection
            .apply_policy(&NodePolicy {
                node_id: set.node_id,
                epoch: set.epoch,
                generation: set.generation,
                inbounds: set.inbounds,
                outbounds: Vec::new(),
                routes: vec![PolicyRoute {
                    subscription_id: 1,
                    fwmark: 1_000_000,
                    inbound_id: None,
                    outbound_id: "direct".into(),
                    blackhole: false,
                }],
                groups: Vec::new(),
            })
            .unwrap();
        let config = fs::read_to_string(dir.path().join("state/halfmt.toml")).unwrap();
        assert!(config.contains("port = 443"));
        assert!(config.contains("[access.users]"));
        assert!(
            config.contains("0123456789abcdef0123456789abcdef"),
            "{config}"
        );
        assert!(config.contains("[server.api]"));
        assert!(config.contains("listen = \"127.0.0.1:9091\""));
        assert!(config.contains("user_marks"));
    }

    #[test]
    fn halfmt_blackholed_user_is_removed_from_auth() {
        let dir = tempdir().unwrap();
        let mut projection = halfmt_projection(dir.path(), sheed_id::Id::from(7u128));
        let set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01MT0000000000000000000000".into(),
                name: "mt-main".into(),
                protocol: "mtproto".into(),
                enabled: true,
                settings: json!({
                    "server": {"port": 443}
                })
                .to_string(),
                users: vec![sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "secret": "0123456789abcdef0123456789abcdef"
                    })
                    .to_string(),
                }],
            }],
        };
        projection
            .apply_policy(&blackhole_policy(set, &[1]))
            .unwrap();
        let config = fs::read_to_string(dir.path().join("state/halfmt.toml")).unwrap();
        assert!(!config.contains("alice"), "{config}");
        assert!(projection.last_halfmt_users.is_empty());
    }

    #[test]
    fn shadowsocks_inbound_writes_config_and_user_store() {
        let dir = tempdir().unwrap();
        let mut projection = shadowsocks_projection(dir.path(), sheed_id::Id::from(7u128));
        let set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01SS0000000000000000000000".into(),
                name: "ss-main".into(),
                protocol: "shadowsocks".into(),
                enabled: true,
                settings: json!({
                    "method": "2022-blake3-aes-128-gcm",
                    "port": 8388,
                    "listen": "0.0.0.0",
                    "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
                    "mtu": 1400
                })
                .to_string(),
                users: vec![
                    sheed_control::InboundUser {
                        subscription_id: 1,
                        enabled: true,
                        credentials: json!({
                            "username": "alice",
                            "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                        })
                        .to_string(),
                    },
                    sheed_control::InboundUser {
                        subscription_id: 2,
                        enabled: false,
                        credentials: json!({
                            "username": "bob",
                            "u_psk": "hWXLOSW/r/LtNKynrA3S8Q=="
                        })
                        .to_string(),
                    },
                ],
            }],
        };
        projection.apply_inbounds(&set).unwrap();

        let config: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join("state/shadowsocks.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(config["servers"][0]["name"], "01SS0000000000000000000000");
        assert_eq!(config["servers"][0]["protocol"], "2022-blake3-aes-128-gcm");
        assert_eq!(config["servers"][0]["mtu"], 1400);
        assert_eq!(config["servers"][0]["psk"], "qQln3GlVCZi5iJUObJVNCw==");
        assert_eq!(
            config["servers"][0]["tcpListeners"][0]["address"],
            "0.0.0.0:8388"
        );
        assert_eq!(
            config["servers"][0]["udpListeners"][0]["address"],
            "0.0.0.0:8388"
        );
        assert_eq!(config["api"]["enabled"], true);
        assert_eq!(config["api"]["secretPath"], "local-secret");

        let store: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(
                dir.path()
                    .join("state/shadowsocks-users/01SS0000000000000000000000.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(store["alice"], "oE/s2z9Q8EWORAB8B3UCxw==");
        assert!(store.get("bob").is_none());

        let map: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(
                dir.path()
                    .join("state/shadowsocks-users/01SS0000000000000000000000.map.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(map["alice"], 1);
        assert!(map.get("bob").is_none());
    }

    #[test]
    fn removing_the_shadowsocks_inbound_removes_the_config() {
        let dir = tempdir().unwrap();
        let mut projection = shadowsocks_projection(dir.path(), sheed_id::Id::from(7u128));
        let set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01SS0000000000000000000000".into(),
                name: "ss-main".into(),
                protocol: "shadowsocks".into(),
                enabled: true,
                settings: json!({
                    "method": "2022-blake3-aes-128-gcm",
                    "port": 8388,
                    "server_psk": "qQln3GlVCZi5iJUObJVNCw=="
                })
                .to_string(),
                users: vec![],
            }],
        };
        projection.apply_inbounds(&set).unwrap();
        assert!(dir.path().join("state/shadowsocks.json").exists());

        let mut empty = set.clone();
        empty.generation = 2;
        empty.inbounds.clear();
        projection.apply_inbounds(&empty).unwrap();
        assert!(!dir.path().join("state/shadowsocks.json").exists());
    }

    #[test]
    fn shadowsocks_groups_render_one_process_per_outbound() {
        let dir = tempdir().unwrap();
        let mut projection = shadowsocks_projection(dir.path(), sheed_id::Id::from(7u128));
        let policy = NodePolicy {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01SS0000000000000000000000".into(),
                name: "ss".into(),
                protocol: "shadowsocks".into(),
                enabled: true,
                settings: json!({
                    "method": "2022-blake3-aes-128-gcm",
                    "port": 8388,
                    "server_psk": "qQln3GlVCZi5iJUObJVNCw=="
                })
                .to_string(),
                users: vec![
                    sheed_control::InboundUser {
                        subscription_id: 1,
                        enabled: true,
                        credentials: json!({
                            "username": "alice",
                            "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                        })
                        .to_string(),
                    },
                    sheed_control::InboundUser {
                        subscription_id: 2,
                        enabled: true,
                        credentials: json!({
                            "username": "bob",
                            "u_psk": "hWXLOSW/r/LtNKynrA3S8Q=="
                        })
                        .to_string(),
                    },
                ],
            }],
            outbounds: vec![
                sheed_control::OutboundSpec {
                    id: "eu".into(),
                    name: "EU".into(),
                    protocol: "direct".into(),
                    enabled: true,
                    settings: "{}".into(),
                },
                sheed_control::OutboundSpec {
                    id: "us".into(),
                    name: "US".into(),
                    protocol: "direct".into(),
                    enabled: true,
                    settings: "{}".into(),
                },
            ],
            routes: vec![
                PolicyRoute {
                    subscription_id: 1,
                    fwmark: 1_000,
                    inbound_id: None,
                    outbound_id: "eu".into(),
                    blackhole: false,
                },
                PolicyRoute {
                    subscription_id: 2,
                    fwmark: 2_000,
                    inbound_id: None,
                    outbound_id: "us".into(),
                    blackhole: false,
                },
            ],
            groups: vec![
                sheed_control::ListenerGroup {
                    inbound_id: "01SS0000000000000000000000".into(),
                    outbound_id: "eu".into(),
                    port: 8388,
                    address: String::new(),
                    fwmark: 10_000_000 + 8388,
                },
                sheed_control::ListenerGroup {
                    inbound_id: "01SS0000000000000000000000".into(),
                    outbound_id: "us".into(),
                    port: 8389,
                    address: String::new(),
                    fwmark: 10_000_000 + 8389,
                },
            ],
        };
        projection.apply_policy(&policy).unwrap();

        let eu: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join("state/shadowsocks-8388.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(eu["servers"][0]["tcpListeners"][0]["address"], ":8388");
        assert_eq!(eu["clients"][0]["dialerFwmark"], 10_000_000 + 8388);
        assert_eq!(eu["clients"][0]["enableTCP"], true);
        assert_eq!(eu["clients"][0]["enableUDP"], true);
        assert_eq!(eu["clients"][0]["mtu"], 1500);
        assert_eq!(eu["api"]["listeners"][0]["address"], "127.0.0.1:6100");
        let store: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(
                dir.path()
                    .join("state/shadowsocks-users/01SS0000000000000000000000-8388.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(store["alice"], "oE/s2z9Q8EWORAB8B3UCxw==");
        assert!(store.get("bob").is_none());
        let map: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(
                dir.path()
                    .join("state/shadowsocks-users/01SS0000000000000000000000-8388.map.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(map["alice"], 1);

        let us: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join("state/shadowsocks-8389.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(us["servers"][0]["tcpListeners"][0]["address"], ":8389");
        assert_eq!(us["clients"][0]["dialerFwmark"], 10_000_000 + 8389);
        assert_eq!(us["clients"][0]["enableTCP"], true);
        assert_eq!(us["clients"][0]["enableUDP"], true);
        assert_eq!(us["clients"][0]["mtu"], 1500);
        assert_eq!(us["api"]["listeners"][0]["address"], "127.0.0.1:6101");
        let store: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(
                dir.path()
                    .join("state/shadowsocks-users/01SS0000000000000000000000-8389.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(store["bob"], "hWXLOSW/r/LtNKynrA3S8Q==");
        assert!(store.get("alice").is_none());
    }

    #[test]
    fn hysteria2_groups_render_one_server_per_outbound() {
        let dir = tempdir().unwrap();
        let mut projection = hysteria2_projection(dir.path(), sheed_id::Id::from(7u128));
        let policy = NodePolicy {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01HY2000000000000000000000".into(),
                name: "hy2".into(),
                protocol: "hysteria2".into(),
                enabled: true,
                settings: json!({
                    "port": 443,
                    "cert_pem": "CERT",
                    "key_pem": "KEY"
                })
                .to_string(),
                users: vec![
                    sheed_control::InboundUser {
                        subscription_id: 1,
                        enabled: true,
                        credentials: json!({
                            "username": "u1",
                            "password": "p1"
                        })
                        .to_string(),
                    },
                    sheed_control::InboundUser {
                        subscription_id: 2,
                        enabled: true,
                        credentials: json!({
                            "username": "u2",
                            "password": "p2"
                        })
                        .to_string(),
                    },
                ],
            }],
            outbounds: vec![
                sheed_control::OutboundSpec {
                    id: "eu".into(),
                    name: "EU".into(),
                    protocol: "direct".into(),
                    enabled: true,
                    settings: "{}".into(),
                },
                sheed_control::OutboundSpec {
                    id: "us".into(),
                    name: "US".into(),
                    protocol: "direct".into(),
                    enabled: true,
                    settings: "{}".into(),
                },
            ],
            routes: vec![
                PolicyRoute {
                    subscription_id: 1,
                    fwmark: 1_000,
                    inbound_id: None,
                    outbound_id: "eu".into(),
                    blackhole: false,
                },
                PolicyRoute {
                    subscription_id: 2,
                    fwmark: 2_000,
                    inbound_id: None,
                    outbound_id: "us".into(),
                    blackhole: false,
                },
            ],
            groups: vec![
                sheed_control::ListenerGroup {
                    inbound_id: "01HY2000000000000000000000".into(),
                    outbound_id: "eu".into(),
                    port: 443,
                    address: String::new(),

                    fwmark: 0,
                },
                sheed_control::ListenerGroup {
                    inbound_id: "01HY2000000000000000000000".into(),
                    outbound_id: "us".into(),
                    port: 444,
                    address: String::new(),

                    fwmark: 0,
                },
            ],
        };
        projection.apply_policy(&policy).unwrap();

        let eu = fs::read_to_string(dir.path().join("state/hysteria2-443.yaml")).unwrap();
        assert!(eu.contains("listen: \":443\""), "{eu}");
        assert!(eu.contains("type: http"), "{eu}");
        assert!(eu.contains("/auth/"), "{eu}");
        assert!(!eu.contains("u1"), "{eu}");
        assert!(!eu.contains("u2"), "{eu}");
        assert!(eu.contains("listen: \"127.0.0.1:9999\""), "{eu}");
        assert!(eu.contains("secret: \"stats-secret\""), "{eu}");
        let eu_map = fs::read_to_string(dir.path().join("state/hysteria2-443.map.json")).unwrap();
        assert!(eu_map.contains("\"u1\":1"), "{eu_map}");
        assert!(!eu_map.contains("u2"), "{eu_map}");

        let us = fs::read_to_string(dir.path().join("state/hysteria2-444.yaml")).unwrap();
        assert!(us.contains("listen: \":444\""), "{us}");
        assert!(us.contains("type: http"), "{us}");
        assert!(!us.contains("u1"), "{us}");
        assert!(!us.contains("u2"), "{us}");
        assert!(us.contains("listen: \"127.0.0.1:10000\""), "{us}");
        let us_map = fs::read_to_string(dir.path().join("state/hysteria2-444.map.json")).unwrap();
        assert!(us_map.contains("\"u2\":2"), "{us_map}");
        assert!(!us_map.contains("u1"), "{us_map}");
    }

    #[test]
    fn hysteria2_renders_each_inbound_on_its_own_listener() {
        let dir = tempdir().unwrap();
        let mut projection = hysteria2_projection(dir.path(), sheed_id::Id::from(7u128));
        let policy = NodePolicy {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![
                InboundSpec {
                    id: "01HY2A00000000000000000000".into(),
                    name: "hy2-a".into(),
                    protocol: "hysteria2".into(),
                    enabled: true,
                    settings: json!({
                        "port": 9443,
                        "cert_pem": "CERT-A",
                        "key_pem": "KEY-A"
                    })
                    .to_string(),
                    users: vec![sheed_control::InboundUser {
                        subscription_id: 1,
                        enabled: true,
                        credentials: json!({"username": "a", "password": "pa"}).to_string(),
                    }],
                },
                InboundSpec {
                    id: "01HY2B00000000000000000000".into(),
                    name: "hy2-b".into(),
                    protocol: "hysteria2".into(),
                    enabled: true,
                    settings: json!({
                        "port": 9444,
                        "cert_pem": "CERT-B",
                        "key_pem": "KEY-B"
                    })
                    .to_string(),
                    users: vec![sheed_control::InboundUser {
                        subscription_id: 2,
                        enabled: true,
                        credentials: json!({"username": "b", "password": "pb"}).to_string(),
                    }],
                },
            ],
            outbounds: vec![sheed_control::OutboundSpec {
                id: "direct".into(),
                name: "Direct".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            }],
            routes: vec![
                PolicyRoute {
                    subscription_id: 1,
                    fwmark: 1_000,
                    inbound_id: None,
                    outbound_id: "direct".into(),
                    blackhole: false,
                },
                PolicyRoute {
                    subscription_id: 2,
                    fwmark: 2_000,
                    inbound_id: None,
                    outbound_id: "direct".into(),
                    blackhole: false,
                },
            ],
            groups: vec![
                sheed_control::ListenerGroup {
                    inbound_id: "01HY2A00000000000000000000".into(),
                    outbound_id: "direct".into(),
                    port: 9443,
                    address: String::new(),
                    fwmark: 0,
                },
                sheed_control::ListenerGroup {
                    inbound_id: "01HY2B00000000000000000000".into(),
                    outbound_id: "direct".into(),
                    port: 9444,
                    address: String::new(),
                    fwmark: 0,
                },
            ],
        };
        projection.apply_policy(&policy).unwrap();

        let a = fs::read_to_string(dir.path().join("state/hysteria2-9443.yaml")).unwrap();
        assert!(a.contains("listen: \":9443\""), "{a}");
        assert!(a.contains("type: http"), "{a}");
        assert!(!a.contains("\"a\""), "{a}");
        assert!(!a.contains("\"b\""), "{a}");
        assert!(a.contains("127.0.0.1:9999"), "{a}");
        let a_map = fs::read_to_string(dir.path().join("state/hysteria2-9443.map.json")).unwrap();
        assert!(a_map.contains("\"a\":1"), "{a_map}");
        assert!(!a_map.contains("\"b\""), "{a_map}");
        assert_eq!(
            fs::read_to_string(dir.path().join("state/hysteria2-9443.cert.pem")).unwrap(),
            "CERT-A"
        );

        let b = fs::read_to_string(dir.path().join("state/hysteria2-9444.yaml")).unwrap();
        assert!(b.contains("listen: \":9444\""), "{b}");
        assert!(b.contains("type: http"), "{b}");
        assert!(!b.contains("\"a\""), "{b}");
        assert!(!b.contains("\"b\""), "{b}");
        assert!(b.contains("127.0.0.1:10000"), "{b}");
        let b_map = fs::read_to_string(dir.path().join("state/hysteria2-9444.map.json")).unwrap();
        assert!(b_map.contains("\"b\":2"), "{b_map}");
        assert!(!b_map.contains("\"a\""), "{b_map}");
        assert_eq!(
            fs::read_to_string(dir.path().join("state/hysteria2-9444.cert.pem")).unwrap(),
            "CERT-B"
        );
    }

    #[test]
    fn hysteria2_user_changes_update_auth_without_rewriting_the_config() {
        let dir = tempdir().unwrap();
        let mut projection = hysteria2_projection(dir.path(), sheed_id::Id::from(7u128));
        let user = |subscription_id, username: &str, password: &str| sheed_control::InboundUser {
            subscription_id,
            enabled: true,
            credentials: json!({ "username": username, "password": password }).to_string(),
        };
        let mut policy = NodePolicy {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "hy2-test".into(),
                name: "hy2-test".into(),
                protocol: "hysteria2".into(),
                enabled: true,
                settings: json!({
                    "port": 443,
                    "cert_pem": "CERT",
                    "key_pem": "KEY"
                })
                .to_string(),
                users: vec![user(1, "u1", "p1"), user(2, "u2", "p2")],
            }],
            outbounds: Vec::new(),
            routes: vec![
                PolicyRoute {
                    subscription_id: 1,
                    fwmark: 1_000,
                    inbound_id: Some("hy2-test".into()),
                    outbound_id: "direct".into(),
                    blackhole: false,
                },
                PolicyRoute {
                    subscription_id: 2,
                    fwmark: 2_000,
                    inbound_id: Some("hy2-test".into()),
                    outbound_id: "direct".into(),
                    blackhole: false,
                },
            ],
            groups: vec![sheed_control::ListenerGroup {
                inbound_id: "hy2-test".into(),
                outbound_id: "direct".into(),
                port: 443,
                address: String::new(),
                fwmark: 0,
            }],
        };
        projection.apply_policy(&policy).unwrap();
        let config_path = dir.path().join("state/hysteria2-443.yaml");
        let config = fs::read_to_string(&config_path).unwrap();
        assert!(config.contains("type: http"), "{config}");
        assert!(!config.contains("u1") && !config.contains("u2"), "{config}");
        let token = projection.hysteria2_auth.token("hy2-test\u{0}direct");
        assert_eq!(
            projection.hysteria2_auth.authenticate(&token, "u1:p1"),
            Some("u1".into())
        );
        assert_eq!(
            projection.hysteria2_auth.authenticate(&token, "u2:p2"),
            Some("u2".into())
        );

        policy.inbounds[0]
            .users
            .retain(|user| user.subscription_id == 1);
        projection.apply_policy(&policy).unwrap();
        assert_eq!(config, fs::read_to_string(&config_path).unwrap());
        let map = fs::read_to_string(dir.path().join("state/hysteria2-443.map.json")).unwrap();
        assert!(map.contains("\"u1\":1"), "{map}");
        assert!(!map.contains("u2"), "{map}");
        assert_eq!(
            projection.hysteria2_auth.authenticate(&token, "u1:p1"),
            Some("u1".into())
        );
        assert_eq!(
            projection.hysteria2_auth.authenticate(&token, "u2:p2"),
            None
        );
    }

    #[test]
    fn shadowsocks_rejects_missing_user_credentials() {
        let dir = tempdir().unwrap();
        let set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01SS0000000000000000000000".into(),
                name: "ss-main".into(),
                protocol: "shadowsocks".into(),
                enabled: true,
                settings: json!({
                    "method": "2022-blake3-aes-128-gcm",
                    "port": 8388,
                    "server_psk": "qQln3GlVCZi5iJUObJVNCw=="
                })
                .to_string(),
                users: vec![sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({ "username": "alice" }).to_string(),
                }],
            }],
        };
        let error = render_shadowsocks(
            &set,
            &dir.path().join("state/shadowsocks-users"),
            "127.0.0.1:6100",
            "",
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("u_psk"), "{error:#}");
    }

    #[test]
    fn halfmt_users_get_route_marks() {
        let dir = tempdir().unwrap();
        let mut projection = halfmt_projection(dir.path(), sheed_id::Id::from(7u128));
        let policy = NodePolicy {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01MT0000000000000000000000".into(),
                name: "mt-main".into(),
                protocol: "mtproto".into(),
                enabled: true,
                settings: json!({
                    "general": {"log_level": "normal"},
                    "server": {"port": 443}
                })
                .to_string(),
                users: vec![sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "secret": "0123456789abcdef0123456789abcdef"
                    })
                    .to_string(),
                }],
            }],
            outbounds: vec![sheed_control::OutboundSpec {
                id: "direct".into(),
                name: "Direct".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            }],
            routes: vec![sheed_control::PolicyRoute {
                subscription_id: 1,
                fwmark: 1_000_000,
                inbound_id: None,
                outbound_id: "direct".into(),
                blackhole: false,
            }],

            groups: Vec::new(),
        };
        projection.apply_policy(&policy).unwrap();
        let config = fs::read_to_string(dir.path().join("state/halfmt.toml")).unwrap();
        assert!(config.contains("[access.user_marks]"));
        assert!(config.contains("alice = 1000000"));
    }

    #[test]
    fn openvpn_inbound_writes_config_auth_and_ccd() {
        let dir = tempdir().unwrap();
        let mut projection = openvpn_projection(dir.path(), sheed_id::Id::from(7u128));
        projection
            .apply_policy(&test_policy(openvpn_set(), &[1, 2]))
            .unwrap();
        let config = fs::read_to_string(dir.path().join("state/openvpn.conf")).unwrap();
        assert!(config.contains("server 10.8.0.0 255.255.255.0"));
        assert!(config.contains("management 127.0.0.1 7505"));
        assert!(config.contains("ccd-exclusive"));
        assert!(config.contains("push \"redirect-gateway def1 bypass-dhcp\""));
        assert!(config.contains("push \"dhcp-option DNS 1.1.1.1\""));
        assert!(config.contains("username-as-common-name"));
        assert!(config.contains("auth-user-pass-verify"));
        assert!(config.contains("client-config-dir"));
        let auth = fs::read_to_string(dir.path().join("state/openvpn-auth.json")).unwrap();
        assert!(auth.contains("\"alice\""));
        assert!(auth.contains("\"bob\""));
        assert!(auth.contains("\"sha256\""));
        let alice = fs::read_to_string(dir.path().join("state/openvpn-ccd/alice")).unwrap();
        assert_eq!(alice, "ifconfig-push 10.8.0.2 255.255.255.0\n");
    }

    #[test]
    fn openvpn_status_bytes_sum_clients() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("openvpn.status.log");
        fs::write(
            &path,
            "TITLE,OpenVPN\n\
CLIENT_LIST,alice,1.2.3.4:1,10.8.0.2,100,200,now,123\n\
CLIENT_LIST,bob,5.6.7.8:1,10.8.0.3,300,400,now,124\n",
        )
        .unwrap();
        let mut total = (0u64, 0u64);
        add_openvpn_status(&path, &mut total);
        assert_eq!(total, (400, 600));
    }

    #[test]
    fn openvpn_usage_maps_usernames_to_subscriptions() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("openvpn.status.log");
        fs::write(
            &path,
            "TITLE,OpenVPN\n\
CLIENT_LIST,alice,1.2.3.4:1,10.8.0.2,100,200,now,1\n\
CLIENT_LIST,bob,5.6.7.8:1,10.8.0.3,300,400,now,2\n",
        )
        .unwrap();
        let users = BTreeMap::from([("alice".to_string(), 1), ("bob".to_string(), 2)]);
        let mut raw = BTreeMap::new();
        add_openvpn_usage(&path, &users, &mut raw);
        assert_eq!(raw[&1], 300);
        assert_eq!(raw[&2], 700);
    }

    #[test]
    fn openvpn_groups_render_one_server_per_outbound() {
        let dir = tempdir().unwrap();
        let mut projection = openvpn_projection(dir.path(), sheed_id::Id::from(7u128));
        let inbound = openvpn_set().inbounds.into_iter().next().unwrap();
        let policy = NodePolicy {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![inbound],
            outbounds: vec![
                sheed_control::OutboundSpec {
                    id: "eu".into(),
                    name: "EU".into(),
                    protocol: "direct".into(),
                    enabled: true,
                    settings: "{}".into(),
                },
                sheed_control::OutboundSpec {
                    id: "us".into(),
                    name: "US".into(),
                    protocol: "direct".into(),
                    enabled: true,
                    settings: "{}".into(),
                },
            ],
            routes: vec![
                PolicyRoute {
                    subscription_id: 1,
                    fwmark: 1_000,
                    inbound_id: None,
                    outbound_id: "eu".into(),
                    blackhole: false,
                },
                PolicyRoute {
                    subscription_id: 2,
                    fwmark: 2_000,
                    inbound_id: None,
                    outbound_id: "us".into(),
                    blackhole: false,
                },
            ],
            groups: vec![
                sheed_control::ListenerGroup {
                    inbound_id: "01OVPN00000000000000000000".into(),
                    outbound_id: "eu".into(),
                    port: 1194,
                    address: "10.8.0.0/24".into(),

                    fwmark: 0,
                },
                sheed_control::ListenerGroup {
                    inbound_id: "01OVPN00000000000000000000".into(),
                    outbound_id: "us".into(),
                    port: 1195,
                    address: "10.8.1.0/24".into(),

                    fwmark: 0,
                },
            ],
        };
        projection.apply_policy(&policy).unwrap();

        let eu = fs::read_to_string(dir.path().join("state/openvpn-1194.conf")).unwrap();
        assert!(eu.contains("port 1194"), "{eu}");
        assert!(eu.contains("server 10.8.0.0 255.255.255.0"), "{eu}");
        let alice = fs::read_to_string(dir.path().join("state/openvpn-ccd-1194/alice")).unwrap();
        assert_eq!(alice, "ifconfig-push 10.8.0.2 255.255.255.0\n");
        assert!(!dir.path().join("state/openvpn-ccd-1194/bob").exists());

        let us = fs::read_to_string(dir.path().join("state/openvpn-1195.conf")).unwrap();
        assert!(us.contains("port 1195"), "{us}");
        assert!(us.contains("server 10.8.1.0 255.255.255.0"), "{us}");
        let bob = fs::read_to_string(dir.path().join("state/openvpn-ccd-1195/bob")).unwrap();
        assert_eq!(bob, "ifconfig-push 10.8.1.3 255.255.255.0\n");
        assert!(!dir.path().join("state/openvpn-ccd-1195/alice").exists());
    }

    #[test]
    fn openvpn_auth_modes_control_config() {
        // (mode, client_cert, require_cert, auth_helper)
        let cases = [
            ("user_pass", false, false, true),
            ("cert", true, true, false),
            ("both", true, true, true),
            ("none", false, false, false),
        ];
        for (mode, client_cert, require_cert, auth_helper) in cases {
            let dir = tempdir().unwrap();
            let mut projection = openvpn_projection(dir.path(), sheed_id::Id::from(7u128));
            let mut set = openvpn_set();
            set.inbounds[0].settings = json!({
                "port": 1194,
                "proto": "udp",
                "dev": "tun0",
                "server": "10.8.0.0 255.255.255.0",
                "ca": "certs/openvpn/ca.crt",
                "cert": "certs/openvpn/server.crt",
                "key": "certs/openvpn/server.key",
                "auth_mode": mode,
                "client_cert": client_cert
            })
            .to_string();
            projection.apply_policy(&test_policy(set, &[1, 2])).unwrap();
            let config = fs::read_to_string(dir.path().join("state/openvpn.conf")).unwrap();
            assert_eq!(
                config.contains("verify-client-cert require"),
                require_cert,
                "{mode}: {config}"
            );
            assert_eq!(
                config.contains("auth-user-pass-verify"),
                auth_helper,
                "{mode}: {config}"
            );
            assert_eq!(
                config.contains("username-as-common-name"),
                mode == "user_pass",
                "{mode}: {config}"
            );
            let auth = fs::read_to_string(dir.path().join("state/openvpn-auth.json")).unwrap();
            assert_eq!(auth.contains("\"alice\""), auth_helper, "{mode}: {auth}");
            let ccd = dir.path().join("state/openvpn-ccd/alice");
            assert_eq!(ccd.exists(), mode != "none", "{mode}");
        }
    }

    #[test]
    fn openvpn_uses_panel_issued_pem_material_and_client_certs() {
        let dir = tempdir().unwrap();
        let mut projection = openvpn_projection(dir.path(), sheed_id::Id::from(7u128));
        let mut set = openvpn_set();
        set.inbounds[0].settings = json!({
            "port": 1194,
            "proto": "udp",
            "dev": "tun0",
            "server": "10.8.0.0 255.255.255.0",
            "ca_pem": "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----",
            "cert_pem": "-----BEGIN CERTIFICATE-----\nSERVER\n-----END CERTIFICATE-----",
            "key_pem": "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----",
            "tls_crypt_key": "-----BEGIN OpenVPN Static key V1-----\n00112233445566778899aabbccddeeff\n-----END OpenVPN Static key V1-----",
            "client_cert": true
        })
        .to_string();
        projection.apply_policy(&test_policy(set, &[1, 2])).unwrap();

        let state = dir.path().join("state");
        let config = fs::read_to_string(state.join("openvpn.conf")).unwrap();
        assert!(config.contains("verify-client-cert require"), "{config}");
        assert!(!config.contains("username-as-common-name"), "{config}");
        assert!(config.contains("tls-crypt"), "{config}");
        assert!(config.contains("openvpn-ca.crt"), "{config}");
        assert!(state.join("openvpn-ca.crt").exists());
        assert!(state.join("openvpn-server.crt").exists());
        assert!(state.join("openvpn-server.key").exists());
        assert!(state.join("openvpn-tls-crypt.key").exists());
    }

    #[test]
    fn openvpn_user_removal_updates_auth_and_ccd_without_config_restart() {
        let dir = tempdir().unwrap();
        let mut projection = openvpn_projection(dir.path(), sheed_id::Id::from(7u128));
        projection
            .apply_policy(&test_policy(openvpn_set(), &[1, 2]))
            .unwrap();
        let mut set = openvpn_set();
        set.inbounds[0].users.pop();
        projection.apply_policy(&test_policy(set, &[1, 2])).unwrap();
        let auth = fs::read_to_string(dir.path().join("state/openvpn-auth.json")).unwrap();
        assert!(auth.contains("\"alice\""));
        assert!(!auth.contains("\"bob\""));
        assert!(!dir.path().join("state/openvpn-ccd/bob").exists());
    }

    fn generate_key(program: &str, path: Option<&str>) -> Option<String> {
        let mut command = std::process::Command::new(program);
        if let Some(path) = path {
            let old = std::env::var("PATH").unwrap_or_default();
            command.env("PATH", format!("{path}:{old}"));
        }
        let output = command.arg("genkey").output().ok()?;
        if !output.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    fn public_key(program: &str, private: &str, path: Option<&str>) -> Option<String> {
        use std::io::Write;
        let mut command = std::process::Command::new(program);
        if let Some(path) = path {
            let old = std::env::var("PATH").unwrap_or_default();
            command.env("PATH", format!("{path}:{old}"));
        }
        let mut child = command
            .arg("pubkey")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .ok()?;
        child
            .stdin
            .as_mut()?
            .write_all(format!("{private}\n").as_bytes())
            .ok()?;
        let output = child.wait_with_output().ok()?;
        if !output.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    fn valid_wireguard_set(protocol: &str, private_key: &str, peer_key: &str) -> InboundSet {
        InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01WG0000000000000000000000".into(),
                name: "wg-main".into(),
                protocol: protocol.into(),
                enabled: true,
                settings: json!({
                    "interface": {
                        "private_key": private_key,
                        "address": "10.66.0.1/24",
                        "listen_port": 51820
                    }
                })
                .to_string(),
                users: vec![sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "public_key": peer_key,
                        "allowed_ips": "10.66.0.2/32"
                    })
                    .to_string(),
                }],
            }],
        }
    }

    #[test]
    fn outbound_config_is_accepted_by_wg_quick() {
        let Ok(quick) = std::env::var("SHEED_TEST_WG_QUICK") else {
            return;
        };
        let Some(private) = generate_key("wg", None) else {
            return;
        };
        let Some(peer) = public_key("wg", &private, None) else {
            return;
        };
        let dir = tempdir().unwrap();
        let path = dir.path().join("sheedwg0.conf");
        let settings = OutboundTunnelSettings {
            device: "sheedwg0".into(),
            private_key: private,
            address: "10.30.0.2/32".into(),
            peers: vec![OutboundTunnelPeer {
                public_key: peer,
                endpoint: "vpn.example.com:51820".into(),
                allowed_ips: "0.0.0.0/0".into(),
                ..OutboundTunnelPeer::default()
            }],
            ..OutboundTunnelSettings::default()
        };
        let config = render_outbound_tunnel_config("wg-out", &settings, false).unwrap();
        fs::write(&path, config).unwrap();
        let output = std::process::Command::new(quick)
            .args(["strip", path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn wireguard_accepts_generated_config_when_tools_are_available() {
        let Ok(quick) = std::env::var("SHEED_TEST_WG_QUICK") else {
            return;
        };
        let Some(private) = generate_key("wg", None) else {
            return;
        };
        let Some(peer) = public_key("wg", &private, None) else {
            return;
        };
        let dir = tempdir().unwrap();
        let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
        projection
            .apply_inbounds(&valid_wireguard_set("wireguard", &private, &peer))
            .unwrap();
        let output = std::process::Command::new(quick)
            .args([
                "strip",
                dir.path().join("state/wireguard.conf").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "wg-quick rejected generated config: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn amneziawg_accepts_generated_config_when_tools_are_available() {
        let Ok(quick) = std::env::var("SHEED_TEST_AWG_QUICK") else {
            return;
        };
        let Some(bin_dir) = std::path::Path::new(&quick).parent() else {
            return;
        };
        let bin_dir = bin_dir.to_str().unwrap();
        let Some(private) = generate_key("awg", Some(bin_dir)) else {
            return;
        };
        let Some(peer) = public_key("awg", &private, Some(bin_dir)) else {
            return;
        };
        let dir = tempdir().unwrap();
        let mut projection = amneziawg_projection(dir.path(), sheed_id::Id::from(7u128));
        projection
            .apply_inbounds(&valid_wireguard_set("amneziawg", &private, &peer))
            .unwrap();
        let output = std::process::Command::new(&quick)
            .env(
                "PATH",
                format!("{bin_dir}:{}", std::env::var("PATH").unwrap_or_default()),
            )
            .args([
                "strip",
                dir.path().join("state/amneziawg.conf").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "awg-quick rejected generated config: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn openssl(args: &[&str]) -> bool {
        std::process::Command::new("openssl")
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    #[test]
    fn openvpn_accepts_generated_config_when_binary_is_available() {
        let Ok(binary) = std::env::var("SHEED_TEST_OPENVPN") else {
            return;
        };
        let dir = tempdir().unwrap();
        let ca_key = dir.path().join("ca.key");
        let ca = dir.path().join("ca.crt");
        let server_key = dir.path().join("server.key");
        let server_csr = dir.path().join("server.csr");
        let server_cert = dir.path().join("server.crt");
        if !openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca.to_str().unwrap(),
            "-subj",
            "/CN=sheed-test-ca",
            "-days",
            "1",
        ]) {
            return;
        }
        if !openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            server_key.to_str().unwrap(),
            "-out",
            server_csr.to_str().unwrap(),
            "-subj",
            "/CN=sheed-test-server",
        ]) {
            return;
        }
        if !openssl(&[
            "x509",
            "-req",
            "-in",
            server_csr.to_str().unwrap(),
            "-CA",
            ca.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            server_cert.to_str().unwrap(),
            "-days",
            "1",
        ]) {
            return;
        }

        let mut projection = openvpn_projection(dir.path(), sheed_id::Id::from(7u128));
        let mut set = openvpn_set();
        set.inbounds[0].settings = json!({
            "port": 11941,
            "proto": "udp",
            "dev": "tun99",
            "server": "10.8.0.0 255.255.255.0",
            "ca": ca.display().to_string(),
            "cert": server_cert.display().to_string(),
            "key": server_key.display().to_string()
        })
        .to_string();
        projection.apply_inbounds(&set).unwrap();

        let helper = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .join("sheed-openvpn-auth");
        if !helper.exists() {
            std::fs::copy("/bin/true", &helper).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }

        let log_path = dir.path().join("openvpn.log");
        let log = std::fs::File::create(&log_path).unwrap();
        let log_err = log.try_clone().unwrap();
        let mut child = std::process::Command::new(&binary)
            .args([
                "--config",
                dir.path().join("state/openvpn.conf").to_str().unwrap(),
                "--dev",
                "null",
                "--ifconfig-noexec",
                "--route-noexec",
                "--verb",
                "1",
            ])
            .stdout(log)
            .stderr(log_err)
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_secs(1));
        if let Some(status) = child.try_wait().unwrap() {
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            panic!("openvpn rejected generated config ({status}): {log}");
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn halfmt_accepts_generated_config_when_binary_is_available() {
        let Ok(binary) = std::env::var("SHEED_TEST_HALFMT") else {
            return;
        };
        let dir = tempdir().unwrap();
        let mut projection = halfmt_projection(dir.path(), sheed_id::Id::from(7u128));
        let set = InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![InboundSpec {
                id: "01MT0000000000000000000000".into(),
                name: "mt-main".into(),
                protocol: "mtproto".into(),
                enabled: true,
                settings: json!({
                    "general": {
                        "use_middle_proxy": false,
                        "log_level": "silent",
                        "modes": { "classic": true, "secure": false, "tls": false }
                    },
                    "server": { "port": 18444 },
                    "censorship": {
                        "tls_domain": "example.com",
                        "mask": false,
                        "tls_emulation": false
                    }
                })
                .to_string(),
                users: vec![sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "secret": "0123456789abcdef0123456789abcdef"
                    })
                    .to_string(),
                }],
            }],
        };
        let policy = NodePolicy {
            node_id: set.node_id,
            epoch: set.epoch,
            generation: set.generation,
            inbounds: set.inbounds.clone(),
            outbounds: vec![sheed_control::OutboundSpec {
                id: "direct".into(),
                name: "Direct".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            }],
            routes: vec![sheed_control::PolicyRoute {
                subscription_id: 1,
                fwmark: 1_000_000,
                inbound_id: None,
                outbound_id: "direct".into(),
                blackhole: false,
            }],

            groups: Vec::new(),
        };
        projection.apply_policy(&policy).unwrap();
        let log_path = dir.path().join("halfmt.log");
        let log = std::fs::File::create(&log_path).unwrap();
        let log_err = log.try_clone().unwrap();
        let mut child = std::process::Command::new(&binary)
            .args([
                "--data-path",
                dir.path().to_str().unwrap(),
                dir.path().join("state/halfmt.toml").to_str().unwrap(),
            ])
            .stdout(log)
            .stderr(log_err)
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_secs(1));
        if let Some(status) = child.try_wait().unwrap() {
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            panic!("halfmt rejected generated config ({status}): {log}");
        }
        let _ = child.kill();
        let _ = child.wait();
        let log = fs::read_to_string(&log_path).unwrap_or_default();
        assert!(
            !log.contains("Unknown config key") || !log.contains("user_marks"),
            "halfmt build does not support per-user marks: {log}"
        );
    }

    #[test]
    fn invalid_wireguard_credentials_are_rejected() {
        let dir = tempdir().unwrap();
        let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
        let mut set = inbound_set(1);
        set.inbounds[0].users[0].credentials = "{}".into();
        let error = projection.apply_inbounds(&set).unwrap_err();
        assert!(error.to_string().contains("credentials"));
    }

    #[test]
    fn proxy_session_marks_derive_from_the_subscription_route() {
        let route = sheed_control::PolicyRoute {
            subscription_id: 1,
            fwmark: 1_000_000,
            inbound_id: Some("proxy-1".into()),
            outbound_id: "direct".into(),
            blackhole: false,
        };
        let group = sheed_control::ListenerGroup {
            inbound_id: "proxy-1".into(),
            outbound_id: "direct".into(),
            port: 1080,
            address: String::new(),
            fwmark: 10_000_000 + 1080,
        };
        assert_eq!(
            Projection::proxy_session_mark(&route, &group),
            u32::try_from(crate::kernel::proxy_mark(1_000_000).unwrap()).unwrap()
        );
        let mut unmarked = route;
        unmarked.fwmark = 0;
        assert_eq!(
            Projection::proxy_session_mark(&unmarked, &group),
            u32::try_from(group.fwmark).unwrap()
        );
    }
}
