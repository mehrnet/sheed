//! Local data-plane projection.
//!
//! The panel is authoritative for inbounds and credentials. The control plane
//! sends a complete [`InboundSet`] for this node; this module keeps the
//! last-good desired state and renders protocol-specific configuration. The
//! WireGuard and Xray/VLESS adapters share the same envelope, so a panel can
//! assign either protocol to a node.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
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
use crate::xray::{self, RenderedXray};
use crate::xray_api::{self, XrayApi};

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

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct OutboundXraySettings {
    device: String,
    gateway: Vec<String>,
    mtu: Option<u16>,
    dns: Vec<String>,
    /// Complete Xray outbound object, including protocol, settings, and stream
    /// settings.
    outbound: serde_json::Value,
    routing: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
struct WireGuardCredentials {
    public_key: String,
    allowed_ips: String,
    preshared_key: Option<String>,
    persistent_keepalive: Option<u16>,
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
    xray_config: PathBuf,
    xray_workdir: PathBuf,
}

struct CoreCommands {
    xray_api: String,
    xray_access_log: bool,
    xray_binary: String,
    xray_args: Vec<String>,
    openvpn_binary: String,
    openvpn_args: Vec<String>,
    l2tp_binary: String,
    l2tp_args: Vec<String>,
    l2tp_dictionary: String,
    strongswan_binary: String,
    swanctl_binary: String,
    halfmt_binary: String,
    halfmt_args: Vec<String>,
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
    xray_config_path: PathBuf,
    xray_api: String,
    routes: Vec<PolicyRoute>,
    assignments: BTreeMap<u64, Assignment>,
    inbounds: Option<InboundSet>,
    generation: u64,
    last_good: Option<DesiredState>,
    applier: Option<WireGuardApplier>,
    last_wireguard_config: Option<String>,
    amneziawg_applier: Option<WireGuardApplier>,
    last_amneziawg_config: Option<String>,
    openvpn_process: Option<ProcessSupervisor>,
    last_openvpn_signature: Option<String>,
    l2tp_process: Option<ProcessSupervisor>,
    last_l2tp_signature: Option<String>,
    l2tp_dictionary: String,
    strongswan_process: Option<ProcessSupervisor>,
    swanctl_loader: Option<strongswan::Swanctl>,
    last_swanctl: Option<String>,
    halfmt_process: Option<ProcessSupervisor>,
    last_halfmt_signature: Option<String>,
    xray_process: Option<ProcessSupervisor>,
    xray_api_client: Option<XrayApi>,
    last_xray: Option<RenderedXray>,
    xray_access_path: Option<PathBuf>,
    xray_access_log: Option<LogTail>,
    core_logs: BTreeMap<DataPlaneKind, Vec<LogTail>>,
    outbounds: Vec<sheed_control::OutboundSpec>,
    outbound_dir: PathBuf,
    outbound_tunnels: BTreeMap<String, OutboundTunnel>,
    outbound_openvpn: BTreeMap<String, OpenVpnOutbound>,
    outbound_xray: BTreeMap<String, XrayOutbound>,
    openvpn_binary: String,
    openvpn_args: Vec<String>,
    xray_binary: String,
    xray_args: Vec<String>,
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

struct XrayOutbound {
    device: String,
    config: String,
    path: PathBuf,
    process: Option<ProcessSupervisor>,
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
                xray_config: instance.xray_config_path(),
                xray_workdir: instance.root.clone(),
            },
            CoreCommands {
                xray_api: instance.config.data_plane.xray_api.clone(),
                xray_access_log: instance.config.data_plane.xray_access_log,
                xray_binary: instance.config.data_plane.xray_binary.clone(),
                xray_args: instance.config.data_plane.xray_args.clone(),
                openvpn_binary: instance.config.data_plane.openvpn_binary.clone(),
                openvpn_args: instance.config.data_plane.openvpn_args.clone(),
                l2tp_binary: instance.config.data_plane.l2tp_binary.clone(),
                l2tp_args: instance.config.data_plane.l2tp_args.clone(),
                l2tp_dictionary: instance.config.data_plane.l2tp_dictionary.clone(),
                strongswan_binary: instance.config.data_plane.strongswan_binary.clone(),
                swanctl_binary: instance.config.data_plane.swanctl_binary.clone(),
                halfmt_binary: instance.config.data_plane.halfmt_binary.clone(),
                halfmt_args: instance.config.data_plane.halfmt_args.clone(),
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
            xray_config: xray_config_path,
            xray_workdir,
        } = paths;
        let CoreCommands {
            xray_api,
            xray_access_log,
            xray_binary,
            xray_args,
            openvpn_binary,
            openvpn_args,
            l2tp_binary,
            l2tp_args,
            l2tp_dictionary,
            strongswan_binary,
            swanctl_binary,
            halfmt_binary,
            halfmt_args,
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
            spec.workdir = Some(xray_workdir.clone());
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
            spec.workdir = Some(xray_workdir.clone());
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
            .workdir(xray_workdir.clone());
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
            spec.workdir = Some(xray_workdir.clone());
            Some(ProcessSupervisor::new(spec))
        } else {
            None
        };
        let xray_process = if apply && kinds.contains(&DataPlaneKind::Xray) {
            let mut spec = ProcessSpec::new(
                "xray",
                xray_binary.clone(),
                xray_config_path.with_file_name("xray.log"),
            );
            spec.args = xray_args.clone();
            spec.args.push(xray_config_path.display().to_string());
            spec.workdir = Some(xray_workdir.clone());
            Some(ProcessSupervisor::new(spec))
        } else {
            None
        };
        let xray_api_client = if apply && kinds.contains(&DataPlaneKind::Xray) {
            Some(XrayApi::new(
                xray_binary.clone(),
                xray_api.clone(),
                xray_config_path
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from(".")),
            ))
        } else {
            None
        };
        let xray_access_path = (apply && xray_access_log && kinds.contains(&DataPlaneKind::Xray))
            .then(|| xray_config_path.with_file_name("xray-access.log"));
        let xray_access_tail = xray_access_path
            .as_ref()
            .map(|path| LogTail::count_all(path.clone()));
        let mut core_logs: BTreeMap<DataPlaneKind, Vec<LogTail>> = BTreeMap::new();
        if apply {
            let openvpn_log = openvpn_config_path.with_file_name("openvpn.log");
            let l2tp_log = l2tp_config_path.with_file_name("l2tp.log");
            let strongswan_log = strongswan_config_path.with_file_name("strongswan.log");
            let halfmt_log = halfmt_config_path.with_file_name("halfmt.log");
            let xray_log = xray_config_path.with_file_name("xray.log");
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
                    DataPlaneKind::Xray => vec![LogTail::new(
                        xray_log.clone(),
                        vec!["rejected", "invalid user", "authentication failed"],
                    )],
                    DataPlaneKind::Wireguard | DataPlaneKind::Amneziawg | DataPlaneKind::None => {
                        Vec::new()
                    }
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
            xray_config_path,
            xray_api,
            routes: Vec::new(),
            assignments: BTreeMap::new(),
            inbounds: None,
            generation,
            last_good,
            applier,
            last_wireguard_config: None,
            amneziawg_applier,
            last_amneziawg_config: None,
            openvpn_process,
            last_openvpn_signature: None,
            l2tp_process,
            last_l2tp_signature: None,
            l2tp_dictionary,
            strongswan_process,
            swanctl_loader,
            last_swanctl: None,
            halfmt_process,
            last_halfmt_signature: None,
            xray_process,
            xray_api_client,
            last_xray: None,
            xray_access_path,
            xray_access_log: xray_access_tail,
            core_logs,
            outbounds: Vec::new(),
            outbound_dir: xray_workdir.join("state/outbounds"),
            outbound_tunnels: BTreeMap::new(),
            outbound_openvpn: BTreeMap::new(),
            outbound_xray: BTreeMap::new(),
            openvpn_binary,
            openvpn_args,
            xray_binary,
            xray_args,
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
        if kinds.contains(&DataPlaneKind::Xray)
            && let Some(state) = &projection.last_good
            && state.inbounds_received
            && !state
                .inbounds
                .iter()
                .any(|inbound| inbound.protocol == "vless")
            && projection.xray_config_path.exists()
        {
            fs::remove_file(&projection.xray_config_path).with_context(|| {
                format!("removing stale {}", projection.xray_config_path.display())
            })?;
            if let Some(process) = &mut projection.xray_process {
                process.stop()?;
            }
        }
        if kinds.contains(&DataPlaneKind::Xray)
            && apply
            && projection.last_good.as_ref().is_some_and(|state| {
                state.inbounds_received
                    && state
                        .inbounds
                        .iter()
                        .any(|inbound| inbound.protocol == "vless")
            })
            && projection.xray_config_path.exists()
            && let Some(process) = &mut projection.xray_process
        {
            process.start()?;
        }
        Ok(Some(projection))
    }

    /// Health, session count, and authentication failures for every active core.
    pub fn core_metrics(&mut self, now_ms: u64) -> Vec<CoreMetrics> {
        let now = now_ms / 1000;
        let kinds = self.kinds.clone();
        let mut out = Vec::with_capacity(kinds.len());
        for kind in kinds {
            let mut rx_bytes = 0u64;
            let mut tx_bytes = 0u64;
            let mut requests = 0u64;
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
                DataPlaneKind::Xray => {
                    if let Some(traffic) = self
                        .xray_api_client
                        .as_mut()
                        .and_then(|api| api.traffic().ok())
                    {
                        rx_bytes = traffic.uplink;
                        tx_bytes = traffic.downlink;
                    }
                    requests = self
                        .xray_access_log
                        .as_mut()
                        .map(LogTail::scan)
                        .unwrap_or(0);
                    (
                        self.xray_process
                            .as_mut()
                            .is_some_and(ProcessSupervisor::is_running),
                        self.configured_users(&["vless"]),
                    )
                }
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
                DataPlaneKind::Xray => self.refresh_xray()?,
            }
        }
        self.last_good = Some(state);
        Ok(())
    }

    fn refresh_outbounds(&mut self) -> Result<()> {
        self.refresh_tunnel_outbounds()?;
        self.refresh_openvpn_outbounds()?;
        self.refresh_xray_outbounds()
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

    fn refresh_xray_outbounds(&mut self) -> Result<()> {
        let mut desired: BTreeMap<String, (String, PathBuf, String)> = BTreeMap::new();
        for outbound in self.outbounds.iter().filter(|outbound| outbound.enabled) {
            if outbound.protocol != "xray" {
                continue;
            }
            let settings: OutboundXraySettings = serde_json::from_str(&outbound.settings)
                .with_context(|| {
                    format!(
                        "parsing Xray outbound settings for {} ({})",
                        outbound.id, outbound.name
                    )
                })?;
            if settings.device.trim().is_empty() {
                continue;
            }
            validate_no_newlines("outbound.device", &settings.device)?;
            let config = render_xray_outbound_config(&outbound.id, &settings)?;
            let path = self
                .outbound_dir
                .join(format!("{}.xray.json", settings.device));
            desired.insert(outbound.id.clone(), (config, path, settings.device));
        }

        let mut next = BTreeMap::new();
        for (id, (config, path, device)) in desired {
            let existing = self.outbound_xray.remove(&id);
            let mut entry = match existing {
                Some(entry) if entry.path == path && entry.config == config => entry,
                Some(mut entry) => {
                    if let Some(process) = &mut entry.process {
                        process.stop()?;
                    }
                    if entry.path != path {
                        let _ = fs::remove_file(&entry.path);
                    }
                    XrayOutbound {
                        device,
                        config: String::new(),
                        path,
                        process: None,
                    }
                }
                None => XrayOutbound {
                    device,
                    config: String::new(),
                    path,
                    process: None,
                },
            };
            if entry.config != config {
                write_atomic(&entry.path, config.as_bytes(), true)?;
                if self.apply {
                    let mut spec = ProcessSpec::new(
                        "xray-out",
                        self.xray_binary.clone(),
                        entry.path.with_file_name(format!("{}.log", entry.device)),
                    );
                    spec.args = self.xray_args.clone();
                    spec.args.push(entry.path.display().to_string());
                    spec.workdir = entry.path.parent().map(Path::to_path_buf);
                    let mut process = ProcessSupervisor::new(spec);
                    process.start()?;
                    entry.process = Some(process);
                }
                entry.config = config;
            }
            next.insert(id, entry);
        }
        for (_, mut entry) in std::mem::take(&mut self.outbound_xray) {
            if let Some(process) = &mut entry.process {
                process.stop()?;
            }
            let _ = fs::remove_file(&entry.path);
        }
        self.outbound_xray = next;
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
            .find(|inbound| inbound.protocol == "wireguard");
        let Some(inbound) = inbound else {
            if self.wireguard_config_path.exists() {
                if let Some(applier) = &mut self.applier {
                    applier.down(&self.wireguard_config_path)?;
                }
                fs::remove_file(&self.wireguard_config_path).with_context(|| {
                    format!("removing {}", self.wireguard_config_path.display())
                })?;
            }
            self.last_wireguard_config = None;
            return Ok(());
        };
        let config = render_wireguard_config(&self.node_id, inbound, false)?;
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
            .find(|inbound| inbound.protocol == "openvpn");
        let Some(inbound) = inbound else {
            if let Some(process) = &mut self.openvpn_process {
                process.stop()?;
            }
            let _ = fs::remove_file(&self.openvpn_config_path);
            let _ = fs::remove_file(&self.openvpn_auth_path);
            let _ = fs::remove_dir_all(&self.openvpn_ccd_path);
            self.last_openvpn_signature = None;
            return Ok(());
        };
        let helper = std::env::current_exe()
            .ok()
            .and_then(|path| {
                path.parent()
                    .map(|parent| parent.join("sheed-openvpn-auth"))
            })
            .unwrap_or_else(|| PathBuf::from("sheed-openvpn-auth"));
        let inbound = materialize_openvpn_pems(inbound, &self.openvpn_config_path)?;
        let rendered = render_openvpn(
            &inbound,
            &self.openvpn_config_path,
            &self.openvpn_ccd_path,
            &self.openvpn_auth_path,
            &helper,
        )?;
        write_atomic(&self.openvpn_config_path, rendered.config.as_bytes(), false)?;
        write_atomic(&self.openvpn_auth_path, rendered.auth.as_bytes(), true)?;
        fs::create_dir_all(&self.openvpn_ccd_path)
            .with_context(|| format!("creating {}", self.openvpn_ccd_path.display()))?;
        let existing = fs::read_dir(&self.openvpn_ccd_path)
            .with_context(|| format!("reading {}", self.openvpn_ccd_path.display()))?
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect::<BTreeSet<_>>();
        for (name, body) in &rendered.ccd {
            write_atomic(&self.openvpn_ccd_path.join(name), body.as_bytes(), true)?;
        }
        for name in existing.difference(&rendered.ccd.keys().cloned().collect()) {
            let _ = fs::remove_file(self.openvpn_ccd_path.join(name));
        }
        if let Some(process) = &mut self.openvpn_process {
            if !process.is_running() {
                process.start()?;
            } else if self.last_openvpn_signature.as_deref() != Some(rendered.signature.as_str()) {
                process.restart()?;
            }
        }
        self.last_openvpn_signature = Some(rendered.signature);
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
            return Ok(());
        };
        let inbound = inbound.clone();
        let rendered = render_l2tp(&inbound, &self.l2tp_secrets_path, &self.l2tp_dictionary)?;
        write_atomic(&self.l2tp_config_path, rendered.config.as_bytes(), false)?;
        write_atomic(&self.l2tp_secrets_path, rendered.secrets.as_bytes(), true)?;
        if inbound.protocol == "l2tp-ipsec" {
            let swanctl = render_l2tp_ipsec_swanctl(&inbound)?;
            write_atomic(&self.swanctl_config_path, swanctl.as_bytes(), true)?;
            self.apply_strongswan(&inbound, &swanctl)?;
        } else {
            self.stop_strongswan()?;
        }
        if let Some(process) = &mut self.l2tp_process {
            if !process.is_running() {
                process.start()?;
            } else if self.last_l2tp_signature.as_deref() == Some(rendered.signature.as_str()) {
                process.signal("USR1")?;
            } else {
                process.restart()?;
            }
        }
        self.last_l2tp_signature = Some(rendered.signature);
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
            return Ok(());
        };
        let inbound = inbound.clone();
        let swanctl = render_ikev2_swanctl(&inbound)?;
        if fs::read_to_string(&self.swanctl_config_path)
            .ok()
            .as_deref()
            != Some(swanctl.as_str())
        {
            write_atomic(&self.swanctl_config_path, swanctl.as_bytes(), true)?;
        }
        self.apply_strongswan(&inbound, &swanctl)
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
            return Ok(());
        };
        let rendered = render_halfmt(inbound, &self.routes)?;
        write_atomic(&self.halfmt_config_path, rendered.config.as_bytes(), true)?;
        if let Some(process) = &mut self.halfmt_process {
            if !process.is_running() {
                process.start()?;
            } else if self.last_halfmt_signature.as_deref() != Some(rendered.signature.as_str()) {
                process.restart()?;
            }
        }
        self.last_halfmt_signature = Some(rendered.signature);
        Ok(())
    }

    fn refresh_xray(&mut self) -> Result<()> {
        let Some(set) = self.inbounds.as_ref() else {
            // Assignments can arrive before the first desired inbound set.
            // Keep the last-good config until the panel says it is empty.
            return Ok(());
        };
        let inbounds = set
            .inbounds
            .iter()
            .filter(|inbound| inbound.protocol == "vless")
            .collect::<Vec<_>>();
        if inbounds.is_empty() {
            if let Some(process) = &mut self.xray_process {
                process.stop()?;
            }
            if self.xray_config_path.exists() {
                fs::remove_file(&self.xray_config_path)
                    .with_context(|| format!("removing {}", self.xray_config_path.display()))?;
            }
            self.last_xray = None;
            return Ok(());
        }
        let next = xray::render_with_access_log(
            &inbounds,
            &self.routes,
            &self.xray_api,
            self.xray_access_path.as_deref(),
        )?;
        let previous = self.last_xray.clone();
        if let Some(process) = &mut self.xray_process {
            if !process.is_running() {
                write_atomic(&self.xray_config_path, next.config.as_bytes(), true)?;
                process.start()?;
                self.last_xray = Some(next);
                return Ok(());
            }
            if previous
                .as_ref()
                .is_some_and(|old| old.signature == next.signature)
            {
                let ops = previous
                    .as_ref()
                    .map(|old| xray_api::plan(old, &next))
                    .unwrap_or_default();
                if ops.is_empty() && previous.as_ref().map(|old| &old.config) == Some(&next.config)
                {
                    self.last_xray = Some(next);
                    return Ok(());
                }
                write_atomic(&self.xray_config_path, next.config.as_bytes(), true)?;
                if let Some(api) = &mut self.xray_api_client
                    && let Err(error) = api.apply(&ops)
                {
                    eprintln!(
                        "Xray API update failed: {error:#}; restarting Xray with the new config"
                    );
                    process.restart()?;
                }
                self.last_xray = Some(next);
                return Ok(());
            }
            write_atomic(&self.xray_config_path, next.config.as_bytes(), true)?;
            process.restart()?;
            self.last_xray = Some(next);
            return Ok(());
        }
        if previous.as_ref().map(|old| &old.config) != Some(&next.config) {
            write_atomic(&self.xray_config_path, next.config.as_bytes(), true)?;
        }
        self.last_xray = Some(next);
        Ok(())
    }
}

fn tunnel_applier(protocol: &str, config_path: &Path) -> Result<WireGuardApplier> {
    if protocol == "amneziawg" {
        WireGuardApplier::for_config_with_tools(config_path, WireGuardTools::AmneziaWg)
    } else {
        WireGuardApplier::for_config(config_path)
    }
}

fn render_xray_outbound_config(
    outbound_id: &str,
    settings: &OutboundXraySettings,
) -> Result<String> {
    if settings.gateway.is_empty() {
        bail!("Xray outbound {outbound_id} needs at least one gateway prefix");
    }
    if !settings.outbound.is_object() {
        bail!("Xray outbound {outbound_id} needs an `outbound` object");
    }
    for gateway in &settings.gateway {
        validate_no_newlines("gateway", gateway)?;
    }
    let mut tun = serde_json::json!({
        "name": settings.device,
        "mtu": settings.mtu.unwrap_or(1500),
        "gateway": settings.gateway,
        "userLevel": 0
    });
    if !settings.dns.is_empty() {
        tun["dns"] = serde_json::json!(settings.dns);
    }
    let mut config = serde_json::json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": tun
        }],
        "outbounds": [settings.outbound.clone()]
    });
    if !settings.routing.is_empty() {
        config["routing"] = serde_json::json!({ "rules": settings.routing });
    }
    let mut encoded = serde_json::to_string_pretty(&config)
        .with_context(|| format!("encoding Xray outbound {outbound_id}"))?;
    encoded.push('\n');
    Ok(encoded)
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
    out.push_str(&format!("Address = {}\n", settings.interface.address));
    if let Some(port) = settings.interface.listen_port {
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
    for user in &inbound.users {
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
        validate_no_newlines("peer.allowed_ips", &credentials.allowed_ips)?;
        out.push_str(&format!(
            "\n# subscription {}\n[Peer]\n",
            user.subscription_id
        ));
        out.push_str(&format!("PublicKey = {}\n", credentials.public_key));
        if let Some(key) = &credentials.preshared_key {
            validate_no_newlines("peer.preshared_key", key)?;
            out.push_str(&format!("PresharedKey = {key}\n"));
        }
        out.push_str(&format!("AllowedIPs = {}\n", credentials.allowed_ips));
        if let Some(keepalive) = credentials.persistent_keepalive {
            out.push_str(&format!("PersistentKeepalive = {keepalive}\n"));
        }
    }
    Ok(out)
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
    signature: String,
}

/// Write panel-issued PEM material next to the config and point the settings at
/// those files, so the rest of the renderer keeps working with paths.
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

fn render_openvpn(
    inbound: &InboundSpec,
    config_path: &Path,
    ccd_path: &Path,
    auth_path: &Path,
    auth_helper: &Path,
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
    let status = config_path.with_file_name("openvpn-status.log");
    let mut out = String::from("# Generated by sheed-node. Do not edit by hand.\n");
    out.push_str(&format!("# inbound: {}\n\n", inbound.id));
    out.push_str(&format!("port {}\n", settings.port));
    out.push_str(&format!("proto {}\n", settings.proto));
    out.push_str(&format!("dev {}\n", settings.dev));
    out.push_str("topology subnet\n");
    out.push_str(&format!("server {}\n", settings.server));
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
    let mut ccd = BTreeMap::new();
    let mut usernames = BTreeSet::new();
    if !matches!(mode, OpenVpnAuthMode::None) {
        for user in inbound.users.iter().filter(|user| user.enabled) {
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
        signature: inbound.settings.clone(),
    })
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
    signature: String,
}

fn render_halfmt(inbound: &InboundSpec, routes: &[PolicyRoute]) -> Result<HalfmtRendered> {
    let mut value: toml::Value = serde_json::from_str(&inbound.settings)
        .with_context(|| format!("parsing halfmt settings for inbound {}", inbound.id))?;
    let table = value.as_table_mut().with_context(|| {
        format!(
            "halfmt settings for inbound {} must be an object",
            inbound.id
        )
    })?;
    let port = table
        .get("server")
        .and_then(|server| server.get("port"))
        .and_then(toml::Value::as_integer)
        .filter(|port| (1..=u16::MAX as i64).contains(port))
        .with_context(|| format!("halfmt inbound {} needs server.port", inbound.id))?;
    let _ = port;
    let access = table
        .entry("access".to_owned())
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    let access = access
        .as_table_mut()
        .with_context(|| format!("halfmt inbound {} access must be an object", inbound.id))?;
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
    let mut default_marks = BTreeMap::new();
    let mut specific_marks = BTreeMap::new();
    for route in routes {
        match route.inbound_id.as_deref() {
            Some(inbound_id) => {
                specific_marks.insert((inbound_id, route.subscription_id), route.fwmark);
            }
            None => {
                default_marks.insert(route.subscription_id, route.fwmark);
            }
        }
    }
    let mut user_marks = toml::Table::new();
    for user in inbound.users.iter().filter(|user| user.enabled) {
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
        if let Some(mark) = specific_marks
            .get(&(inbound.id.as_str(), user.subscription_id))
            .copied()
            .or_else(|| default_marks.get(&user.subscription_id).copied())
        {
            user_marks.insert(username.to_owned(), toml::Value::Integer(mark as i64));
        }
    }
    if !user_marks.is_empty() {
        access.insert("user_marks".to_owned(), toml::Value::Table(user_marks));
    }
    let config = toml::to_string_pretty(&value).context("encoding halfmt config")?;
    Ok(HalfmtRendered {
        signature: config.clone(),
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
    signature: String,
}

fn render_l2tp(
    inbound: &InboundSpec,
    secrets_path: &Path,
    dictionary: &str,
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
    for user in inbound.users.iter().filter(|user| user.enabled) {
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
    for line in &settings.extra {
        out.push_str(line);
        out.push('\n');
    }
    Ok(L2tpRendered {
        config: out,
        secrets,
        signature: inbound.settings.clone(),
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

fn render_ikev2_swanctl(inbound: &InboundSpec) -> Result<String> {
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
    }
    let mut users = Vec::new();
    let mut usernames = BTreeSet::new();
    for user in inbound.users.iter().filter(|user| user.enabled) {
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
        users.push(User {
            username: username.to_owned(),
            password: password.to_owned(),
            address,
        });
    }

    let static_addresses = users.iter().any(|user| user.address.is_some());
    let mut out = String::from("# Generated by sheed-node. Do not edit by hand.\n");
    out.push_str("connections {\n");
    if static_addresses {
        for (index, user) in users.iter().enumerate() {
            let Some(address) = &user.address else {
                bail!(
                    "IKEv2 user {} needs a static address when any user has one",
                    user.username
                );
            };
            let prefix = if address.contains(':') { 128 } else { 32 };
            out.push_str(&format!("  ikev2-{} {{\n    version = 2\n", index + 1));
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
            out.push_str(&format!("    pools = pool-{}\n", index + 1));
            out.push_str(&format!(
                "    children {{\n      ikev2 {{\n        local_ts = 0.0.0.0/0\n        remote_ts = {address}/{prefix}\n        esp_proposals = {}\n        start_action = trap\n      }}\n    }}\n  }}\n",
                esp_proposals.join(",")
            ));
        }
    } else {
        out.push_str("  ikev2 {\n    version = 2\n");
        out.push_str(&format!(
            "    local_addrs = {local_addrs}\n    remote_addrs = %any\n"
        ));
        out.push_str(&format!("    proposals = {}\n", proposals.join(",")));
        out.push_str(&format!(
            "    local {{\n      auth = pubkey\n      certs = {}\n      id = {}\n    }}\n",
            swanctl_quote(cert)?,
            swanctl_quote(server_id)?
        ));
        out.push_str("    remote {\n      auth = eap-mschapv2\n      eap_id = %any\n    }\n");
        out.push_str(&format!(
            "    children {{\n      ikev2 {{\n        local_ts = 0.0.0.0/0\n        remote_ts = dynamic\n        esp_proposals = {}\n        start_action = trap\n      }}\n    }}\n  }}\n",
            esp_proposals.join(",")
        ));
    }
    out.push_str("}\n");
    out.push_str("pools {\n");
    if static_addresses {
        for (index, user) in users.iter().enumerate() {
            let address = user.address.as_deref().unwrap_or_default();
            let prefix = if address.contains(':') { 128 } else { 32 };
            out.push_str(&format!(
                "  pool-{} {{\n    addrs = {}\n",
                index + 1,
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
    Ok(out)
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
                xray_config: dir.join("state/xray.json"),
                xray_workdir: dir.to_path_buf(),
            },
            CoreCommands {
                xray_api: "127.0.0.1:10085".into(),
                xray_access_log: false,
                xray_binary: "xray".into(),
                xray_args: vec!["run".into(), "-c".into()],
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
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
                xray_config: dir.path().join("state/xray.json"),
                xray_workdir: dir.path().to_path_buf(),
            },
            CoreCommands {
                xray_api: "127.0.0.1:10085".into(),
                xray_access_log: false,
                xray_binary: "xray".into(),
                xray_args: vec!["run".into(), "-c".into()],
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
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

    fn vless_set(generation: u64) -> InboundSet {
        InboundSet {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation,
            inbounds: vec![InboundSpec {
                id: "01VLESS0000000000000000000".into(),
                name: "vless-main".into(),
                protocol: "vless".into(),
                enabled: true,
                settings: json!({
                    "listen": "0.0.0.0",
                    "port": 443,
                    "streamSettings": { "network": "tcp", "security": "tls" }
                })
                .to_string(),
                users: vec![
                    sheed_control::InboundUser {
                        subscription_id: 1,
                        enabled: true,
                        credentials: json!({
                            "id": "11111111-1111-1111-1111-111111111111",
                            "flow": "xtls-rprx-vision"
                        })
                        .to_string(),
                    },
                    sheed_control::InboundUser {
                        subscription_id: 2,
                        enabled: false,
                        credentials: json!({
                            "id": "22222222-2222-2222-2222-222222222222"
                        })
                        .to_string(),
                    },
                ],
            }],
        }
    }

    fn vless_policy(generation: u64) -> NodePolicy {
        let set = vless_set(generation);
        NodePolicy {
            node_id: set.node_id,
            epoch: set.epoch,
            generation: set.generation,
            inbounds: set.inbounds,
            outbounds: vec![],
            routes: vec![
                PolicyRoute {
                    subscription_id: 1,
                    fwmark: 1_000_000,
                    inbound_id: None,
                    outbound_id: "outbound-1".into(),
                    blackhole: false,
                },
                PolicyRoute {
                    subscription_id: 2,
                    fwmark: 2_000_000,
                    inbound_id: None,
                    outbound_id: "outbound-1".into(),
                    blackhole: false,
                },
            ],
        }
    }

    fn xray_projection(dir: &Path, node_id: sheed_id::Id) -> Projection {
        Projection::with_paths(
            node_id,
            vec![DataPlaneKind::Xray],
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
                xray_config: dir.join("state/xray.json"),
                xray_workdir: dir.to_path_buf(),
            },
            CoreCommands {
                xray_api: "127.0.0.1:10085".into(),
                xray_access_log: false,
                xray_binary: "xray".into(),
                xray_args: vec!["run".into(), "-c".into()],
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
            },
            false,
        )
        .unwrap()
        .unwrap()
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
                xray_config: dir.join("state/xray.json"),
                xray_workdir: dir.to_path_buf(),
            },
            CoreCommands {
                xray_api: "127.0.0.1:10085".into(),
                xray_access_log: false,
                xray_binary: "xray".into(),
                xray_args: vec!["run".into(), "-c".into()],
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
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
                xray_config: dir.join("state/xray.json"),
                xray_workdir: dir.to_path_buf(),
            },
            CoreCommands {
                xray_api: "127.0.0.1:10085".into(),
                xray_access_log: false,
                xray_binary: "xray".into(),
                xray_args: vec!["run".into(), "-c".into()],
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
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
                xray_config: dir.join("state/xray.json"),
                xray_workdir: dir.to_path_buf(),
            },
            CoreCommands {
                xray_api: "127.0.0.1:10085".into(),
                xray_access_log: false,
                xray_binary: "xray".into(),
                xray_args: vec!["run".into(), "-c".into()],
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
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
                xray_config: dir.join("state/xray.json"),
                xray_workdir: dir.to_path_buf(),
            },
            CoreCommands {
                xray_api: "127.0.0.1:10085".into(),
                xray_access_log: false,
                xray_binary: "xray".into(),
                xray_args: vec!["run".into(), "-c".into()],
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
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
                xray_config: dir.join("state/xray.json"),
                xray_workdir: dir.to_path_buf(),
            },
            CoreCommands {
                xray_api: "127.0.0.1:10085".into(),
                xray_access_log: false,
                xray_binary: "xray".into(),
                xray_args: vec!["run".into(), "-c".into()],
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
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
                        loaded = Some(Err(std::process::Output {
                            status: std::process::ExitStatus::default(),
                            stdout: Vec::new(),
                            stderr:
                                b"swanctl did not respond within 10s (charon VICI unresponsive)"
                                    .to_vec(),
                        }));
                        break;
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
        match loaded {
            Some(Ok(())) => {}
            Some(Err(output)) => panic!(
                "swanctl rejected generated config: {}\ncharon: {}",
                String::from_utf8_lossy(&output.stderr),
                fs::read_to_string(&log_path).unwrap_or_default()
            ),
            None => panic!(
                "charon did not create a VICI socket: {}",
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
        projection.apply_inbounds(&set).unwrap();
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
        projection.apply_inbounds(&set).unwrap();
        let swanctl = fs::read_to_string(dir.path().join("state/swanctl.conf")).unwrap();
        assert!(swanctl.contains("eap_id = \"alice\""));
        assert!(swanctl.contains("remote_ts = 10.20.0.10/32"));
        assert!(swanctl.contains("pools = pool-1"));
        assert!(swanctl.contains("addrs = \"10.20.0.10/32\""));
        assert!(swanctl.contains("addrs = \"10.20.0.11/32\""));
        assert!(!swanctl.contains("addrs = \"10.20.0.0/24\""));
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
        let error = projection.apply_inbounds(&set).unwrap_err();
        assert!(error.to_string().contains("needs a static address"));
    }

    #[test]
    fn projection_runs_multiple_core_kinds() {
        let dir = tempdir().unwrap();
        let mut projection = projection_with_kinds(
            dir.path(),
            sheed_id::Id::from(7u128),
            vec![DataPlaneKind::Wireguard, DataPlaneKind::Xray],
        );
        let metrics = projection.core_metrics(0);
        assert_eq!(metrics.len(), 2);
        assert_eq!(metrics[0].core, "wireguard");
        assert_eq!(metrics[1].core, "xray");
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
                xray_config: dir.path().join("state/xray.json"),
                xray_workdir: dir.path().to_path_buf(),
            },
            CoreCommands {
                xray_api: "127.0.0.1:10085".into(),
                xray_access_log: false,
                xray_binary: "xray".into(),
                xray_args: vec!["run".into(), "-c".into()],
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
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
    fn outbound_xray_writes_tun_config() {
        let dir = tempdir().unwrap();
        let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
        let policy = NodePolicy {
            node_id: sheed_id::Id::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![],
            outbounds: vec![sheed_control::OutboundSpec {
                id: "xray-out".into(),
                name: "Xray out".into(),
                protocol: "xray".into(),
                enabled: true,
                settings: json!({
                    "device": "sheedxtun0",
                    "gateway": ["10.98.0.1/24"],
                    "outbound": {
                        "tag": "remote",
                        "protocol": "vless",
                        "settings": {"vnext": [{"address": "vpn.example.com", "port": 443}]}
                    }
                })
                .to_string(),
            }],
            routes: vec![],
        };
        projection.apply_policy(&policy).unwrap();
        let text =
            fs::read_to_string(dir.path().join("state/outbounds/sheedxtun0.xray.json")).unwrap();
        let config: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(config["inbounds"][0]["protocol"], "tun");
        assert_eq!(config["inbounds"][0]["settings"]["name"], "sheedxtun0");
        assert_eq!(
            config["inbounds"][0]["settings"]["gateway"][0],
            "10.98.0.1/24"
        );
        assert_eq!(config["outbounds"][0]["protocol"], "vless");
    }

    #[test]
    fn xray_outbound_config_is_accepted_by_xray() {
        let Ok(xray) = std::env::var("SHEED_TEST_XRAY") else {
            return;
        };
        let dir = tempdir().unwrap();
        let path = dir.path().join("sheedxtun0.xray.json");
        let settings = OutboundXraySettings {
            device: "sheedxtun0".into(),
            gateway: vec!["10.98.0.1/24".into()],
            outbound: json!({"tag": "direct", "protocol": "freedom"}),
            ..OutboundXraySettings::default()
        };
        let config = render_xray_outbound_config("xray-out", &settings).unwrap();
        fs::write(&path, config).unwrap();
        let output = std::process::Command::new(xray)
            .args(["run", "-test", "-c", path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn xray_outbound_requires_a_gateway() {
        let settings = OutboundXraySettings {
            device: "sheedxtun0".into(),
            outbound: json!({"protocol": "freedom"}),
            ..OutboundXraySettings::default()
        };
        let error = render_xray_outbound_config("xray-out", &settings).unwrap_err();
        assert!(error.to_string().contains("gateway"));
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
        projection.apply_inbounds(&set).unwrap();
        let config = fs::read_to_string(dir.path().join("state/l2tp.conf")).unwrap();
        assert!(config.contains("[l2tp]"));
        assert!(config.contains("port=1701"));
        assert!(config.contains("[chap-secrets]"));
        assert!(config.contains("10.10.0.2-254,name=l2tp"));
        let secrets = fs::read_to_string(dir.path().join("state/l2tp-chap-secrets")).unwrap();
        assert!(secrets.contains("alice"));
        assert!(secrets.contains("secret"));
        assert!(secrets.contains("10.10.0.2"));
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
        projection.apply_inbounds(&set).unwrap();
        let config_path = dir.path().join("state/l2tp.conf");
        let cli_port = 22_000 + (std::process::id() % 1_000) as u16;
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
        config.push_str(&format!("\n[cli]\ntcp=127.0.0.1:{cli_port}\n"));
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
        projection.apply_inbounds(&set).unwrap();
        let config = fs::read_to_string(dir.path().join("state/halfmt.toml")).unwrap();
        assert!(config.contains("port = 443"));
        assert!(config.contains("[access.users]"));
        assert!(config.contains("alice = \"0123456789abcdef0123456789abcdef\""));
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
        projection.apply_inbounds(&openvpn_set()).unwrap();
        let config = fs::read_to_string(dir.path().join("state/openvpn.conf")).unwrap();
        assert!(config.contains("server 10.8.0.0 255.255.255.0"));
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
            projection.apply_inbounds(&set).unwrap();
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
        projection.apply_inbounds(&set).unwrap();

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
        projection.apply_inbounds(&openvpn_set()).unwrap();
        let mut set = openvpn_set();
        set.inbounds[0].users.pop();
        projection.apply_inbounds(&set).unwrap();
        let auth = fs::read_to_string(dir.path().join("state/openvpn-auth.json")).unwrap();
        assert!(auth.contains("\"alice\""));
        assert!(!auth.contains("\"bob\""));
        assert!(!dir.path().join("state/openvpn-ccd/bob").exists());
    }

    #[test]
    fn vless_inbound_writes_an_xray_config() {
        let dir = tempdir().unwrap();
        let mut projection = xray_projection(dir.path(), sheed_id::Id::from(7u128));
        projection.apply_policy(&vless_policy(5)).unwrap();

        let config = fs::read_to_string(dir.path().join("state/xray.json")).unwrap();
        let value: serde_json::Value = serde_json::from_str(&config).unwrap();
        assert_eq!(value["inbounds"][0]["protocol"], "dokodemo-door");
        assert_eq!(value["inbounds"][1]["protocol"], "vless");
        assert_eq!(value["inbounds"][1]["port"], 443);
        assert_eq!(
            value["inbounds"][1]["settings"]["clients"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            value["inbounds"][1]["settings"]["clients"][0]["id"],
            "11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(
            value["inbounds"][1]["settings"]["clients"][0]["email"],
            "sheed-1-1000000"
        );

        let state = read_last_good(&dir.path().join("state/desired-state.json"))
            .unwrap()
            .unwrap();
        assert_eq!(state.inbound_generation, 5);
        assert_eq!(state.inbounds[0].protocol, "vless");
    }

    #[test]
    fn disabled_vless_inbound_keeps_the_listener_without_clients() {
        let dir = tempdir().unwrap();
        let mut projection = xray_projection(dir.path(), sheed_id::Id::from(7u128));
        let mut policy = vless_policy(1);
        policy.inbounds[0].enabled = false;
        projection.apply_policy(&policy).unwrap();
        let config = fs::read_to_string(dir.path().join("state/xray.json")).unwrap();
        let value: serde_json::Value = serde_json::from_str(&config).unwrap();
        assert_eq!(value["inbounds"][1]["port"], 443);
        assert_eq!(value["inbounds"][1]["settings"]["clients"], json!([]));
    }

    #[test]
    fn removing_the_vless_inbound_removes_the_xray_config() {
        let dir = tempdir().unwrap();
        let mut projection = xray_projection(dir.path(), sheed_id::Id::from(7u128));
        projection.apply_policy(&vless_policy(1)).unwrap();
        assert!(dir.path().join("state/xray.json").exists());

        let mut policy = vless_policy(2);
        policy.inbounds.clear();
        policy.routes.clear();
        projection.apply_policy(&policy).unwrap();
        assert!(!dir.path().join("state/xray.json").exists());
    }

    #[test]
    fn invalid_vless_credentials_are_rejected_without_replacing_the_config() {
        let dir = tempdir().unwrap();
        let mut projection = xray_projection(dir.path(), sheed_id::Id::from(7u128));
        projection.apply_policy(&vless_policy(1)).unwrap();
        let before = fs::read_to_string(dir.path().join("state/xray.json")).unwrap();

        let mut policy = vless_policy(2);
        policy.inbounds[0].users[0].credentials = json!({}).to_string();
        let error = projection.apply_policy(&policy).unwrap_err();
        assert!(error.to_string().contains("non-empty id"));
        assert_eq!(
            fs::read_to_string(dir.path().join("state/xray.json")).unwrap(),
            before
        );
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
    fn xray_accepts_generated_config_when_binary_is_available() {
        let Ok(binary) = std::env::var("SHEED_TEST_XRAY") else {
            return;
        };
        let dir = tempdir().unwrap();
        let mut projection = xray_projection(dir.path(), sheed_id::Id::from(7u128));
        let mut policy = vless_policy(1);
        policy.inbounds[0].settings = json!({
            "listen": "127.0.0.1",
            "port": 18443,
            "streamSettings": { "network": "tcp" }
        })
        .to_string();
        projection.apply_policy(&policy).unwrap();
        let output = std::process::Command::new(binary)
            .args([
                "run",
                "-test",
                "-c",
                dir.path().join("state/xray.json").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "xray rejected generated config: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn xray_process_starts_and_serves_api_when_binary_is_available() {
        let Ok(binary) = std::env::var("SHEED_TEST_XRAY") else {
            return;
        };
        let dir = tempdir().unwrap();
        let mut projection = Projection::with_paths(
            sheed_id::Id::from(7u128),
            vec![DataPlaneKind::Xray],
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
                xray_config: dir.path().join("state/xray.json"),
                xray_workdir: dir.path().to_path_buf(),
            },
            CoreCommands {
                xray_api: "127.0.0.1:19085".into(),
                xray_access_log: false,
                xray_binary: binary.clone(),
                xray_args: vec!["run".into(), "-c".into()],
                openvpn_binary: "openvpn".into(),
                openvpn_args: vec!["--config".into()],
                l2tp_binary: "accel-pppd".into(),
                l2tp_args: vec!["-c".into()],
                l2tp_dictionary: String::new(),
                strongswan_binary: "charon".into(),
                swanctl_binary: "swanctl".into(),
                halfmt_binary: "halfmt".into(),
                halfmt_args: Vec::new(),
            },
            true,
        )
        .unwrap()
        .unwrap();
        let mut policy = vless_policy(1);
        policy.inbounds[0].settings = json!({
            "listen": "127.0.0.1",
            "port": 18443,
            "streamSettings": { "network": "tcp" }
        })
        .to_string();
        projection.apply_policy(&policy).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let output = std::process::Command::new(&binary)
            .args(["api", "lso", "--server=127.0.0.1:19085"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "xray API was not reachable: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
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
}
