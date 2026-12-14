//! Node-only configuration.
//!
//! A node has no panel database, no login, and no action manifest. It is a
//! data-plane executor: it dials its owning panel, receives assignments, and
//! reports usage. The node directory contains only its config, certificates,
//! token, and local state.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const DEFAULT_CONFIG_FILE: &str = "sheed-node.toml";
pub const DEFAULT_CONTROL: &str = "tls://127.0.0.1:54331";
pub const DEFAULT_SERVER_NAME: &str = "localhost";
pub const DEFAULT_REPORT_INTERVAL_MS: u32 = 10_000;
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u32 = 30_000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub node: NodeSection,
    pub panel: PanelSection,
    pub paths: PathsSection,
    pub data_plane: DataPlaneSection,
    pub subscription_replica: ReplicaSection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NodeSection {
    pub name: String,
    pub id: Option<crate::id::Id>,
    pub token_file: String,
    pub report_interval_ms: u32,
    pub heartbeat_interval_ms: u32,
}

impl Default for NodeSection {
    fn default() -> Self {
        Self {
            name: "node".to_owned(),
            id: None,
            token_file: "secrets/node.token".to_owned(),
            report_interval_ms: DEFAULT_REPORT_INTERVAL_MS,
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PanelSection {
    /// `tls://host:port` or plain `host:port`.
    pub control: String,
    /// TLS server name used for verification and SNI.
    pub server_name: String,
    pub ca: String,
    pub cert: String,
    pub key: String,
    /// When set, listen for panel WebSocket control connections on this
    /// address instead of dialing `control`.
    pub listen: String,
    /// Bearer token the panel must present on the WebSocket handshake.
    pub reverse_token: String,
}

impl Default for PanelSection {
    fn default() -> Self {
        Self {
            control: DEFAULT_CONTROL.to_owned(),
            server_name: DEFAULT_SERVER_NAME.to_owned(),
            ca: "certs/ca.crt".to_owned(),
            cert: "certs/node.crt".to_owned(),
            key: "certs/node.key".to_owned(),
            listen: String::new(),
            reverse_token: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReplicaSection {
    /// Serve the compact subscription-page projection from this node.
    pub enabled: bool,
    /// HTTP listen address. Keep loopback unless a TLS proxy fronts it. Do not
    /// reuse a port owned by an inbound (for example the Shadowsocks WS port).
    pub listen: String,
}

impl Default for ReplicaSection {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "127.0.0.1:8090".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PathsSection {
    pub state: String,
    pub data: String,
    pub logs: String,
    pub secrets: String,
    pub certs: String,
}

impl Default for PathsSection {
    fn default() -> Self {
        Self {
            state: "state".to_owned(),
            data: "data".to_owned(),
            logs: "logs".to_owned(),
            secrets: "secrets".to_owned(),
            certs: "certs".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DataPlaneKind {
    #[default]
    None,
    Wireguard,
    Amneziawg,
    Openvpn,
    L2tp,
    Ikev2,
    Shadowsocks,
    Hysteria2,
    Trojan,
    Proxy,
}

impl DataPlaneKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Wireguard => "wireguard",
            Self::Amneziawg => "amneziawg",
            Self::Openvpn => "openvpn",
            Self::L2tp => "l2tp",
            Self::Ikev2 => "ikev2",
            Self::Shadowsocks => "shadowsocks",
            Self::Hysteria2 => "hysteria2",
            Self::Trojan => "trojan",
            Self::Proxy => "proxy",
        }
    }
}

impl DataPlaneSection {
    /// Deduplicated core kinds this node should run. `none` is dropped.
    pub fn effective_kinds(&self) -> Vec<DataPlaneKind> {
        let mut kinds = if self.kinds.is_empty() {
            vec![self.kind]
        } else {
            self.kinds.clone()
        };
        kinds.retain(|kind| *kind != DataPlaneKind::None);
        let mut seen = Vec::new();
        for kind in kinds {
            if !seen.contains(&kind) {
                seen.push(kind);
            }
        }
        seen.sort_by_key(|kind| kind.as_str());
        seen
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DataPlaneSection {
    /// Primary data-plane core. Kept for backward compatibility; when `kinds`
    /// is non-empty it is ignored.
    pub kind: DataPlaneKind,
    /// Core kinds to run simultaneously. Empty means "use `kind`".
    pub kinds: Vec<DataPlaneKind>,
    /// Last-good desired state, generated from control assignments.
    pub desired_state: String,
    /// Generated WireGuard config path.
    pub wireguard_config: String,
    /// Generated AmneziaWG config path.
    pub amneziawg_config: String,
    /// Generated OpenVPN server config path.
    pub openvpn_config: String,
    /// Per-user OpenVPN CCD directory.
    pub openvpn_ccd: String,
    /// OpenVPN credential database for auth-user-pass-verify.
    pub openvpn_auth: String,
    /// OpenVPN binary used when `apply = true`.
    pub openvpn_binary: String,
    /// Arguments before the generated config path.
    pub openvpn_args: Vec<String>,
    /// Base loopback address for OpenVPN management sockets.
    pub openvpn_management: String,
    /// Generated accel-ppp L2TP config path.
    pub l2tp_config: String,
    /// Generated accel-ppp chap-secrets path.
    pub l2tp_secrets: String,
    /// accel-ppp binary used when `apply = true`.
    pub l2tp_binary: String,
    /// Optional accel-ppp L2TP dictionary path. Empty uses the compiled path.
    pub l2tp_dictionary: String,
    /// Arguments before the generated config path.
    pub l2tp_args: Vec<String>,
    /// accel-cmd binary used to terminate individual L2TP sessions.
    pub l2tp_cmd_binary: String,
    /// Local accel-ppp CLI address.
    pub l2tp_cli: String,
    /// Optional accel-ppp CLI password.
    pub l2tp_cli_password: String,
    /// Generated strongSwan swanctl config path.
    pub swanctl_config: String,
    /// Generated strongSwan daemon config path.
    pub strongswan_conf: String,
    /// strongSwan charon binary used when `apply = true`.
    pub strongswan_binary: String,
    /// swanctl binary used to load configs.
    pub swanctl_binary: String,
    /// Generated shadowsocks-go config path.
    pub shadowsocks_config: String,
    /// Directory holding one shadowsocks-go uPSK store per SS inbound.
    pub shadowsocks_users: String,
    /// Local shadowsocks-go management/statistics API listen address.
    pub shadowsocks_api: String,
    /// Optional secret path prefix for the shadowsocks-go API.
    pub shadowsocks_api_secret: String,
    /// shadowsocks-go binary used when `apply = true`.
    pub shadowsocks_binary: String,
    /// Arguments before the generated config path.
    pub shadowsocks_args: Vec<String>,
    /// v2ray-plugin binary used for Shadowsocks WebSocket transport.
    pub v2ray_plugin_binary: String,
    /// Generated Hysteria 2 config path (one file per egress group).
    pub hysteria2_config: String,
    /// Local Hysteria 2 traffic-stats base address.
    pub hysteria2_stats: String,
    /// Shared secret for the Hysteria 2 traffic-stats API.
    pub hysteria2_stats_secret: String,
    /// hysteria binary used when `apply = true`.
    pub hysteria2_binary: String,
    /// Arguments before the generated config path.
    pub hysteria2_args: Vec<String>,
    /// Generated Trojan-Go config path (one file per egress group).
    pub trojan_config: String,
    /// Local Trojan-Go API base address.
    pub trojan_api: String,
    /// Optional shared token for the Trojan-Go API.
    pub trojan_api_token: String,
    /// Trojan-Go binary used when `apply = true`.
    pub trojan_binary: String,
    /// Arguments before the generated config path.
    pub trojan_args: Vec<String>,
    /// Apply the projected WireGuard config with `wg-quick`/`wg`. Disabled by
    /// default so an unprivileged node stays control-only. Other cores are
    /// rendered for their supervisors.
    pub apply: bool,
    /// Install fwmark rules, outbound tables, blackhole routes, and the
    /// nftables source-IP map. Requires root or `CAP_NET_ADMIN`.
    pub kernel_routing: bool,
}

impl Default for DataPlaneSection {
    fn default() -> Self {
        Self {
            kind: DataPlaneKind::None,
            kinds: Vec::new(),
            desired_state: "state/desired-state.json".to_owned(),
            wireguard_config: "state/wireguard.conf".to_owned(),
            amneziawg_config: "state/amneziawg.conf".to_owned(),
            openvpn_config: "state/openvpn.conf".to_owned(),
            openvpn_ccd: "state/openvpn-ccd".to_owned(),
            openvpn_auth: "state/openvpn-auth.json".to_owned(),
            openvpn_binary: "openvpn".to_owned(),
            openvpn_args: vec!["--config".to_owned()],
            openvpn_management: "127.0.0.1:7505".to_owned(),
            l2tp_config: "state/l2tp.conf".to_owned(),
            l2tp_secrets: "state/l2tp-chap-secrets".to_owned(),
            l2tp_binary: "accel-pppd".to_owned(),
            l2tp_dictionary: String::new(),
            l2tp_args: vec!["-c".to_owned()],
            l2tp_cmd_binary: "accel-cmd".to_owned(),
            l2tp_cli: "127.0.0.1:2001".to_owned(),
            l2tp_cli_password: String::new(),
            swanctl_config: "state/swanctl.conf".to_owned(),
            strongswan_conf: "state/strongswan.conf".to_owned(),
            strongswan_binary: "charon".to_owned(),
            swanctl_binary: "swanctl".to_owned(),
            shadowsocks_config: "state/shadowsocks.json".to_owned(),
            shadowsocks_users: "state/shadowsocks-users".to_owned(),
            shadowsocks_api: "127.0.0.1:6100".to_owned(),
            shadowsocks_api_secret: String::new(),
            shadowsocks_binary: "shadowsocks-go".to_owned(),
            shadowsocks_args: vec![
                "-logLevel".to_owned(),
                "error".to_owned(),
                "-confPath".to_owned(),
            ],
            v2ray_plugin_binary: "v2ray-plugin".to_owned(),
            hysteria2_config: "state/hysteria2.yaml".to_owned(),
            hysteria2_stats: "127.0.0.1:9999".to_owned(),
            hysteria2_stats_secret: String::new(),
            hysteria2_binary: "hysteria".to_owned(),
            hysteria2_args: vec!["server".to_owned(), "-c".to_owned()],
            trojan_config: "state/trojan.json".to_owned(),
            trojan_api: "127.0.0.1:11000".to_owned(),
            trojan_api_token: String::new(),
            trojan_binary: "trojan-go-fork".to_owned(),
            trojan_args: vec!["-config".to_owned()],
            apply: false,
            kernel_routing: false,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).context("serializing node configuration")
    }
}

#[derive(Debug, Clone)]
pub struct NodeInstance {
    pub root: PathBuf,
    pub config_path: PathBuf,
    pub config: Config,
}

impl NodeInstance {
    pub fn discover(directory: Option<PathBuf>, config_path: Option<PathBuf>) -> Result<Self> {
        let (root, config_path) = match (directory, config_path) {
            (Some(directory), Some(config)) => (directory, config),
            (Some(directory), None) => (directory.clone(), directory.join(DEFAULT_CONFIG_FILE)),
            (None, Some(config)) => {
                let root = config
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."));
                (root, config)
            }
            (None, None) => {
                let root = std::env::var_os("SHEED_NODE_HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                let config = root.join(DEFAULT_CONFIG_FILE);
                (root, config)
            }
        };

        let root =
            std::path::absolute(&root).with_context(|| format!("resolving {}", root.display()))?;
        let config_path = std::path::absolute(&config_path)
            .with_context(|| format!("resolving {}", config_path.display()))?;
        let config = if config_path.exists() {
            Config::load(&config_path)?
        } else {
            Config::default()
        };
        Ok(Self {
            root,
            config_path,
            config,
        })
    }

    pub fn require_config(self) -> Result<Self> {
        if !self.config_path.exists() {
            bail!(
                "no node configuration at {}; run `sheed-node -C {} init`",
                self.config_path.display(),
                self.root.display()
            );
        }
        Ok(self)
    }

    pub fn path(&self, value: &str) -> PathBuf {
        resolve(&self.root, value)
    }

    pub fn state_dir(&self) -> PathBuf {
        self.path(&self.config.paths.state)
    }

    pub fn data_dir(&self) -> PathBuf {
        self.path(&self.config.paths.data)
    }

    pub fn log_dir(&self) -> PathBuf {
        self.path(&self.config.paths.logs)
    }

    pub fn secrets_dir(&self) -> PathBuf {
        self.path(&self.config.paths.secrets)
    }

    pub fn certs_dir(&self) -> PathBuf {
        self.path(&self.config.paths.certs)
    }

    pub fn token_path(&self) -> PathBuf {
        self.path(&self.config.node.token_file)
    }

    pub fn ca_path(&self) -> PathBuf {
        self.path(&self.config.panel.ca)
    }

    pub fn cert_path(&self) -> PathBuf {
        self.path(&self.config.panel.cert)
    }

    pub fn key_path(&self) -> PathBuf {
        self.path(&self.config.panel.key)
    }

    pub fn desired_state_path(&self) -> PathBuf {
        self.path(&self.config.data_plane.desired_state)
    }

    pub fn wireguard_config_path(&self) -> PathBuf {
        self.path(&self.config.data_plane.wireguard_config)
    }

    pub fn amneziawg_config_path(&self) -> PathBuf {
        self.path(&self.config.data_plane.amneziawg_config)
    }

    pub fn openvpn_config_path(&self) -> PathBuf {
        self.path(&self.config.data_plane.openvpn_config)
    }

    pub fn openvpn_ccd_path(&self) -> PathBuf {
        self.path(&self.config.data_plane.openvpn_ccd)
    }

    pub fn openvpn_auth_path(&self) -> PathBuf {
        self.path(&self.config.data_plane.openvpn_auth)
    }

    pub fn l2tp_config_path(&self) -> PathBuf {
        self.path(&self.config.data_plane.l2tp_config)
    }

    pub fn l2tp_secrets_path(&self) -> PathBuf {
        self.path(&self.config.data_plane.l2tp_secrets)
    }

    pub fn swanctl_config_path(&self) -> PathBuf {
        self.path(&self.config.data_plane.swanctl_config)
    }

    pub fn strongswan_config_path(&self) -> PathBuf {
        self.path(&self.config.data_plane.strongswan_conf)
    }

    pub fn shadowsocks_config_path(&self) -> PathBuf {
        self.path(&self.config.data_plane.shadowsocks_config)
    }

    pub fn shadowsocks_users_path(&self) -> PathBuf {
        self.path(&self.config.data_plane.shadowsocks_users)
    }

    pub fn hysteria2_config_path(&self) -> PathBuf {
        self.path(&self.config.data_plane.hysteria2_config)
    }

    pub fn trojan_config_path(&self) -> PathBuf {
        self.path(&self.config.data_plane.trojan_config)
    }

    pub fn executor_status_path(&self) -> PathBuf {
        self.state_dir().join("executor-status.json")
    }

    pub fn metrics_path(&self) -> PathBuf {
        self.state_dir().join("metrics.db")
    }

    pub fn session_state_path(&self) -> PathBuf {
        self.state_dir().join("session-state.json")
    }

    pub fn replica_db_path(&self) -> PathBuf {
        self.state_dir().join("replica.db")
    }

    /// SHA-256 fingerprint of the node's client certificate, if present.
    pub fn certificate_fingerprint(&self) -> Result<Option<String>> {
        certificate_fingerprint(&self.cert_path())
    }

    pub fn pid_path(&self) -> PathBuf {
        self.state_dir().join("sheed-node.pid")
    }

    pub fn ensure_layout(&self) -> Result<()> {
        for directory in [
            self.state_dir(),
            self.data_dir(),
            self.log_dir(),
            self.secrets_dir(),
            self.certs_dir(),
        ] {
            std::fs::create_dir_all(&directory)
                .with_context(|| format!("creating {}", directory.display()))?;
        }
        Ok(())
    }

    pub fn write_config(&self) -> Result<()> {
        if let Some(parent) = self.config_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        std::fs::write(&self.config_path, self.config.to_toml()?)
            .with_context(|| format!("writing {}", self.config_path.display()))
    }

    pub fn read_token(&self) -> Result<String> {
        let path = self.token_path();
        let token = std::fs::read_to_string(&path)
            .with_context(|| format!("reading node token {}", path.display()))?;
        let token = token.trim().to_owned();
        if token.is_empty() {
            bail!("node token {} is empty", path.display());
        }
        Ok(token)
    }

    pub fn write_token(&self, token: &str) -> Result<()> {
        let path = self.token_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        write_private(&path, token.as_bytes())?;
        Ok(())
    }
}

pub fn resolve(root: &Path, value: &str) -> PathBuf {
    if let Some(rest) = value.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    let path = Path::new(value);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("writing {}", path.display()))?;
        file.write_all(bytes)?;
        file.write_all(b"\n")?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let mut data = bytes.to_vec();
        data.push(b'\n');
        std::fs::write(path, data).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}

/// Hex-encode bytes without pulling in a hex dependency.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// SHA-256 fingerprint of a PEM certificate file, if it exists.
pub fn certificate_fingerprint(path: &Path) -> Result<Option<String>> {
    if !path.exists() {
        return Ok(None);
    }
    let pem = std::fs::read_to_string(path)
        .with_context(|| format!("reading certificate {}", path.display()))?;
    let fingerprint = crate::transport::certificate_fingerprint_pem(&pem)
        .with_context(|| format!("parsing certificate {}", path.display()))?;
    Ok(Some(hex_encode(&fingerprint)))
}

/// Split a `tls://host:port` or `host:port` control endpoint.
pub fn control_address(value: &str) -> Result<(&str, String)> {
    let trimmed = value.trim();
    let address = trimmed
        .strip_prefix("tls://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    if address.is_empty() {
        bail!("panel.control is empty");
    }
    let host = if let Some(rest) = address.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default().to_owned()
    } else {
        address
            .rsplit_once(':')
            .map(|(host, _)| host.to_owned())
            .unwrap_or_default()
    };
    Ok((address, host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths_resolve_against_the_node_root() {
        let root = Path::new("/srv/node1");
        assert_eq!(resolve(root, "state"), PathBuf::from("/srv/node1/state"));
        assert_eq!(
            resolve(root, "/var/lib/node1"),
            PathBuf::from("/var/lib/node1")
        );
    }

    #[test]
    fn shadowsocks_default_args_match_the_pinned_core() {
        let defaults = DataPlaneSection::default();
        assert_eq!(
            defaults.shadowsocks_args,
            vec![
                "-logLevel".to_owned(),
                "error".to_owned(),
                "-confPath".to_owned()
            ]
        );
    }

    #[test]
    fn control_address_accepts_tls_and_plain_forms() {
        assert_eq!(
            control_address("tls://panel.example:54331").unwrap(),
            ("panel.example:54331", "panel.example".to_owned())
        );
        assert_eq!(
            control_address("panel.example:54331").unwrap(),
            ("panel.example:54331", "panel.example".to_owned())
        );
        assert!(control_address("").is_err());
    }

    #[test]
    fn config_roundtrips() {
        let mut config = Config::default();
        let id = crate::id::new();
        config.node.id = Some(id);
        config.node.name = "node-7".into();
        config.data_plane.kind = DataPlaneKind::Wireguard;
        let parsed: Config = toml::from_str(&config.to_toml().unwrap()).unwrap();
        assert_eq!(parsed.node.id, Some(id));
        assert_eq!(parsed.node.name, "node-7");
        assert_eq!(parsed.data_plane.kind, DataPlaneKind::Wireguard);
        assert_eq!(parsed.data_plane.desired_state, "state/desired-state.json");
    }

    #[test]
    fn l2tp_data_plane_uses_default_config_paths() {
        let config: Config = toml::from_str(
            r#"
[data_plane]
kind = "l2tp"
"#,
        )
        .unwrap();
        assert_eq!(config.data_plane.kind, DataPlaneKind::L2tp);
        assert_eq!(config.data_plane.l2tp_config, "state/l2tp.conf");
        assert_eq!(config.data_plane.l2tp_secrets, "state/l2tp-chap-secrets");
        assert_eq!(config.data_plane.l2tp_binary, "accel-pppd");
    }

    #[test]
    fn amneziawg_data_plane_uses_default_config_path() {
        let config: Config = toml::from_str(
            r#"
[data_plane]
kind = "amneziawg"
"#,
        )
        .unwrap();
        assert_eq!(config.data_plane.kind, DataPlaneKind::Amneziawg);
        assert_eq!(config.data_plane.amneziawg_config, "state/amneziawg.conf");
        assert!(!config.data_plane.apply);
    }

    #[test]
    fn kinds_run_multiple_cores_and_drop_none() {
        let config: Config = toml::from_str(
            r#"
[data_plane]
kind = "wireguard"
kinds = ["wireguard", "openvpn", "none", "openvpn"]
"#,
        )
        .unwrap();
        assert_eq!(
            config.data_plane.effective_kinds(),
            vec![DataPlaneKind::Openvpn, DataPlaneKind::Wireguard]
        );
    }

    #[test]
    fn empty_kinds_fall_back_to_kind() {
        let config: Config = toml::from_str(
            r#"
[data_plane]
kind = "openvpn"
"#,
        )
        .unwrap();
        assert_eq!(
            config.data_plane.effective_kinds(),
            vec![DataPlaneKind::Openvpn]
        );
    }

    #[test]
    fn existing_config_without_data_plane_uses_control_only_default() {
        let config: Config = toml::from_str(
            r#"
[node]
name = "node-1"
"#,
        )
        .unwrap();
        assert_eq!(config.data_plane.kind, DataPlaneKind::None);
    }
}
