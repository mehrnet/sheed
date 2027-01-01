//! Offline node preflight checks.
//!
//! `sheed-node check` validates the configuration and runtime prerequisites
//! without changing the data plane. Deployment scripts should run it with the
//! new binary before stopping the old process, so an incompatible config or a
//! missing core cannot take the node offline.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;
use serde::Serialize;
use serde_json::json;

use crate::node::config::{DataPlaneKind, NodeInstance};
use crate::node::data_plane::read_last_good;
use crate::node::executor::read_status;
use crate::node::runtime;

#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    pub ok: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub details: BTreeMap<String, serde_json::Value>,
}

impl CheckReport {
    fn error(&mut self, message: impl Into<String>) {
        self.errors.push(message.into());
    }

    fn warn(&mut self, message: impl Into<String>) {
        self.warnings.push(message.into());
    }

    fn detail(&mut self, key: &str, value: serde_json::Value) {
        self.details.insert(key.to_owned(), value);
    }
}

/// Run all checks. This function never applies policy or starts a core.
pub fn check(instance: &NodeInstance) -> Result<CheckReport> {
    let mut report = CheckReport {
        ok: false,
        errors: Vec::new(),
        warnings: Vec::new(),
        details: BTreeMap::new(),
    };

    if !instance.config_path.is_file() {
        report.error(format!(
            "configuration file does not exist: {}",
            instance.config_path.display()
        ));
        return finish(report);
    }

    report.detail("root", json!(instance.root.display().to_string()));
    report.detail("config", json!(instance.config_path.display().to_string()));
    report.detail("name", json!(instance.config.node.name.clone()));
    report.detail("panel", json!(instance.config.panel.control.clone()));
    report.detail("data_plane", json!(kinds_label(instance)));
    report.detail("apply", json!(instance.config.data_plane.apply));
    report.detail(
        "kernel_routing",
        json!(instance.config.data_plane.kernel_routing),
    );

    if instance.config.node.id.is_none() {
        report.error(
            "node.id is not assigned; run `sheed-node init` or copy a prepared node directory",
        );
    } else {
        report.detail(
            "node_id",
            json!(instance.config.node.id.map(|id| id.to_string())),
        );
    }
    if instance.config.panel.control.trim().is_empty() {
        report.error("panel.control is empty");
    }
    if instance.config.panel.server_name.trim().is_empty() {
        report.warn("panel.server_name is empty; TLS verification may fail");
    }
    let reverse_listen = instance.config.panel.listen.trim();
    if !reverse_listen.is_empty() {
        let token = &instance.config.panel.reverse_token;
        if token.is_empty() {
            report.error("panel.reverse_token is required when panel.listen is set");
        } else if token.len() > 512
            || token
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            report.error(
                "panel.reverse_token must be at most 512 visible characters without whitespace",
            );
        }
    }

    match instance.replica_tls_paths() {
        Ok(Some((cert, key, client_ca))) => {
            check_readable(&mut report, "replica TLS certificate", &cert);
            check_secret(&mut report, "replica TLS private key", &key, true);
            if let Some(ca) = client_ca {
                check_readable(&mut report, "replica client CA certificate", &ca);
            }
        }
        Ok(None) => {
            if instance.config.subscription_replica.enabled
                && let Ok(listen) = instance
                    .config
                    .subscription_replica
                    .listen
                    .trim()
                    .parse::<std::net::SocketAddr>()
            {
                if !listen.ip().is_loopback()
                    && std::env::var("SHEED_ALLOW_PUBLIC_REPLICA").ok().as_deref() != Some("1")
                {
                    report.error(
                        "subscription_replica.listen is non-loopback without native TLS; \
                         configure tls_cert/tls_key, front it with a TLS proxy, or set \
                         SHEED_ALLOW_PUBLIC_REPLICA=1 deliberately",
                    );
                } else if !listen.ip().is_loopback() {
                    report.warn(
                        "subscription replica serves plaintext HTTP off-host by explicit opt-in",
                    );
                }
            }
        }
        Err(error) => report.error(format!("subscription_replica TLS configuration: {error:#}")),
    }

    check_secret(&mut report, "node token", &instance.token_path(), true);
    check_secret(&mut report, "node private key", &instance.key_path(), true);
    check_readable(&mut report, "panel CA certificate", &instance.ca_path());
    check_readable(
        &mut report,
        "node client certificate",
        &instance.cert_path(),
    );
    if instance.cert_path().is_file() && instance.key_path().is_file() {
        match instance.certificate_fingerprint() {
            Ok(Some(fingerprint)) => report.detail("certificate_fingerprint", json!(fingerprint)),
            Ok(None) => report.warn("node certificate has no DER fingerprint"),
            Err(error) => report.error(format!("reading node certificate: {error:#}")),
        }
    }

    for (label, path) in [
        ("state directory", instance.state_dir()),
        ("data directory", instance.data_dir()),
        ("log directory", instance.log_dir()),
        ("secrets directory", instance.secrets_dir()),
        ("certs directory", instance.certs_dir()),
    ] {
        check_directory(&mut report, label, &path);
    }

    check_path_uniqueness(instance, &mut report);
    check_data_plane(instance, &mut report)?;
    check_last_good(instance, &mut report)?;
    finish(report)
}

fn finish(mut report: CheckReport) -> Result<CheckReport> {
    report.ok = report.errors.is_empty();
    Ok(report)
}

fn kinds_label(instance: &NodeInstance) -> String {
    let kinds = instance.config.data_plane.effective_kinds();
    if kinds.is_empty() {
        "none".to_owned()
    } else {
        kinds
            .iter()
            .map(|kind| kind.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn check_data_plane(instance: &NodeInstance, report: &mut CheckReport) -> Result<()> {
    let kinds = instance.config.data_plane.effective_kinds();
    if kinds.is_empty() {
        report.warn("no data-plane kinds are enabled; this is a control-only node");
        return Ok(());
    }
    if !instance.config.data_plane.apply {
        report.warn("data_plane.apply is false; protocol processes will not be started");
    }
    if !instance.config.data_plane.kernel_routing {
        report.warn(
            "data_plane.kernel_routing is false; per-user marks and routes will not be installed",
        );
    }

    for kind in &kinds {
        match kind {
            DataPlaneKind::Wireguard => {
                check_tool(report, "wg-quick", true);
                check_tool(report, "wg", true);
            }
            DataPlaneKind::Amneziawg => {
                check_tool(report, "awg-quick", true);
                check_tool(report, "awg", true);
            }
            DataPlaneKind::Openvpn => {
                check_tool(report, &instance.config.data_plane.openvpn_binary, true);
                check_management_address(
                    report,
                    &instance.config.data_plane.openvpn_management,
                    "openvpn_management",
                );
            }
            DataPlaneKind::L2tp => {
                check_tool(report, &instance.config.data_plane.l2tp_binary, true);
                check_tool(report, &instance.config.data_plane.l2tp_cmd_binary, true);
                check_tool(report, &instance.config.data_plane.strongswan_binary, false);
                check_tool(report, &instance.config.data_plane.swanctl_binary, false);
            }
            DataPlaneKind::Ikev2 => {
                check_tool(report, &instance.config.data_plane.strongswan_binary, true);
                check_tool(report, &instance.config.data_plane.swanctl_binary, true);
            }
            DataPlaneKind::Shadowsocks => {
                check_tool(report, &instance.config.data_plane.shadowsocks_binary, true);
                check_management_address(
                    report,
                    &instance.config.data_plane.shadowsocks_api,
                    "shadowsocks_api",
                );
            }
            DataPlaneKind::Hysteria2 => {
                check_tool(report, &instance.config.data_plane.hysteria2_binary, true);
                check_management_address(
                    report,
                    &instance.config.data_plane.hysteria2_stats,
                    "hysteria2_stats",
                );
            }
            DataPlaneKind::Trojan => {
                check_tool(report, &instance.config.data_plane.trojan_binary, true);
                check_management_address(
                    report,
                    &instance.config.data_plane.trojan_api,
                    "trojan_api",
                );
            }
            DataPlaneKind::Xray => {
                check_tool(report, &instance.config.data_plane.xray_binary, true);
                check_management_address(
                    report,
                    &instance.config.data_plane.xray_api,
                    "xray_api",
                );
            }
            DataPlaneKind::Proxy => {}
            DataPlaneKind::None => {}
        }
    }

    if instance.config.data_plane.apply && instance.config.data_plane.kernel_routing {
        for tool in ["ip", "nft", "tc"] {
            check_tool(report, tool, true);
        }
        check_tool(report, "conntrack", false);
        check_kernel_access(report);
    }

    Ok(())
}

fn check_kernel_access(report: &mut CheckReport) {
    match Command::new("nft").args(["list", "ruleset"]).output() {
        Ok(output) if output.status.success() => {}
        Ok(output) => report.error(format!(
            "nft cannot read the ruleset (CAP_NET_ADMIN required): {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )),
        Err(error) => report.error(format!("running nft: {error}")),
    }
}

fn check_management_address(report: &mut CheckReport, value: &str, field: &str) {
    if value.trim().is_empty() {
        report.warn(format!("{field} is empty"));
        return;
    }
    let Some((host, port)) = value.rsplit_once(':') else {
        report.error(format!("{field} must be HOST:PORT, got {value:?}"));
        return;
    };
    if host.trim().is_empty() {
        report.error(format!("{field} has an empty host"));
    }
    if port.parse::<u16>().is_err() {
        report.error(format!("{field} has an invalid port {port:?}"));
    }
}

fn check_tool(report: &mut CheckReport, tool: &str, required: bool) {
    if tool.trim().is_empty() {
        if required {
            report.error("a required core binary is empty");
        } else {
            report.warn("a core binary is empty");
        }
        return;
    }
    match find_tool(tool) {
        Some(path) => {
            report.detail(&format!("tool:{tool}"), json!(path.display().to_string()));
        }
        None if required => report.error(format!("required binary `{tool}` was not found")),
        None => report.warn(format!("optional binary `{tool}` was not found")),
    }
}

fn check_last_good(instance: &NodeInstance, report: &mut CheckReport) -> Result<()> {
    match read_last_good(&instance.desired_state_path()) {
        Ok(Some(state)) => {
            report.detail("last_good_generation", json!(state.generation));
            report.detail("last_good_assignments", json!(state.assignments.len()));
            report.detail("last_good_inbounds", json!(state.inbounds.len()));
        }
        Ok(None) => report.warn("no last-good desired state exists yet"),
        Err(error) => report.error(format!("reading last-good desired state: {error:#}")),
    }
    match read_status(&instance.executor_status_path()) {
        Ok(Some(status)) => {
            if let Some(error) = status.last_error {
                report.warn(format!("last executor error: {error}"));
            }
            report.detail(
                "executor_policy_generation",
                json!(status.policy_generation),
            );
            report.detail("executor_kernel_routes", json!(status.kernel_routes));
        }
        Ok(None) => report.warn("no executor status exists yet"),
        Err(error) => report.warn(format!("reading executor status: {error:#}")),
    }
    if let Some(pid) = runtime::running_pid(instance) {
        report.warn(format!(
            "node process {pid} is currently running; deployment must stop it before replacing the binary"
        ));
    }
    Ok(())
}

fn check_path_uniqueness(instance: &NodeInstance, report: &mut CheckReport) {
    let paths: Vec<(&str, PathBuf)> = vec![
        ("desired_state", instance.desired_state_path()),
        ("wireguard_config", instance.wireguard_config_path()),
        ("amneziawg_config", instance.amneziawg_config_path()),
        ("openvpn_config", instance.openvpn_config_path()),
        ("openvpn_ccd", instance.openvpn_ccd_path()),
        ("openvpn_auth", instance.openvpn_auth_path()),
        ("l2tp_config", instance.l2tp_config_path()),
        ("l2tp_secrets", instance.l2tp_secrets_path()),
        ("swanctl_config", instance.swanctl_config_path()),
        ("strongswan_conf", instance.strongswan_config_path()),
        ("shadowsocks_config", instance.shadowsocks_config_path()),
        ("shadowsocks_users", instance.shadowsocks_users_path()),
        ("hysteria2_config", instance.hysteria2_config_path()),
    ];
    let mut seen: BTreeMap<PathBuf, &str> = BTreeMap::new();
    for (label, path) in paths {
        if let Some(previous) = seen.insert(path.clone(), label) {
            report.error(format!(
                "{label} and {previous} share the same path {}",
                path.display()
            ));
        }
    }
}

fn check_readable(report: &mut CheckReport, label: &str, path: &Path) {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => report.error(format!("{label} is not a file: {}", path.display())),
        Err(error) => report.error(format!("{label} is missing at {}: {error}", path.display())),
    }
}

fn check_secret(report: &mut CheckReport, label: &str, path: &Path, required: bool) {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => {
            if metadata.len() == 0 {
                report.error(format!("{label} is empty: {}", path.display()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o077 != 0 {
                    report.error(format!(
                        "{label} must not be group/world accessible: {}",
                        path.display()
                    ));
                }
            }
        }
        Ok(_) => report.error(format!("{label} is not a file: {}", path.display())),
        Err(error) if required => {
            report.error(format!("{label} is missing at {}: {error}", path.display()))
        }
        Err(error) => report.warn(format!("{label} is missing at {}: {error}", path.display())),
    }
}

fn check_directory(report: &mut CheckReport, label: &str, path: &Path) {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => report.error(format!("{label} is not a directory: {}", path.display())),
        Err(_) => {
            let parent = path.parent().unwrap_or_else(|| Path::new("."));
            if !parent.is_dir() {
                report.error(format!(
                    "{label} is missing and its parent does not exist: {}",
                    path.display()
                ));
            } else {
                report.warn(format!(
                    "{label} does not exist yet and will be created at {}",
                    path.display()
                ));
            }
        }
    }
}

fn find_tool(tool: &str) -> Option<PathBuf> {
    let path = Path::new(tool);
    if path.components().count() > 1 || path.is_absolute() {
        return is_executable(path).then(|| path.to_path_buf());
    }
    env::var_os("PATH").and_then(|value| {
        env::split_paths(&value)
            .map(|dir| dir.join(tool))
            .find(|candidate| is_executable(candidate))
    })
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}
