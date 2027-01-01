//! Applied desired-state tracking and node capability detection.
//!
//! The node reports what it has actually applied (generations, checksum, last
//! error) plus what it can run. The panel uses this to detect a node that is
//! online but has not converged, and to show core availability.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::control::{
    InboundSet, NodeCapabilities, NodeId, NodePolicy, NodeStateReport, PROTOCOL_VERSION,
    policy_checksum,
};

use crate::node::config::{DataPlaneKind, NodeInstance};

/// How long a capability probe may take per core binary.
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);
/// A node re-sends its applied state this often even when nothing changed.
const REFRESH_MS: u64 = 30_000;

/// Detect the static capabilities of this process and its host.
pub fn detect(instance: &NodeInstance) -> NodeCapabilities {
    let mut features = Vec::new();
    for (feature, probe) in [
        ("nftables", Probe::Binary("nft")),
        ("iproute2", Probe::Binary("ip")),
        ("tc", Probe::Binary("tc")),
        ("conntrack", Probe::Binary("conntrack")),
        ("wireguard", Probe::Module("wireguard")),
        ("amneziawg", Probe::Module("amneziawg")),
        ("ppp", Probe::Module("ppp_generic")),
        ("xfrm", Probe::File("/proc/net/xfrm_stat")),
    ] {
        if probe.present() {
            features.push(feature.to_owned());
        }
    }

    let data_plane = &instance.config.data_plane;
    let mut reserve = |port: Option<u16>, range: bool| {
        let Some(port) = port else { return };
        let feature = if range {
            let end = port.saturating_add(255);
            format!("reserved-port-range:{port}-{end}")
        } else {
            format!("reserved-port:{port}")
        };
        if !features.contains(&feature) {
            features.push(feature);
        }
    };
    for (address, range) in [
        (data_plane.openvpn_management.as_str(), true),
        (data_plane.l2tp_cli.as_str(), false),
        (data_plane.shadowsocks_api.as_str(), true),
        (data_plane.hysteria2_stats.as_str(), true),
        (data_plane.trojan_api.as_str(), true),
        (data_plane.xray_api.as_str(), true),
    ] {
        reserve(
            address
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse().ok()),
            range,
        );
    }
    if instance.config.subscription_replica.enabled {
        reserve(
            instance
                .config
                .subscription_replica
                .listen
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse().ok()),
            false,
        );
    }
    let mut cores = Vec::new();
    for kind in data_plane.effective_kinds() {
        let binary = core_binary(kind, instance);
        let available = kind == DataPlaneKind::Proxy || binary_available(binary);
        cores.push(crate::control::CoreCapability {
            core: kind.as_str().to_owned(),
            available,
            version: if available {
                probe_version(binary)
            } else {
                None
            },
        });
    }

    NodeCapabilities {
        protocol_version: PROTOCOL_VERSION,
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        kernel_release: std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|value| truncate(value.trim(), 128))
            .unwrap_or_default(),
        features,
        cores,
    }
}

/// Whether a configured core can actually run in this process. The native
/// proxy runs in-process and needs no external binary.
pub(crate) fn kind_available(instance: &NodeInstance, kind: DataPlaneKind) -> bool {
    if kind == DataPlaneKind::None {
        return false;
    }
    kind == DataPlaneKind::Proxy || binary_available(core_binary(kind, instance))
}

fn core_binary(kind: DataPlaneKind, instance: &NodeInstance) -> &str {
    let data_plane = &instance.config.data_plane;
    match kind {
        DataPlaneKind::None => "",
        DataPlaneKind::Wireguard => "wg",
        DataPlaneKind::Amneziawg => "awg",
        DataPlaneKind::Openvpn => &data_plane.openvpn_binary,
        DataPlaneKind::L2tp => &data_plane.l2tp_binary,
        DataPlaneKind::Ikev2 => &data_plane.strongswan_binary,
        DataPlaneKind::Shadowsocks => &data_plane.shadowsocks_binary,
        DataPlaneKind::Hysteria2 => &data_plane.hysteria2_binary,
        DataPlaneKind::Trojan => &data_plane.trojan_binary,
        DataPlaneKind::Xray => &data_plane.xray_binary,
        DataPlaneKind::Proxy => "sheed-node",
    }
}

enum Probe {
    Binary(&'static str),
    Module(&'static str),
    File(&'static str),
}

impl Probe {
    fn present(&self) -> bool {
        match self {
            Probe::Binary(name) => binary_available(name),
            Probe::Module(name) => Path::new("/sys/module").join(name).is_dir(),
            Probe::File(path) => Path::new(path).exists(),
        }
    }
}

fn binary_available(binary: &str) -> bool {
    if binary.is_empty() {
        return false;
    }
    if binary.contains('/') {
        return Path::new(binary).is_file();
    }
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|dir| {
                let candidate = dir.join(binary);
                candidate.is_file()
            })
        })
        .unwrap_or(false)
}

/// Run `<binary> --version` (then `version`) with a short timeout.
fn probe_version(binary: &str) -> Option<String> {
    for args in [["--version"], ["version"]] {
        let Ok(mut child) = Command::new(binary)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            continue;
        };
        let deadline = Instant::now() + PROBE_TIMEOUT;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                Err(_) => return None,
            }
        }
        let Ok(output) = child.wait_with_output() else {
            continue;
        };
        let text = if output.stdout.is_empty() {
            String::from_utf8_lossy(&output.stderr).into_owned()
        } else {
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        let line = text
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .map(|line| truncate(line, 128));
        if line.is_some() {
            return line;
        }
    }
    None
}

fn truncate(value: &str, limit: usize) -> String {
    value.chars().take(limit).collect()
}

/// Tracks what this node has applied and produces `NodeState` reports.
pub struct NodeStateTracker {
    node_id: NodeId,
    capabilities: NodeCapabilities,
    applied_policy_generation: u64,
    applied_inbound_generation: u64,
    policy_checksum: u64,
    last_error: Option<String>,
    apply_ms: u32,
    blackholed_routes: u32,
    dirty: bool,
    last_report_ms: u64,
}

impl NodeStateTracker {
    pub fn new(node_id: NodeId, capabilities: NodeCapabilities) -> Self {
        Self {
            node_id,
            capabilities,
            applied_policy_generation: 0,
            applied_inbound_generation: 0,
            policy_checksum: 0,
            last_error: None,
            apply_ms: 0,
            blackholed_routes: 0,
            dirty: true,
            last_report_ms: 0,
        }
    }

    pub fn policy_applied(&mut self, policy: &NodePolicy, error: Option<String>) {
        match error {
            Some(error) => self.last_error = Some(truncate(&error, 256)),
            None => {
                self.applied_policy_generation = policy.generation;
                self.policy_checksum = policy_checksum(policy);
                self.last_error = None;
            }
        }
        self.dirty = true;
    }

    /// Record how long the last apply took and how many routes are blackholed.
    pub fn apply_stats(&mut self, apply_ms: u32, blackholed_routes: u32) {
        if self.apply_ms == apply_ms && self.blackholed_routes == blackholed_routes {
            return;
        }
        self.apply_ms = apply_ms;
        self.blackholed_routes = blackholed_routes;
        self.dirty = true;
    }

    pub fn inbounds_applied(&mut self, set: &InboundSet) {
        self.applied_inbound_generation = set.generation;
        self.dirty = true;
    }

    /// Produce a report when something changed or the refresh interval elapsed.
    pub fn report(&mut self, now_ms: u64) -> Option<NodeStateReport> {
        if !self.dirty && now_ms.saturating_sub(self.last_report_ms) < REFRESH_MS {
            return None;
        }
        self.dirty = false;
        self.last_report_ms = now_ms;
        Some(NodeStateReport {
            node_id: self.node_id,
            epoch: 0,
            sampled_at: now_ms / 1000,
            applied_policy_generation: self.applied_policy_generation,
            applied_inbound_generation: self.applied_inbound_generation,
            policy_checksum: self.policy_checksum,
            last_error: self.last_error.clone(),
            apply_ms: self.apply_ms,
            blackholed_routes: self.blackholed_routes,
            capabilities: self.capabilities.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capabilities() -> NodeCapabilities {
        NodeCapabilities {
            protocol_version: PROTOCOL_VERSION,
            os: "linux".into(),
            arch: "x86_64".into(),
            kernel_release: "test".into(),
            features: vec!["nftables".into()],
            cores: vec![],
        }
    }

    fn policy(generation: u64) -> NodePolicy {
        NodePolicy {
            node_id: crate::id::Id::from(1u128),
            epoch: 1,
            generation,
            inbounds: vec![],
            outbounds: vec![],
            routes: vec![],
            groups: Vec::new(),
        }
    }

    #[test]
    fn reports_initial_state_once_then_refreshes() {
        let mut tracker = NodeStateTracker::new(crate::id::Id::from(1u128), capabilities());
        let first = tracker.report(1_000).expect("initial report");
        assert_eq!(first.applied_policy_generation, 0);
        assert_eq!(first.capabilities.os, "linux");
        assert!(tracker.report(1_001).is_none());
        assert!(tracker.report(1_000 + REFRESH_MS).is_some());
    }

    #[test]
    fn failed_apply_keeps_last_good_generation_and_records_error() {
        let mut tracker = NodeStateTracker::new(crate::id::Id::from(1u128), capabilities());
        let _ = tracker.report(0);
        tracker.policy_applied(&policy(3), None);
        let applied = tracker.report(10).expect("changed");
        assert_eq!(applied.applied_policy_generation, 3);
        assert_eq!(applied.policy_checksum, policy_checksum(&policy(3)));
        assert!(applied.last_error.is_none());

        tracker.policy_applied(&policy(4), Some("nft failed".into()));
        let failed = tracker.report(20).expect("changed");
        assert_eq!(failed.applied_policy_generation, 3);
        assert_eq!(failed.last_error.as_deref(), Some("nft failed"));

        tracker.policy_applied(&policy(4), None);
        let recovered = tracker.report(30).expect("changed");
        assert_eq!(recovered.applied_policy_generation, 4);
        assert!(recovered.last_error.is_none());
    }

    #[test]
    fn inbound_generation_is_tracked_separately() {
        let mut tracker = NodeStateTracker::new(crate::id::Id::from(1u128), capabilities());
        let _ = tracker.report(0);
        tracker.inbounds_applied(&InboundSet {
            node_id: crate::id::Id::from(1u128),
            epoch: 1,
            generation: 7,
            inbounds: vec![],
        });
        let report = tracker.report(10).expect("changed");
        assert_eq!(report.applied_inbound_generation, 7);
        assert_eq!(report.applied_policy_generation, 0);
    }

    #[test]
    fn policy_checksum_is_stable_and_sensitive() {
        let a = policy_checksum(&policy(1));
        assert_eq!(a, policy_checksum(&policy(1)));
        assert_ne!(a, policy_checksum(&policy(2)));
    }
}
