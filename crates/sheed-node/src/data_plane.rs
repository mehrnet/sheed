//! Local data-plane projection.
//!
//! The control plane is billing-level: it tells a node which subscriptions are
//! assigned and what rate they should receive. This module turns that control
//! state into the node's last-good desired state and, for WireGuard nodes, a
//! complete `wg-quick`-style interface config.
//!
//! Applying the config to the kernel and sampling real byte counters are
//! separate adapter steps. Keeping the projection local and deterministic
//! makes those steps replaceable without changing the control protocol.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sheed_control::node::ThrottleSink;

use crate::config::{DataPlaneKind, NodeInstance};
use crate::wireguard_apply::WireGuardApplier;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WireGuardPeers {
    pub interface: WireGuardInterface,
    /// TOML array of tables: `[[peer]]`.
    #[serde(rename = "peer")]
    pub peers: Vec<WireGuardPeer>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WireGuardInterface {
    pub private_key: String,
    pub address: String,
    pub listen_port: Option<u16>,
    pub dns: Option<String>,
    pub post_up: Option<String>,
    pub post_down: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardPeer {
    pub subscription_id: u64,
    pub public_key: String,
    pub allowed_ips: String,
    pub preshared_key: Option<String>,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredState {
    pub node_id: String,
    pub generation: u64,
    pub updated_at: u64,
    pub assignments: Vec<DesiredAssignment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredAssignment {
    pub subscription_id: u64,
    pub rate_bps: u64,
    pub enabled: bool,
    pub wireguard: Option<DesiredWireGuardPeer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredWireGuardPeer {
    pub public_key: String,
    pub allowed_ips: String,
}

#[derive(Debug, Clone, Copy)]
struct Assignment {
    rate_bps: u64,
    enabled: bool,
}

/// Builds and persists the node's desired data-plane state.
pub struct Projection {
    node_id: String,
    kind: DataPlaneKind,
    desired_state_path: PathBuf,
    wireguard_config_path: PathBuf,
    interface: WireGuardInterface,
    peers: BTreeMap<u64, WireGuardPeer>,
    assignments: BTreeMap<u64, Assignment>,
    generation: u64,
    last_good: Option<DesiredState>,
    applier: Option<WireGuardApplier>,
    last_wireguard_config: Option<String>,
}

impl Projection {
    /// Create a projection when the node is configured for a data plane.
    /// `None` means the node stays control-only.
    pub fn new(instance: &NodeInstance, node_id: sheed_id::Id) -> Result<Option<Self>> {
        Self::with_paths(
            node_id,
            instance.config.data_plane.kind,
            instance.desired_state_path(),
            instance.wireguard_config_path(),
            instance.wireguard_peers_path(),
            instance.config.data_plane.apply,
        )
    }

    fn with_paths(
        node_id: sheed_id::Id,
        kind: DataPlaneKind,
        desired_state_path: PathBuf,
        wireguard_config_path: PathBuf,
        wireguard_peers_path: PathBuf,
        apply: bool,
    ) -> Result<Option<Self>> {
        if kind == DataPlaneKind::None {
            return Ok(None);
        }
        let peers = load_peers(&wireguard_peers_path)?;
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
        let applier = if apply && kind == DataPlaneKind::Wireguard {
            Some(WireGuardApplier::for_config(&wireguard_config_path)?)
        } else {
            None
        };
        let mut projection = Self {
            node_id: node_id.to_string(),
            kind,
            desired_state_path,
            wireguard_config_path,
            interface: peers.interface,
            peers: peers
                .peers
                .into_iter()
                .map(|peer| (peer.subscription_id, peer))
                .collect(),
            assignments: BTreeMap::new(),
            generation,
            last_good,
            applier,
            last_wireguard_config: None,
        };
        if projection.last_good.is_some()
            && projection.wireguard_config_path.exists()
            && let Some(applier) = projection.applier.as_mut()
        {
            let path = projection.wireguard_config_path.clone();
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
        Ok(Some(projection))
    }

    pub fn last_good(&self) -> Option<&DesiredState> {
        self.last_good.as_ref()
    }

    pub fn generation(&self) -> u64 {
        self.generation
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
                wireguard: self
                    .peers
                    .get(subscription_id)
                    .map(|peer| DesiredWireGuardPeer {
                        public_key: peer.public_key.clone(),
                        allowed_ips: peer.allowed_ips.clone(),
                    }),
            })
            .collect::<Vec<_>>();
        let state = DesiredState {
            node_id: self.node_id.clone(),
            generation: self.generation,
            updated_at: unix_time(),
            assignments,
        };
        let json = serde_json::to_vec_pretty(&state).context("encoding desired state")?;
        write_atomic(&self.desired_state_path, &json, false)?;
        if self.kind == DataPlaneKind::Wireguard {
            let config = self.render_wireguard();
            if self.last_wireguard_config.as_deref() != Some(config.as_str()) {
                write_atomic(&self.wireguard_config_path, config.as_bytes(), true)?;
                if let Some(applier) = &mut self.applier {
                    applier
                        .apply(&self.wireguard_config_path)
                        .with_context(|| {
                            format!(
                                "applying WireGuard config {}",
                                self.wireguard_config_path.display()
                            )
                        })?;
                }
                self.last_wireguard_config = Some(config);
            }
        }
        self.last_good = Some(state);
        Ok(())
    }

    fn render_wireguard(&self) -> String {
        let mut out = String::new();
        out.push_str("# Generated by sheed-node. Do not edit by hand.\n");
        out.push_str(&format!("# node: {}\n\n", self.node_id));
        out.push_str("[Interface]\n");
        out.push_str(&format!("PrivateKey = {}\n", self.interface.private_key));
        out.push_str(&format!("Address = {}\n", self.interface.address));
        if let Some(port) = self.interface.listen_port {
            out.push_str(&format!("ListenPort = {port}\n"));
        }
        if let Some(dns) = &self.interface.dns {
            out.push_str(&format!("DNS = {dns}\n"));
        }
        if let Some(post_up) = &self.interface.post_up {
            out.push_str(&format!("PostUp = {post_up}\n"));
        }
        if let Some(post_down) = &self.interface.post_down {
            out.push_str(&format!("PostDown = {post_down}\n"));
        }
        for (subscription_id, assignment) in &self.assignments {
            if !assignment.enabled {
                continue;
            }
            let Some(peer) = self.peers.get(subscription_id) else {
                continue;
            };
            out.push_str(&format!("\n# subscription {subscription_id}\n[Peer]\n"));
            out.push_str(&format!("PublicKey = {}\n", peer.public_key));
            if let Some(key) = &peer.preshared_key {
                out.push_str(&format!("PresharedKey = {key}\n"));
            }
            out.push_str(&format!("AllowedIPs = {}\n", peer.allowed_ips));
            if let Some(keepalive) = peer.persistent_keepalive {
                out.push_str(&format!("PersistentKeepalive = {keepalive}\n"));
            }
        }
        out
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

fn load_peers(path: &Path) -> Result<WireGuardPeers> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let peers: WireGuardPeers =
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    validate_no_newlines("interface.private_key", &peers.interface.private_key)?;
    validate_no_newlines("interface.address", &peers.interface.address)?;
    if let Some(value) = &peers.interface.dns {
        validate_no_newlines("interface.dns", value)?;
    }
    if let Some(value) = &peers.interface.post_up {
        validate_no_newlines("interface.post_up", value)?;
    }
    if let Some(value) = &peers.interface.post_down {
        validate_no_newlines("interface.post_down", value)?;
    }
    if peers.interface.private_key.trim().is_empty() || peers.interface.address.trim().is_empty() {
        bail!(
            "{} must define interface.private_key and interface.address",
            path.display()
        );
    }
    let mut seen = BTreeMap::new();
    for (index, peer) in peers.peers.iter().enumerate() {
        validate_no_newlines(&format!("peer[{index}].public_key"), &peer.public_key)?;
        validate_no_newlines(&format!("peer[{index}].allowed_ips"), &peer.allowed_ips)?;
        if peer.public_key.trim().is_empty() || peer.allowed_ips.trim().is_empty() {
            bail!(
                "{} peer[{index}] must define public_key and allowed_ips",
                path.display()
            );
        }
        if seen.insert(peer.subscription_id, index).is_some() {
            bail!(
                "{} contains duplicate subscription_id {}",
                path.display(),
                peer.subscription_id
            );
        }
    }
    Ok(peers)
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

fn write_atomic(path: &Path, bytes: &[u8], private: bool) -> Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn peers_file(dir: &Path) -> PathBuf {
        let path = dir.join("wireguard-peers.toml");
        fs::write(
            &path,
            r#"
[interface]
private_key = "private-key"
address = "10.66.0.1/24"
listen_port = 51820

[[peer]]
subscription_id = 1
public_key = "peer-one"
allowed_ips = "10.66.0.2/32"

[[peer]]
subscription_id = 2
public_key = "peer-two"
allowed_ips = "10.66.0.3/32"
persistent_keepalive = 25
"#,
        )
        .unwrap();
        path
    }

    fn projection(dir: &Path) -> Projection {
        projection_with_id(dir, sheed_id::new())
    }

    fn projection_with_id(dir: &Path, node_id: sheed_id::Id) -> Projection {
        Projection::with_paths(
            node_id,
            DataPlaneKind::Wireguard,
            dir.join("state/desired-state.json"),
            dir.join("state/wireguard.conf"),
            peers_file(dir),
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
            DataPlaneKind::None,
            dir.path().join("state/desired-state.json"),
            dir.path().join("state/wireguard.conf"),
            dir.path().join("missing-peers.toml"),
            false,
        )
        .unwrap();
        assert!(projection.is_none());
    }

    #[test]
    fn projection_writes_state_and_wireguard_config() {
        let dir = tempdir().unwrap();
        let mut projection = projection(dir.path());
        projection.assigned(1);
        projection.apply(1, 1_000, true);
        projection.assigned(2);
        projection.apply(2, 2_000, true);

        let state = read_last_good(&dir.path().join("state/desired-state.json"))
            .unwrap()
            .unwrap();
        assert_eq!(state.assignments.len(), 2);
        assert_eq!(state.assignments[0].subscription_id, 1);
        assert_eq!(state.assignments[0].rate_bps, 1_000);
        assert!(state.assignments[0].enabled);
        assert_eq!(
            state.assignments[0].wireguard.as_ref().unwrap().public_key,
            "peer-one"
        );

        let config = fs::read_to_string(dir.path().join("state/wireguard.conf")).unwrap();
        assert!(config.contains("PrivateKey = private-key"));
        assert!(config.contains("PublicKey = peer-one"));
        assert!(config.contains("PublicKey = peer-two"));
        assert!(config.contains("AllowedIPs = 10.66.0.2/32"));
    }

    #[test]
    fn disabled_and_unassigned_subscriptions_leave_the_interface() {
        let dir = tempdir().unwrap();
        let mut projection = projection(dir.path());
        projection.assigned(1);
        projection.apply(1, 1_000, false);
        projection.assigned(2);
        projection.apply(2, 2_000, true);
        let config = fs::read_to_string(dir.path().join("state/wireguard.conf")).unwrap();
        assert!(!config.contains("PublicKey = peer-one"));
        assert!(config.contains("PublicKey = peer-two"));

        projection.unassigned(2);
        let config = fs::read_to_string(dir.path().join("state/wireguard.conf")).unwrap();
        assert!(!config.contains("PublicKey = peer-two"));
        let state = read_last_good(&dir.path().join("state/desired-state.json"))
            .unwrap()
            .unwrap();
        assert_eq!(state.assignments.len(), 1);
        assert_eq!(state.assignments[0].subscription_id, 1);
        assert!(!state.assignments[0].enabled);
    }

    #[test]
    fn generation_and_last_good_survive_restart() {
        let dir = tempdir().unwrap();
        let node_id = sheed_id::new();
        let mut projection = projection_with_id(dir.path(), node_id);
        projection.assigned(1);
        projection.apply(1, 1_000, true);
        let generation = projection.generation();
        assert!(generation >= 2);

        let restarted = projection_with_id(dir.path(), node_id);
        assert_eq!(restarted.generation(), generation);
        assert_eq!(
            restarted.last_good().map(|state| state.assignments.len()),
            Some(1)
        );
    }

    #[test]
    fn duplicate_peer_subscription_ids_are_rejected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        fs::write(
            &path,
            r#"
[interface]
private_key = "private-key"
address = "10.66.0.1/24"

[[peer]]
subscription_id = 1
public_key = "one"
allowed_ips = "10.66.0.2/32"

[[peer]]
subscription_id = 1
public_key = "two"
allowed_ips = "10.66.0.3/32"
"#,
        )
        .unwrap();
        let error = Projection::with_paths(
            sheed_id::new(),
            DataPlaneKind::Wireguard,
            dir.path().join("state/desired-state.json"),
            dir.path().join("state/wireguard.conf"),
            path,
            false,
        )
        .err()
        .expect("duplicate peers must fail");
        assert!(error.to_string().contains("duplicate subscription_id"));
    }
}
