//! Privileged WireGuard config application.
//!
//! The projection writes a `wg-quick` config; this module applies it without
//! going through a shell. `wg-quick up` is used only when the interface is
//! absent. Existing interfaces are updated with `wg syncconf`, which replaces
//! peers in place instead of tearing the interface down.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::config_fs::write_private;
use anyhow::{Context, Result, bail};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    /// Environment overrides, for tools that cannot take a config path as an
    /// argument (for example `swanctl` reads `STRONGSWAN_CONF`).
    pub env: Vec<(String, String)>,
}

impl CommandSpec {
    pub(crate) fn new(program: &str, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            program: program.to_owned(),
            args: args.into_iter().map(Into::into).collect(),
            env: Vec::new(),
        }
    }

    pub(crate) fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl CommandOutput {
    pub(crate) fn detail(&self) -> String {
        let stderr = String::from_utf8_lossy(&self.stderr).trim().to_owned();
        if !stderr.is_empty() {
            return stderr;
        }
        let stdout = String::from_utf8_lossy(&self.stdout).trim().to_owned();
        if !stdout.is_empty() {
            return stdout;
        }
        "command failed without output".to_owned()
    }
}

pub trait CommandRunner: Send {
    fn run(&mut self, spec: &CommandSpec) -> Result<CommandOutput>;
}

#[derive(Debug, Default)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&mut self, spec: &CommandSpec) -> Result<CommandOutput> {
        let mut command = Command::new(&spec.program);
        command
            .envs(spec.env.iter().map(|(key, value)| (key, value)))
            .args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = command
            .output()
            .with_context(|| format!("running {}", spec.program))?;
        Ok(CommandOutput {
            success: output.status.success(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    BroughtUp,
    Synced,
    PeersSynced,
    Unchanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireGuardTools {
    WireGuard,
    AmneziaWg,
}

impl WireGuardTools {
    fn quick(self) -> &'static str {
        match self {
            Self::WireGuard => "wg-quick",
            Self::AmneziaWg => "awg-quick",
        }
    }

    fn ctl(self) -> &'static str {
        match self {
            Self::WireGuard => "wg",
            Self::AmneziaWg => "awg",
        }
    }

    /// Replace the running interface from a stripped config.
    ///
    /// `syncconf` preserves interface settings and replaces peers. AmneziaWG's
    /// bundled `awg syncconf` currently segfaults, so use `setconf`, which
    /// applies the complete generated config instead.
    fn sync_command(self) -> &'static str {
        match self {
            Self::WireGuard => "syncconf",
            Self::AmneziaWg => "setconf",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerDump {
    pub endpoint: Option<IpAddr>,
    pub latest_handshake: u64,
    pub rx: u64,
    pub tx: u64,
}

pub struct WireGuardApplier {
    interface: String,
    tools: WireGuardTools,
    runner: Box<dyn CommandRunner>,
}

impl WireGuardApplier {
    pub fn for_config(config_path: &Path) -> Result<Self> {
        Self::for_config_with_tools(config_path, WireGuardTools::WireGuard)
    }

    pub fn for_config_with_tools(config_path: &Path, tools: WireGuardTools) -> Result<Self> {
        Ok(Self {
            interface: interface_name(config_path)?,
            tools,
            runner: Box::new(SystemRunner),
        })
    }

    #[cfg(test)]
    fn with_runner(config_path: &Path, runner: Box<dyn CommandRunner>) -> Result<Self> {
        Self::with_runner_and_tools(config_path, WireGuardTools::WireGuard, runner)
    }

    #[cfg(test)]
    fn with_runner_and_tools(
        config_path: &Path,
        tools: WireGuardTools,
        runner: Box<dyn CommandRunner>,
    ) -> Result<Self> {
        Ok(Self {
            interface: interface_name(config_path)?,
            tools,
            runner,
        })
    }

    pub fn interface(&self) -> &str {
        &self.interface
    }

    /// Whether the kernel interface currently exists.
    pub fn is_up(&mut self) -> bool {
        self.runner
            .run(&CommandSpec::new(
                "ip",
                ["link", "show", "dev", self.interface.as_str()],
            ))
            .map(|output| output.success)
            .unwrap_or(false)
    }

    /// Count peers with a handshake inside the activity window.
    pub fn active_peers(&mut self, now: u64, window_secs: u64) -> Result<u64> {
        let output = self.runner.run(&CommandSpec::new(
            self.tools.ctl(),
            ["show", self.interface.as_str(), "latest-handshakes"],
        ))?;
        if !output.success {
            return Ok(0);
        }
        let cutoff = now.saturating_sub(window_secs);
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| {
                line.split_whitespace()
                    .nth(1)
                    .and_then(|value| value.parse::<u64>().ok())
                    .is_some_and(|handshake| handshake > cutoff)
            })
            .count()
            .try_into()
            .unwrap_or(u64::MAX))
    }

    /// Cumulative `rx + tx` bytes per peer public key.
    pub fn peer_transfer(&mut self) -> Result<BTreeMap<String, (u64, u64)>> {
        Ok(self
            .peer_dump()?
            .into_iter()
            .map(|(key, peer)| (key, (peer.rx, peer.tx)))
            .collect())
    }

    /// Latest endpoint, handshake time, and counters per peer public key.
    ///
    /// `wg show <iface> dump` is tab-separated. The first line describes the
    /// interface; each following line is a peer. Counters reset when the
    /// interface is recreated, which the control layer treats as a baseline
    /// reset.
    pub fn peer_dump(&mut self) -> Result<BTreeMap<String, PeerDump>> {
        let output = self.runner.run(&CommandSpec::new(
            self.tools.ctl(),
            ["show", self.interface.as_str(), "dump"],
        ))?;
        if !output.success {
            return Ok(BTreeMap::new());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let mut peers = BTreeMap::new();
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() < 7 {
                continue;
            }
            let public_key = fields[0].trim();
            if public_key.is_empty() {
                continue;
            }
            let endpoint = parse_endpoint_ip(fields[2]);
            let latest_handshake = fields[4].trim().parse::<u64>().unwrap_or(0);
            let rx = fields[5].trim().parse::<u64>().unwrap_or(0);
            let tx = fields[6].trim().parse::<u64>().unwrap_or(0);
            peers.insert(
                public_key.to_owned(),
                PeerDump {
                    endpoint,
                    latest_handshake,
                    rx,
                    tx,
                },
            );
        }
        Ok(peers)
    }

    pub fn down(&mut self, config_path: &Path) -> Result<()> {
        let config = path_arg(config_path);
        let exists = self
            .runner
            .run(&CommandSpec::new(
                "ip",
                ["link", "show", "dev", self.interface.as_str()],
            ))?
            .success;
        if !exists {
            return Ok(());
        }
        let down = self.runner.run(&CommandSpec::new(
            self.tools.quick(),
            ["down", config.as_str()],
        ))?;
        if !down.success {
            bail!("wg-quick down failed: {}", down.detail());
        }
        Ok(())
    }

    /// Apply a changed config, updating only peers when the interface is
    /// unchanged. Interface changes fall back to `wg syncconf`.
    pub fn sync(
        &mut self,
        config_path: &Path,
        previous: Option<&str>,
        next: &str,
    ) -> Result<ApplyOutcome> {
        let Some(previous) = previous else {
            return self.apply(config_path);
        };
        let old = parse_config(previous)?;
        let new = parse_config(next)?;
        if old.interface != new.interface {
            return self.apply(config_path);
        }
        let exists = self
            .runner
            .run(&CommandSpec::new(
                "ip",
                ["link", "show", "dev", self.interface.as_str()],
            ))?
            .success;
        if !exists {
            return self.apply(config_path);
        }

        let mut changed = 0usize;
        for (public_key, old_peer) in &old.peers {
            match new.peers.get(public_key) {
                Some(new_peer) if new_peer == old_peer => {}
                _ => {
                    self.set_peer(public_key, None)?;
                    changed += 1;
                }
            }
        }
        for (public_key, new_peer) in &new.peers {
            match old.peers.get(public_key) {
                Some(old_peer) if old_peer == new_peer => {}
                _ => {
                    self.set_peer(public_key, Some(new_peer))?;
                    changed += 1;
                }
            }
        }
        if changed == 0 {
            return Ok(ApplyOutcome::Unchanged);
        }
        Ok(ApplyOutcome::PeersSynced)
    }

    fn set_peer(&mut self, public_key: &str, peer: Option<&PeerBlock>) -> Result<()> {
        let Some(peer) = peer else {
            let output = self.runner.run(&CommandSpec::new(
                self.tools.ctl(),
                ["set", self.interface.as_str(), "peer", public_key, "remove"],
            ))?;
            if !output.success {
                bail!("peer remove failed: {}", output.detail());
            }
            return Ok(());
        };
        let mut args = vec![
            "set".to_owned(),
            self.interface.clone(),
            "peer".to_owned(),
            public_key.to_owned(),
            "allowed-ips".to_owned(),
            peer.allowed_ips.clone(),
        ];
        if let Some(keepalive) = &peer.persistent_keepalive {
            args.push("persistent-keepalive".into());
            args.push(keepalive.clone());
        }
        let temp = peer.preshared_key.as_ref().map(|key| {
            let path = std::env::temp_dir().join(format!(
                "sheed-wg-psk-{}-{}.key",
                std::process::id(),
                public_key
            ));
            (path, key.clone())
        });
        if let Some((path, key)) = &temp {
            write_private(path, format!("{key}\n").as_bytes())?;
            args.push("preshared-key".into());
            args.push(path_arg(path));
        }
        let result = self.runner.run(&CommandSpec::new(self.tools.ctl(), args));
        if let Some((path, _)) = temp {
            let _ = fs::remove_file(path);
        }
        let output = result?;
        if !output.success {
            bail!("wg peer update failed: {}", output.detail());
        }
        Ok(())
    }

    pub fn apply(&mut self, config_path: &Path) -> Result<ApplyOutcome> {
        let config = path_arg(config_path);
        let exists = self
            .runner
            .run(&CommandSpec::new(
                "ip",
                ["link", "show", "dev", self.interface.as_str()],
            ))?
            .success;
        if exists {
            let strip = self.runner.run(&CommandSpec::new(
                self.tools.quick(),
                ["strip", config.as_str()],
            ))?;
            if !strip.success {
                bail!("wg-quick strip failed: {}", strip.detail());
            }
            let temp = temp_path(config_path);
            write_private(&temp, &strip.stdout)?;
            let subcommand = self.tools.sync_command();
            let sync = self.runner.run(&CommandSpec::new(
                self.tools.ctl(),
                [
                    subcommand,
                    self.interface.as_str(),
                    path_arg(&temp).as_str(),
                ],
            ));
            let _ = fs::remove_file(&temp);
            let sync = sync?;
            if !sync.success {
                bail!(
                    "{} {subcommand} failed: {}",
                    self.tools.ctl(),
                    sync.detail()
                );
            }
            self.apply_mtu(config_path)?;
            Ok(ApplyOutcome::Synced)
        } else {
            let up = self.runner.run(&CommandSpec::new(
                self.tools.quick(),
                ["up", config.as_str()],
            ))?;
            if !up.success {
                bail!("wg-quick up failed: {}", up.detail());
            }
            self.apply_mtu(config_path)?;
            Ok(ApplyOutcome::BroughtUp)
        }
    }

    /// `syncconf` does not change the interface MTU, so apply it explicitly.
    fn apply_mtu(&mut self, config_path: &Path) -> Result<()> {
        let Ok(text) = fs::read_to_string(config_path) else {
            return Ok(());
        };
        let Some(mtu) = interface_mtu(&text) else {
            return Ok(());
        };
        let mtu = mtu.to_string();
        let set = self.runner.run(&CommandSpec::new(
            "ip",
            [
                "link",
                "set",
                "mtu",
                mtu.as_str(),
                "dev",
                self.interface.as_str(),
            ],
        ))?;
        if !set.success {
            bail!("setting {} MTU failed: {}", self.interface, set.detail());
        }
        Ok(())
    }
}

/// Parse `MTU = <n>` from an interface config.
fn interface_mtu(text: &str) -> Option<u32> {
    text.lines().map(str::trim).find_map(|line| {
        line.strip_prefix("MTU")
            .and_then(|rest| rest.trim_start().strip_prefix('='))
            .and_then(|value| value.trim().parse().ok())
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerBlock {
    allowed_ips: String,
    preshared_key: Option<String>,
    persistent_keepalive: Option<String>,
}

#[derive(Debug, Default)]
struct ParsedConfig {
    interface: String,
    peers: BTreeMap<String, PeerBlock>,
}

fn parse_config(text: &str) -> Result<ParsedConfig> {
    let mut parsed = ParsedConfig::default();
    let mut section = "";
    let mut interface = Vec::new();
    let mut current_key: Option<String> = None;
    let mut current = PeerBlock {
        allowed_ips: String::new(),
        preshared_key: None,
        persistent_keepalive: None,
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            if section == "[Peer]"
                && let Some(key) = current_key.take()
            {
                parsed.peers.insert(key, current);
                current = PeerBlock {
                    allowed_ips: String::new(),
                    preshared_key: None,
                    persistent_keepalive: None,
                };
            }
            section = line;
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim().to_owned();
        if section == "[Interface]" {
            interface.push(format!("{key}={value}"));
            continue;
        }
        if section != "[Peer]" {
            continue;
        }
        match key {
            "PublicKey" => current_key = Some(value),
            "AllowedIPs" => current.allowed_ips = value,
            "PresharedKey" => current.preshared_key = Some(value),
            "PersistentKeepalive" => current.persistent_keepalive = Some(value),
            _ => {}
        }
    }
    if section == "[Peer]"
        && let Some(key) = current_key.take()
    {
        parsed.peers.insert(key, current);
    }
    parsed.interface = interface.join("\n");
    Ok(parsed)
}

fn parse_endpoint_ip(value: &str) -> Option<IpAddr> {
    let value = value.trim();
    if value.is_empty() || value == "(none)" {
        return None;
    }
    if let Ok(address) = value.parse::<SocketAddr>() {
        return Some(address.ip());
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Some(ip);
    }
    let (host, _) = value.rsplit_once(':')?;
    host.trim_matches(['[', ']']).parse().ok()
}

fn interface_name(config_path: &Path) -> Result<String> {
    if config_path.extension().and_then(|value| value.to_str()) != Some("conf") {
        bail!("WireGuard config path must end in .conf");
    }
    let name = config_path
        .file_stem()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .context("WireGuard config path must have a file name")?;
    if name.len() > 15
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "_-=+.".contains(ch))
    {
        bail!("invalid WireGuard interface name `{name}`; use 1-15 letters, digits, or _-=+.");
    }
    Ok(name.to_owned())
}

fn path_arg(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn temp_path(config_path: &Path) -> std::path::PathBuf {
    config_path.with_extension(format!("wg.{}", std::process::id()))
}

#[cfg(test)]
mod tests;
