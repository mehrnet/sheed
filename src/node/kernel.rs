//! Kernel policy routing for node marks and outbounds.
//!
//! Cores only authenticate users and apply a stable mark (or a tunnel source
//! IP that the router maps to one). This module owns all destination policy:
//! fwmark rules, per-outbound routing tables, the blackhole table, and the
//! nftables source-IP map used by tunnel protocols.
//!
//! Reconciliation is targeted: unchanged marks, sources, and outbound tables
//! are not rewritten. Commands run directly without a shell.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use anyhow::{Context, Result, bail};

use crate::node::wireguard_apply::{CommandRunner, CommandSpec, SystemRunner};

mod accounting;

/// Reserved table that drops every packet routed into it.
pub const BLACKHOLE_TABLE: u32 = 1000;
/// First table assigned to a kernel outbound.
pub const OUTBOUND_TABLE_BASE: u32 = 1001;

/// Reserved mark for source addresses that must be dropped: disabled users,
/// users with no effective route, and recently removed tunnel addresses.
/// This keeps an existing VPN session from falling through to the main table
/// while its protocol-level session is being terminated.
pub const DISABLED_MARK: u64 = 0x2000_0000;

const NFT_TABLE: &str = "sheed";
const NFT_CHAIN: &str = "prerouting";
const NFT_MAP: &str = "source_marks";

/// Marks used by authenticated native proxy sessions. The low bits hold the
/// subscription's route mark so every proxy user gets a private mark in a
/// reserved range. Proxy usage is metered by the proxy itself, not by the
/// kernel counter for this mark.
pub const PROXY_MARK_BASE: u64 = 0x4000_0000;

/// Derive the mark for a native proxy session from its subscription route.
pub fn proxy_mark(route_fwmark: u64) -> Option<u64> {
    if route_fwmark == 0 {
        return None;
    }
    let mark = PROXY_MARK_BASE.checked_add(route_fwmark)?;
    (mark <= u32::MAX as u64).then_some(mark)
}

/// True when `mark` belongs to the reserved native-proxy range.
pub fn is_proxy_mark(mark: u64) -> bool {
    (PROXY_MARK_BASE..=u32::MAX as u64).contains(&mark)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteTarget {
    /// Use the host's main routing table; no managed rule is installed.
    Direct,
    Table(u32),
    Blackhole,
}

impl RouteTarget {
    fn table(self) -> Option<u32> {
        match self {
            Self::Direct => None,
            Self::Table(table) => Some(table),
            Self::Blackhole => Some(BLACKHOLE_TABLE),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundLink {
    pub id: String,
    pub table: u32,
    pub interface: String,
    pub gateway: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkRoute {
    pub fwmark: u64,
    pub target: RouteTarget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceMark {
    pub address: IpAddr,
    pub fwmark: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct TunnelDevice {
    /// Kernel device created by a tunnel inbound, e.g. `tun1024`.
    pub device: String,
    /// Client subnet in CIDR form, used for source NAT on direct egress.
    pub subnet: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelDesired {
    pub outbounds: Vec<OutboundLink>,
    pub routes: Vec<MarkRoute>,
    pub sources: Vec<SourceMark>,
    pub tunnels: Vec<TunnelDevice>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApplyReport {
    pub added_rules: usize,
    pub removed_rules: usize,
    pub added_sources: usize,
    pub removed_sources: usize,
    pub updated_outbounds: usize,
}

pub struct KernelRouter {
    runner: Box<dyn CommandRunner>,
    initialized: bool,
    rules: BTreeMap<u64, RouteTarget>,
    sources: BTreeMap<IpAddr, u64>,
    outbounds: BTreeMap<u32, OutboundLink>,
    tunnels: BTreeMap<String, Option<String>>,
    tunnel_outbounds: BTreeSet<String>,
}

impl KernelRouter {
    pub fn new() -> Self {
        Self::with_runner(Box::new(SystemRunner))
    }

    pub fn with_runner(runner: Box<dyn CommandRunner>) -> Self {
        Self {
            runner,
            initialized: false,
            rules: BTreeMap::new(),
            sources: BTreeMap::new(),
            outbounds: BTreeMap::new(),
            tunnels: BTreeMap::new(),
            tunnel_outbounds: BTreeSet::new(),
        }
    }

    pub fn apply(&mut self, desired: &KernelDesired) -> Result<ApplyReport> {
        validate_desired(desired)?;
        let desired_outbounds = self.desired_outbounds(desired)?;
        let desired_rules = desired_rules(desired)?;
        let desired_sources = desired_sources(desired)?;
        self.ensure_base()?;
        // Forwarding and source NAT are best-effort: a failure here must not
        // blackhole every routed subscription. The next apply retries.
        let tunnel_outbounds: BTreeSet<String> = desired
            .outbounds
            .iter()
            .map(|outbound| outbound.interface.clone())
            .collect();
        if let Err(error) = self.sync_tunnels(&desired.tunnels, &tunnel_outbounds) {
            eprintln!("applying tunnel forwarding rules: {error:#}");
        }

        let mut report = ApplyReport::default();
        let mut operations = Vec::new();
        let mut conntrack_marks = BTreeSet::new();

        // Outbound tables. A changed table is replaced in place; a removed
        // table is flushed only after no rule points at it.
        for (table, link) in &desired_outbounds {
            match self.outbounds.get(table) {
                Some(current) if current == link => {}
                Some(current) => {
                    operations.push(Operation {
                        forward: route_command(link, *table),
                        inverse: Some(route_command(current, *table)),
                    });
                    report.updated_outbounds += 1;
                }
                None => {
                    operations.push(Operation {
                        forward: route_command(link, *table),
                        inverse: Some(flush_table_command(*table)),
                    });
                    report.updated_outbounds += 1;
                }
            }
        }

        // Rule changes.
        for (mark, target) in &desired_rules {
            let current = self.rules.get(mark).copied();
            if current == Some(*target) {
                continue;
            }
            if let Some(old_table) = current.and_then(RouteTarget::table) {
                operations.push(Operation {
                    forward: rule_command("del", *mark, old_table),
                    inverse: Some(rule_command("add", *mark, old_table)),
                });
                report.removed_rules += 1;
            }
            if let Some(table) = target.table() {
                operations.push(Operation {
                    forward: rule_command("add", *mark, table),
                    inverse: Some(rule_command("del", *mark, table)),
                });
                report.added_rules += 1;
            }
            if current.is_some() {
                conntrack_marks.insert(*mark);
            }
        }
        let stale_marks: Vec<u64> = self
            .rules
            .keys()
            .filter(|mark| !desired_rules.contains_key(mark))
            .copied()
            .collect();
        for mark in &stale_marks {
            if let Some(target) = self.rules.get(mark).copied()
                && let Some(table) = target.table()
            {
                operations.push(Operation {
                    forward: rule_command("del", *mark, table),
                    inverse: Some(rule_command("add", *mark, table)),
                });
                report.removed_rules += 1;
                conntrack_marks.insert(*mark);
            }
        }

        // Stale outbound tables are removed after their rules.
        for (table, old) in &self.outbounds {
            if !desired_outbounds.contains_key(table) {
                operations.push(Operation {
                    forward: flush_table_command(*table),
                    inverse: Some(route_command(old, *table)),
                });
                report.updated_outbounds += 1;
            }
        }

        // Source-IP map changes.
        for (address, mark) in &desired_sources {
            match self.sources.get(address).copied() {
                Some(current) if current == *mark => {}
                Some(current) => {
                    operations.push(Operation {
                        forward: source_command("delete", *address, current),
                        inverse: Some(source_command("add", *address, current)),
                    });
                    operations.push(Operation {
                        forward: source_command("add", *address, *mark),
                        inverse: Some(source_command("delete", *address, *mark)),
                    });
                    report.removed_sources += 1;
                    report.added_sources += 1;
                }
                None => {
                    operations.push(Operation {
                        forward: source_command("add", *address, *mark),
                        inverse: Some(source_command("delete", *address, *mark)),
                    });
                    report.added_sources += 1;
                }
            }
        }
        let stale_sources: Vec<IpAddr> = self
            .sources
            .keys()
            .filter(|address| !desired_sources.contains_key(address))
            .copied()
            .collect();
        for address in stale_sources {
            if let Some(mark) = self.sources.get(&address).copied() {
                operations.push(Operation {
                    forward: source_command("delete", address, mark),
                    inverse: Some(source_command("add", address, mark)),
                });
                report.removed_sources += 1;
            }
        }

        self.execute(&operations)?;
        self.outbounds = desired_outbounds;
        self.rules = desired_rules;
        self.sources = desired_sources;

        // Existing flows carry the old socket/packet mark, so clear only the
        // marks whose target changed. Missing conntrack tooling is non-fatal.
        for mark in conntrack_marks {
            let _ = self.runner.run(&CommandSpec::new(
                "conntrack",
                ["-D", "--mark", &mark.to_string()],
            ));
        }

        Ok(report)
    }

    fn execute(&mut self, operations: &[Operation]) -> Result<()> {
        for (executed, operation) in operations.iter().enumerate() {
            if let Err(error) = self.run(operation.forward.clone()) {
                for previous in operations[..executed].iter().rev() {
                    if let Some(inverse) = &previous.inverse {
                        let _ = self.run(inverse.clone());
                    }
                }
                return Err(error.context(format!(
                    "kernel policy rolled back after {executed} operation(s)"
                )));
            }
        }
        Ok(())
    }

    fn ensure_base(&mut self) -> Result<()> {
        if self.initialized {
            return Ok(());
        }
        let listed = self.runner.run(&CommandSpec::new(
            "nft",
            ["list", "table", "inet", NFT_TABLE],
        ))?;
        if !listed.success {
            self.run(CommandSpec::new("nft", ["add", "table", "inet", NFT_TABLE]))?;
            self.run(CommandSpec::new(
                "nft",
                [
                    "add",
                    "chain",
                    "inet",
                    NFT_TABLE,
                    NFT_CHAIN,
                    "{",
                    "type",
                    "filter",
                    "hook",
                    "prerouting",
                    "priority",
                    "mangle",
                    ";",
                    "}",
                ],
            ))?;
            self.run(CommandSpec::new(
                "nft",
                [
                    "add",
                    "map",
                    "inet",
                    NFT_TABLE,
                    NFT_MAP,
                    "{",
                    "type",
                    "ipv4_addr",
                    ":",
                    "mark",
                    ";",
                    "}",
                ],
            ))?;
            self.run(CommandSpec::new(
                "nft",
                [
                    "add",
                    "rule",
                    "inet",
                    NFT_TABLE,
                    NFT_CHAIN,
                    "meta",
                    "mark",
                    "set",
                    "ip",
                    "saddr",
                    "map",
                    &format!("@{NFT_MAP}"),
                ],
            ))?;
        }
        // `ip rule` and the nft source map survive a node restart while this
        // process rebuilds its own view from scratch. Remove our managed
        // rules and flush the map once so restart does not accumulate
        // duplicates or fail on existing elements.
        self.clear_managed_rules();
        let _ = self.runner.run(&CommandSpec::new(
            "nft",
            ["flush", "map", "inet", NFT_TABLE, NFT_MAP],
        ));
        self.run(CommandSpec::new(
            "ip",
            [
                "route",
                "replace",
                "blackhole",
                "0.0.0.0/0",
                "table",
                BLACKHOLE_TABLE.to_string().as_str(),
            ],
        ))?;
        self.initialized = true;
        Ok(())
    }

    /// Remove fwmark rules that target our reserved table range.
    fn clear_managed_rules(&mut self) {
        let Ok(output) = self.runner.run(&CommandSpec::new("ip", ["rule", "show"])) else {
            return;
        };
        if !output.success {
            return;
        }
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if !line.contains("fwmark") {
                continue;
            }
            let Some(table) = line
                .split("lookup")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
            else {
                continue;
            };
            let Ok(table) = table.parse::<u32>() else {
                continue;
            };
            if !(BLACKHOLE_TABLE..=BLACKHOLE_TABLE + 1000).contains(&table) {
                continue;
            }
            let Some(index) = line.find("from ") else {
                continue;
            };
            let spec = line[index..].trim();
            let mut args = vec!["rule", "del"];
            args.extend(spec.split_whitespace());
            let _ = self.runner.run(&CommandSpec::new("ip", args));
        }
    }

    /// Install forwarding and source-NAT rules for tunnel inbound devices.
    ///
    /// The host `FORWARD` chain often has `policy drop` (Docker does this).
    /// A separate `accept` base chain cannot override that, so the node jumps
    /// to a managed regular chain from the host chain. `accept` inside a
    /// jumped chain is final for the hook.
    fn sync_tunnels(
        &mut self,
        desired: &[TunnelDevice],
        tunnel_outbounds: &BTreeSet<String>,
    ) -> Result<()> {
        if desired.is_empty() && self.tunnels.is_empty() {
            return Ok(());
        }
        self.ensure_tunnel_base()?;
        let mut next: BTreeMap<String, Option<String>> = BTreeMap::new();
        for tunnel in desired {
            let device = tunnel.device.trim();
            if device.is_empty() {
                continue;
            }
            let subnet = tunnel
                .subnet
                .as_deref()
                .map(str::trim)
                .filter(|subnet| !subnet.is_empty())
                .map(str::to_owned);
            next.insert(device.to_owned(), subnet);
        }
        if next == self.tunnels && tunnel_outbounds == &self.tunnel_outbounds {
            return Ok(());
        }
        self.run(CommandSpec::new(
            "nft",
            ["flush", "chain", "ip", "filter", "sheed_forward"],
        ))?;
        for device in next.keys() {
            self.run(CommandSpec::new(
                "nft",
                [
                    "add",
                    "rule",
                    "ip",
                    "filter",
                    "sheed_forward",
                    "iifname",
                    device.as_str(),
                    "counter",
                    "accept",
                ],
            ))?;
            self.run(CommandSpec::new(
                "nft",
                [
                    "add",
                    "rule",
                    "ip",
                    "filter",
                    "sheed_forward",
                    "oifname",
                    device.as_str(),
                    "ct",
                    "state",
                    "established,related",
                    "counter",
                    "accept",
                ],
            ))?;
        }
        self.run(CommandSpec::new(
            "nft",
            ["flush", "chain", "ip", "sheed_tunnels", "postrouting"],
        ))?;
        // Preserve the client source address when the route leaves through
        // another tunnel; that outbound peer is expected to route the client
        // subnet back to us. Direct uplinks are masqueraded.
        for device in tunnel_outbounds {
            self.run(CommandSpec::new(
                "nft",
                [
                    "add",
                    "rule",
                    "ip",
                    "sheed_tunnels",
                    "postrouting",
                    "oifname",
                    device.as_str(),
                    "return",
                ],
            ))?;
        }
        for (device, subnet) in &next {
            let Some(subnet) = subnet else {
                continue;
            };
            self.run(CommandSpec::new(
                "nft",
                [
                    "add",
                    "rule",
                    "ip",
                    "sheed_tunnels",
                    "postrouting",
                    "ip",
                    "saddr",
                    subnet.as_str(),
                    "oifname",
                    "!=",
                    device.as_str(),
                    "masquerade",
                ],
            ))?;
        }
        self.tunnels = next;
        self.tunnel_outbounds = tunnel_outbounds.clone();
        Ok(())
    }

    fn ensure_tunnel_base(&mut self) -> Result<()> {
        let forward = self.runner.run(&CommandSpec::new(
            "nft",
            ["list", "chain", "ip", "filter", "FORWARD"],
        ))?;
        let mut has_jump = forward.success
            && String::from_utf8_lossy(&forward.stdout)
                .lines()
                .any(|line| line.contains("jump sheed_forward"));
        if !forward.success {
            let _ = self
                .runner
                .run(&CommandSpec::new("nft", ["add", "table", "ip", "filter"]));
            self.run(CommandSpec::new(
                "nft",
                [
                    "add", "chain", "ip", "filter", "FORWARD", "{", "type", "filter", "hook",
                    "forward", "priority", "filter", ";", "policy", "accept", ";", "}",
                ],
            ))?;
            has_jump = false;
        }
        let managed = self.runner.run(&CommandSpec::new(
            "nft",
            ["list", "chain", "ip", "filter", "sheed_forward"],
        ))?;
        if !managed.success {
            self.run(CommandSpec::new(
                "nft",
                ["add", "chain", "ip", "filter", "sheed_forward"],
            ))?;
        }
        if !has_jump {
            self.run(CommandSpec::new(
                "nft",
                [
                    "insert",
                    "rule",
                    "ip",
                    "filter",
                    "FORWARD",
                    "jump",
                    "sheed_forward",
                ],
            ))?;
        }
        let nat = self.runner.run(&CommandSpec::new(
            "nft",
            ["list", "chain", "ip", "sheed_tunnels", "postrouting"],
        ))?;
        if !nat.success {
            let _ = self.runner.run(&CommandSpec::new(
                "nft",
                ["add", "table", "ip", "sheed_tunnels"],
            ));
            self.run(CommandSpec::new(
                "nft",
                [
                    "add",
                    "chain",
                    "ip",
                    "sheed_tunnels",
                    "postrouting",
                    "{",
                    "type",
                    "nat",
                    "hook",
                    "postrouting",
                    "priority",
                    "srcnat",
                    ";",
                    "}",
                ],
            ))?;
        }
        Ok(())
    }

    fn desired_outbounds(&self, desired: &KernelDesired) -> Result<BTreeMap<u32, OutboundLink>> {
        let mut out: BTreeMap<u32, OutboundLink> = BTreeMap::new();
        for link in &desired.outbounds {
            if link.table <= BLACKHOLE_TABLE {
                bail!("outbound {} uses reserved table {}", link.id, link.table);
            }
            if link.interface.trim().is_empty() {
                bail!("outbound {} needs a non-empty interface", link.id);
            }
            match out.get(&link.table) {
                Some(existing) if existing != link => {
                    bail!(
                        "outbounds {} and {} share table {}",
                        existing.id,
                        link.id,
                        link.table
                    )
                }
                Some(_) => {}
                None => {
                    out.insert(link.table, link.clone());
                }
            }
        }
        Ok(out)
    }

    fn run(&mut self, command: CommandSpec) -> Result<()> {
        let output = self
            .runner
            .run(&command)
            .with_context(|| format!("running {}", command.program))?;
        if !output.success {
            bail!("{} failed: {}", command.program, output.detail());
        }
        Ok(())
    }
}

impl Default for KernelRouter {
    fn default() -> Self {
        Self::new()
    }
}

struct Operation {
    forward: CommandSpec,
    inverse: Option<CommandSpec>,
}

fn route_command(link: &OutboundLink, table: u32) -> CommandSpec {
    let mut args = vec![
        "route".to_owned(),
        "replace".to_owned(),
        "default".to_owned(),
    ];
    if let Some(gateway) = &link.gateway {
        args.push("via".into());
        args.push(gateway.clone());
    }
    args.push("dev".into());
    args.push(link.interface.clone());
    args.push("table".into());
    args.push(table.to_string());
    CommandSpec::new("ip", args)
}

fn flush_table_command(table: u32) -> CommandSpec {
    CommandSpec::new("ip", ["route", "flush", "table", &table.to_string()])
}

fn rule_command(action: &str, mark: u64, table: u32) -> CommandSpec {
    CommandSpec::new(
        "ip",
        [
            "rule",
            action,
            "fwmark",
            &mark.to_string(),
            "lookup",
            &table.to_string(),
        ],
    )
}

fn source_command(action: &str, address: IpAddr, mark: u64) -> CommandSpec {
    CommandSpec::new(
        "nft",
        [
            action,
            "element",
            "inet",
            NFT_TABLE,
            NFT_MAP,
            "{",
            &address.to_string(),
            ":",
            &format!("0x{mark:x}"),
            "}",
        ],
    )
}

pub use accounting::{KernelAccounting, MarkCounters};

/// Reject a desired state that could install an unreachable or orphaned mark.
pub fn validate_desired(desired: &KernelDesired) -> Result<()> {
    let tables: BTreeSet<u32> = desired
        .outbounds
        .iter()
        .map(|outbound| outbound.table)
        .collect();
    for route in &desired.routes {
        if let RouteTarget::Table(table) = route.target
            && !tables.contains(&table)
        {
            bail!(
                "mark {} targets table {table} but no outbound owns that table",
                route.fwmark
            );
        }
    }
    let marks: BTreeSet<u64> = desired.routes.iter().map(|route| route.fwmark).collect();
    for source in &desired.sources {
        if !marks.contains(&source.fwmark) {
            bail!(
                "source {} maps to mark {} without a routing rule",
                source.address,
                source.fwmark
            );
        }
    }
    Ok(())
}

fn desired_rules(desired: &KernelDesired) -> Result<BTreeMap<u64, RouteTarget>> {
    let mut out = BTreeMap::new();
    for route in &desired.routes {
        validate_mark(route.fwmark)?;
        match out.get(&route.fwmark) {
            Some(existing) if existing != &route.target => bail!(
                "mark {} has conflicting targets {:?} and {:?}",
                route.fwmark,
                existing,
                route.target
            ),
            Some(_) => {}
            None => {
                out.insert(route.fwmark, route.target);
            }
        }
    }
    Ok(out)
}

fn desired_sources(desired: &KernelDesired) -> Result<BTreeMap<IpAddr, u64>> {
    let mut out = BTreeMap::new();
    for source in &desired.sources {
        validate_mark(source.fwmark)?;
        match out.get(&source.address) {
            Some(existing) if *existing != source.fwmark => bail!(
                "source {} maps to conflicting marks {} and {}",
                source.address,
                existing,
                source.fwmark
            ),
            Some(_) => {}
            None => {
                out.insert(source.address, source.fwmark);
            }
        }
    }
    Ok(out)
}

fn validate_mark(mark: u64) -> Result<()> {
    if mark == 0 || mark > u32::MAX as u64 {
        bail!("fwmark {mark} must be between 1 and {}", u32::MAX);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
