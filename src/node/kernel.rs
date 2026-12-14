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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MarkCounters {
    pub mark: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

pub struct KernelAccounting {
    runner: Box<dyn CommandRunner>,
}

impl KernelAccounting {
    pub fn new() -> Self {
        Self::with_runner(Box::new(SystemRunner))
    }

    pub fn with_runner(runner: Box<dyn CommandRunner>) -> Self {
        Self { runner }
    }

    pub fn apply(&mut self, marks: &BTreeSet<u64>) -> Result<()> {
        self.ensure_chains()?;
        for chain in ["accounting_in", "accounting_out"] {
            let rules = self.list_rules(chain)?;
            let existing: BTreeSet<u64> = rules.iter().map(|rule| rule.mark).collect();
            for rule in rules {
                if !marks.contains(&rule.mark) {
                    self.run(CommandSpec::new(
                        "nft",
                        [
                            "delete",
                            "rule",
                            "inet",
                            NFT_TABLE,
                            chain,
                            "handle",
                            &rule.handle.to_string(),
                        ],
                    ))?;
                }
            }
            for mark in marks {
                if !existing.contains(mark) {
                    self.run(CommandSpec::new(
                        "nft",
                        [
                            "add",
                            "rule",
                            "inet",
                            NFT_TABLE,
                            chain,
                            "meta",
                            "mark",
                            &mark.to_string(),
                            "counter",
                            "comment",
                            &format!("\"sheed:{mark}\""),
                        ],
                    ))?;
                }
            }
        }
        Ok(())
    }

    pub fn snapshot(&mut self) -> Result<Vec<MarkCounters>> {
        self.ensure_chains()?;
        let mut counters: BTreeMap<u64, MarkCounters> = BTreeMap::new();
        for (chain, incoming) in [("accounting_in", true), ("accounting_out", false)] {
            for rule in self.list_rules(chain)? {
                let entry = counters.entry(rule.mark).or_insert(MarkCounters {
                    mark: rule.mark,
                    ..MarkCounters::default()
                });
                if incoming {
                    entry.rx_bytes = rule.bytes;
                    entry.rx_packets = rule.packets;
                } else {
                    entry.tx_bytes = rule.bytes;
                    entry.tx_packets = rule.packets;
                }
            }
        }
        Ok(counters.into_values().collect())
    }

    fn ensure_chains(&mut self) -> Result<()> {
        let listed = self.runner.run(&CommandSpec::new(
            "nft",
            ["list", "table", "inet", NFT_TABLE],
        ))?;
        if !listed.success {
            self.run(CommandSpec::new("nft", ["add", "table", "inet", NFT_TABLE]))?;
        }
        for chain in ["accounting_in", "accounting_out"] {
            let listed = self.runner.run(&CommandSpec::new(
                "nft",
                ["list", "chain", "inet", NFT_TABLE, chain],
            ))?;
            if !listed.success {
                let hook = if chain == "accounting_in" {
                    "prerouting"
                } else {
                    "postrouting"
                };
                self.run(CommandSpec::new(
                    "nft",
                    [
                        "add", "chain", "inet", NFT_TABLE, chain, "{", "type", "filter", "hook",
                        hook, "priority", "0", ";", "}",
                    ],
                ))?;
            }
        }
        Ok(())
    }

    fn list_rules(&mut self, chain: &str) -> Result<Vec<AccountingRule>> {
        let output = self.runner.run(&CommandSpec::new(
            "nft",
            ["-a", "list", "chain", "inet", NFT_TABLE, chain],
        ))?;
        if !output.success {
            bail!("nft list chain {chain} failed: {}", output.detail());
        }
        Ok(parse_accounting_rules(&String::from_utf8_lossy(
            &output.stdout,
        )))
    }

    fn run(&mut self, command: CommandSpec) -> Result<()> {
        let output = self.runner.run(&command)?;
        if !output.success {
            bail!("{} failed: {}", command.program, output.detail());
        }
        Ok(())
    }
}

impl Default for KernelAccounting {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AccountingRule {
    mark: u64,
    handle: u64,
    packets: u64,
    bytes: u64,
}

fn parse_accounting_rules(output: &str) -> Vec<AccountingRule> {
    let mut rules = Vec::new();
    for line in output.lines() {
        let Some(comment_start) = line.find("comment \"sheed:") else {
            continue;
        };
        let rest = &line[comment_start + "comment \"sheed:".len()..];
        let Some(end) = rest.find('"') else {
            continue;
        };
        let Ok(mark) = rest[..end].parse::<u64>() else {
            continue;
        };
        let Some(handle_pos) = line.rfind("# handle ") else {
            continue;
        };
        let Ok(handle) = line[handle_pos + "# handle ".len()..].trim().parse::<u64>() else {
            continue;
        };
        let packets = line
            .split("packets ")
            .nth(1)
            .and_then(|value| value.split_whitespace().next())
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let bytes = line
            .split("bytes ")
            .nth(1)
            .and_then(|value| value.split_whitespace().next())
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        rules.push(AccountingRule {
            mark,
            handle,
            packets,
            bytes,
        });
    }
    rules
}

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
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    type Calls = Arc<Mutex<Vec<CommandSpec>>>;
    type Responses = Arc<Mutex<VecDeque<bool>>>;

    struct FakeRunner {
        calls: Calls,
        responses: Responses,
    }

    impl FakeRunner {
        fn with(responses: Vec<bool>) -> (Self, Calls) {
            let (runner, calls, _) = Self::with_shared(responses);
            (runner, calls)
        }

        fn with_shared(responses: Vec<bool>) -> (Self, Calls, Responses) {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let responses = Arc::new(Mutex::new(responses.into()));
            (
                Self {
                    calls: calls.clone(),
                    responses: responses.clone(),
                },
                calls,
                responses,
            )
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(
            &mut self,
            spec: &CommandSpec,
        ) -> Result<crate::node::wireguard_apply::CommandOutput> {
            self.calls.lock().unwrap().push(spec.clone());
            Ok(crate::node::wireguard_apply::CommandOutput {
                success: self.responses.lock().unwrap().pop_front().unwrap_or(true),
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        }
    }

    /// Succeeds at everything except `nft list`, so every managed table and
    /// chain is treated as missing and created.
    struct ListFailsRunner {
        calls: Calls,
    }

    impl CommandRunner for ListFailsRunner {
        fn run(
            &mut self,
            spec: &CommandSpec,
        ) -> Result<crate::node::wireguard_apply::CommandOutput> {
            self.calls.lock().unwrap().push(spec.clone());
            let listed =
                spec.program == "nft" && spec.args.first().map(String::as_str) == Some("list");
            Ok(crate::node::wireguard_apply::CommandOutput {
                success: !listed,
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        }
    }

    fn desired() -> KernelDesired {
        KernelDesired {
            outbounds: vec![OutboundLink {
                id: "out-1".into(),
                table: OUTBOUND_TABLE_BASE,
                interface: "wg0".into(),
                gateway: Some("10.0.0.1".into()),
            }],
            routes: vec![
                MarkRoute {
                    fwmark: 1_000_000,
                    target: RouteTarget::Table(OUTBOUND_TABLE_BASE),
                },
                MarkRoute {
                    fwmark: 2_000_000,
                    target: RouteTarget::Blackhole,
                },
                MarkRoute {
                    fwmark: 3_000_000,
                    target: RouteTarget::Direct,
                },
            ],
            sources: vec![SourceMark {
                address: "10.66.0.2".parse().unwrap(),
                fwmark: 1_000_000,
            }],
            tunnels: Vec::new(),
        }
    }

    fn args(call: &CommandSpec) -> String {
        format!("{} {}", call.program, call.args.join(" "))
    }

    #[test]
    fn parses_accounting_rules() {
        let text = r#"
table inet sheed {
  chain accounting_in {
    type filter hook prerouting priority 0; policy accept;
    meta mark 0x000f4240 counter packets 12 bytes 345 comment "sheed:1000000" # handle 7
  }
}
"#;
        let rules = parse_accounting_rules(text);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].mark, 1_000_000);
        assert_eq!(rules[0].handle, 7);
        assert_eq!(rules[0].packets, 12);
        assert_eq!(rules[0].bytes, 345);
    }

    #[test]
    fn accounting_snapshot_reads_both_directions() {
        let (runner, _) = AccountingRunner::with(vec![
            "table inet sheed {}".into(),
            "chain accounting_in {}".into(),
            "chain accounting_out {}".into(),
            "meta mark 0x1 counter packets 10 bytes 100 comment \"sheed:1\" # handle 1".into(),
            "meta mark 0x1 counter packets 20 bytes 200 comment \"sheed:1\" # handle 2".into(),
        ]);
        let mut accounting = KernelAccounting::with_runner(Box::new(runner));
        let counters = accounting.snapshot().unwrap();
        assert_eq!(counters.len(), 1);
        assert_eq!(counters[0].rx_bytes, 100);
        assert_eq!(counters[0].tx_bytes, 200);
        assert_eq!(counters[0].rx_packets, 10);
        assert_eq!(counters[0].tx_packets, 20);
    }

    struct AccountingRunner {
        calls: Arc<Mutex<Vec<CommandSpec>>>,
        outputs: VecDeque<String>,
    }

    impl AccountingRunner {
        fn with(outputs: Vec<String>) -> (Self, Arc<Mutex<Vec<CommandSpec>>>) {
            let calls = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    calls: calls.clone(),
                    outputs: outputs.into(),
                },
                calls,
            )
        }
    }

    impl CommandRunner for AccountingRunner {
        fn run(
            &mut self,
            spec: &CommandSpec,
        ) -> Result<crate::node::wireguard_apply::CommandOutput> {
            self.calls.lock().unwrap().push(spec.clone());
            Ok(crate::node::wireguard_apply::CommandOutput {
                success: true,
                stdout: self.outputs.pop_front().unwrap_or_default().into_bytes(),
                stderr: Vec::new(),
            })
        }
    }

    #[test]
    fn accounting_quotes_the_mark_comment() {
        let (runner, calls) = FakeRunner::with(vec![true]);
        let mut accounting = KernelAccounting::with_runner(Box::new(runner));
        accounting.apply(&BTreeSet::from([1_000_000])).unwrap();
        let all = calls.lock().unwrap().iter().map(args).collect::<Vec<_>>();
        assert!(
            all.iter()
                .any(|call| call.contains("comment \"sheed:1000000\"")),
            "{all:?}"
        );
    }

    #[test]
    fn proxy_marks_are_derived_in_a_reserved_range() {
        assert_eq!(proxy_mark(0), None);
        let mark = proxy_mark(1_000_000).unwrap();
        assert_eq!(mark, PROXY_MARK_BASE + 1_000_000);
        assert!(is_proxy_mark(mark));
        assert!(!is_proxy_mark(1_000_000));
        assert_eq!(proxy_mark(u32::MAX as u64), None);
    }

    #[test]
    fn initial_apply_installs_tables_rules_and_sources() {
        // First nft list fails, then base setup and following commands succeed.
        let (runner, calls) = FakeRunner::with(vec![false]);
        let mut router = KernelRouter::with_runner(Box::new(runner));
        let report = router.apply(&desired()).unwrap();
        let calls = calls.lock().unwrap();
        let all = calls.iter().map(args).collect::<Vec<_>>();
        assert!(
            all.iter()
                .any(|call| call == "ip route replace default via 10.0.0.1 dev wg0 table 1001")
        );
        assert!(
            all.iter()
                .any(|call| call == "ip rule add fwmark 1000000 lookup 1001")
        );
        assert!(
            all.iter()
                .any(|call| call == "ip rule add fwmark 2000000 lookup 1000")
        );
        assert!(!all.iter().any(|call| call.contains("fwmark 3000000")));
        assert!(all.iter().any(|call| call.contains("10.66.0.2 : 0xf4240")));
        assert!(
            all.iter()
                .any(|call| call == "ip route replace blackhole 0.0.0.0/0 table 1000")
        );
        assert_eq!(report.added_rules, 2);
        assert_eq!(report.added_sources, 1);
        assert_eq!(report.updated_outbounds, 1);
    }

    #[test]
    fn unchanged_policy_does_not_rewrite_anything() {
        let (runner, calls) = FakeRunner::with(vec![false]);
        let mut router = KernelRouter::with_runner(Box::new(runner));
        router.apply(&desired()).unwrap();
        let first = calls.lock().unwrap().len();
        let report = router.apply(&desired()).unwrap();
        assert_eq!(calls.lock().unwrap().len(), first);
        assert_eq!(report, ApplyReport::default());
    }

    #[test]
    fn changing_one_route_updates_only_that_mark() {
        let (runner, calls) = FakeRunner::with(vec![false]);
        let mut router = KernelRouter::with_runner(Box::new(runner));
        router.apply(&desired()).unwrap();
        calls.lock().unwrap().clear();
        let mut next = desired();
        next.routes[0].target = RouteTarget::Blackhole;
        let report = router.apply(&next).unwrap();
        let all = calls.lock().unwrap().iter().map(args).collect::<Vec<_>>();
        assert_eq!(report.added_rules, 1);
        assert_eq!(report.removed_rules, 1);
        assert!(all.contains(&"ip rule del fwmark 1000000 lookup 1001".to_owned()));
        assert!(all.contains(&"ip rule add fwmark 1000000 lookup 1000".to_owned()));
        assert!(all.contains(&"conntrack -D --mark 1000000".to_owned()));
        assert!(all.iter().all(|call| !call.contains("fwmark 2000000")));
    }

    #[test]
    fn changing_a_blackhole_route_back_to_direct_removes_its_rule() {
        let (runner, calls) = FakeRunner::with(vec![false]);
        let mut router = KernelRouter::with_runner(Box::new(runner));
        let mut blackholed = desired();
        blackholed.routes[0].target = RouteTarget::Blackhole;
        router.apply(&blackholed).unwrap();
        calls.lock().unwrap().clear();
        let report = router.apply(&desired()).unwrap();
        let all = calls.lock().unwrap().iter().map(args).collect::<Vec<_>>();
        assert_eq!(report.removed_rules, 1);
        assert_eq!(report.added_rules, 1);
        assert!(all.contains(&"ip rule del fwmark 1000000 lookup 1000".to_owned()));
        assert!(all.contains(&"ip rule add fwmark 1000000 lookup 1001".to_owned()));
        assert!(
            all.iter()
                .all(|call| call != "ip rule add fwmark 1000000 lookup 1000")
        );
        assert!(all.contains(&"conntrack -D --mark 1000000".to_owned()));
    }

    #[test]
    fn removing_a_source_removes_only_that_element() {
        let (runner, calls) = FakeRunner::with(vec![false]);
        let mut router = KernelRouter::with_runner(Box::new(runner));
        router.apply(&desired()).unwrap();
        calls.lock().unwrap().clear();
        let mut next = desired();
        next.sources.clear();
        let report = router.apply(&next).unwrap();
        let all = calls.lock().unwrap().iter().map(args).collect::<Vec<_>>();
        assert_eq!(report.removed_sources, 1);
        assert!(all.iter().any(|call| call.contains("delete element")));
        assert!(all.iter().all(|call| !call.contains("add element")));
    }

    #[test]
    fn failed_operation_rolls_back_earlier_operations() {
        let (runner, calls, responses) = FakeRunner::with_shared(vec![false]);
        let mut router = KernelRouter::with_runner(Box::new(runner));
        router.apply(&desired()).unwrap();
        calls.lock().unwrap().clear();
        // The rule deletion succeeds, then the replacement fails.
        responses.lock().unwrap().extend([true, false]);
        let mut next = desired();
        next.routes[0].target = RouteTarget::Blackhole;
        let error = router.apply(&next).unwrap_err();
        assert!(error.to_string().contains("rolled back"));
        let all = calls.lock().unwrap().iter().map(args).collect::<Vec<_>>();
        assert!(all.contains(&"ip rule del fwmark 1000000 lookup 1001".to_owned()));
        assert!(all.contains(&"ip rule add fwmark 1000000 lookup 1001".to_owned()));
        // The in-memory state still describes the last committed policy.
        assert_eq!(
            router.rules.get(&1_000_000),
            Some(&RouteTarget::Table(OUTBOUND_TABLE_BASE))
        );
    }

    #[test]
    fn sources_without_rules_are_rejected() {
        let mut desired = desired();
        desired.routes.clear();
        assert!(validate_desired(&desired).is_err());
    }

    #[test]
    fn routes_with_missing_outbound_tables_are_rejected() {
        let mut desired = desired();
        desired.outbounds.clear();
        assert!(validate_desired(&desired).is_err());
    }

    #[test]
    fn conflicting_marks_are_rejected_before_changes() {
        let (runner, calls) = FakeRunner::with(vec![true]);
        let mut router = KernelRouter::with_runner(Box::new(runner));
        let mut next = desired();
        next.routes.push(MarkRoute {
            fwmark: 1_000_000,
            target: RouteTarget::Blackhole,
        });
        let error = router.apply(&next).unwrap_err();
        assert!(error.to_string().contains("conflicting targets"));
        assert!(calls.lock().unwrap().is_empty());
    }

    #[test]
    fn reserved_tables_and_invalid_marks_are_rejected() {
        let (runner, _) = FakeRunner::with(vec![true]);
        let mut router = KernelRouter::with_runner(Box::new(runner));
        let mut next = desired();
        next.outbounds[0].table = BLACKHOLE_TABLE;
        assert!(router.apply(&next).is_err());
        assert!(validate_mark(0).is_err());
        assert!(validate_mark(u32::MAX as u64 + 1).is_err());
    }

    #[test]
    fn tunnel_forward_and_nat_rules_are_installed() {
        // Every managed table and chain is absent, so setup creates them.
        let calls = Arc::new(Mutex::new(Vec::new()));
        let runner = ListFailsRunner {
            calls: calls.clone(),
        };
        let mut router = KernelRouter::with_runner(Box::new(runner));
        let mut next = desired();
        next.tunnels = vec![TunnelDevice {
            device: "tun1024".into(),
            subnet: Some("10.8.0.0/24".into()),
        }];
        router.apply(&next).unwrap();
        let all = calls.lock().unwrap().iter().map(args).collect::<Vec<_>>();
        assert!(
            all.iter()
                .any(|call| call == "nft add chain ip filter sheed_forward"),
            "{all:?}"
        );
        assert!(
            all.iter()
                .any(|call| call == "nft insert rule ip filter FORWARD jump sheed_forward"),
            "{all:?}"
        );
        assert!(
            all.iter().any(|call| call
                == "nft add rule ip filter sheed_forward iifname tun1024 counter accept"),
            "{all:?}"
        );
        assert!(
            all.iter().any(|call| call == "nft add rule ip filter sheed_forward oifname tun1024 ct state established,related counter accept"),
            "{all:?}"
        );
        assert!(
            all.iter()
                .any(|call| call == "nft add rule ip sheed_tunnels postrouting oifname wg0 return"),
            "{all:?}"
        );
        assert!(
            all.iter().any(|call| call
                == "nft add rule ip sheed_tunnels postrouting ip saddr 10.8.0.0/24 oifname != tun1024 masquerade"),
            "{all:?}"
        );
    }

    #[test]
    fn unchanged_tunnels_do_not_rewrite_rules() {
        let (runner, calls) = FakeRunner::with(vec![false]);
        let mut router = KernelRouter::with_runner(Box::new(runner));
        let mut next = desired();
        next.tunnels = vec![TunnelDevice {
            device: "tun1024".into(),
            subnet: Some("10.8.0.0/24".into()),
        }];
        router.apply(&next).unwrap();
        calls.lock().unwrap().clear();
        router.apply(&next).unwrap();
        let all = calls.lock().unwrap().iter().map(args).collect::<Vec<_>>();
        assert!(
            all.iter()
                .all(|call| !call.contains("flush chain ip filter sheed_forward")),
            "{all:?}"
        );
        assert!(
            all.iter()
                .all(|call| !call.contains("flush chain ip sheed_tunnels postrouting")),
            "{all:?}"
        );
    }

    #[test]
    fn removing_a_tunnel_removes_its_rules() {
        let (runner, calls) = FakeRunner::with(vec![false]);
        let mut router = KernelRouter::with_runner(Box::new(runner));
        let mut next = desired();
        next.tunnels = vec![TunnelDevice {
            device: "tun1024".into(),
            subnet: Some("10.8.0.0/24".into()),
        }];
        router.apply(&next).unwrap();
        calls.lock().unwrap().clear();
        let mut empty = desired();
        empty.tunnels.clear();
        router.apply(&empty).unwrap();
        let all = calls.lock().unwrap().iter().map(args).collect::<Vec<_>>();
        assert!(
            all.iter()
                .any(|call| call == "nft flush chain ip filter sheed_forward"),
            "{all:?}"
        );
        assert!(
            all.iter()
                .any(|call| call == "nft flush chain ip sheed_tunnels postrouting"),
            "{all:?}"
        );
        assert!(
            all.iter()
                .all(|call| !call.contains("add rule ip filter sheed_forward")),
            "{all:?}"
        );
    }
}
