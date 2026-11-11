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

use crate::wireguard_apply::{CommandRunner, CommandSpec, SystemRunner};

/// Reserved table that drops every packet routed into it.
pub const BLACKHOLE_TABLE: u32 = 1000;
/// First table assigned to a kernel outbound.
pub const OUTBOUND_TABLE_BASE: u32 = 1001;

const NFT_TABLE: &str = "sheed";
const NFT_CHAIN: &str = "prerouting";
const NFT_MAP: &str = "source_marks";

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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelDesired {
    pub outbounds: Vec<OutboundLink>,
    pub routes: Vec<MarkRoute>,
    pub sources: Vec<SourceMark>,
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
        }
    }

    pub fn apply(&mut self, desired: &KernelDesired) -> Result<ApplyReport> {
        let desired_outbounds = self.desired_outbounds(desired)?;
        let desired_rules = desired_rules(desired)?;
        let desired_sources = desired_sources(desired)?;
        self.ensure_base()?;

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
        fn run(&mut self, spec: &CommandSpec) -> Result<crate::wireguard_apply::CommandOutput> {
            self.calls.lock().unwrap().push(spec.clone());
            Ok(crate::wireguard_apply::CommandOutput {
                success: self.responses.lock().unwrap().pop_front().unwrap_or(true),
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
        }
    }

    fn args(call: &CommandSpec) -> String {
        format!("{} {}", call.program, call.args.join(" "))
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
}
