//! Per-mark traffic shaping.
//!
//! Shaping is attached to the outbound interface and selected by fwmark, so it
//! stays consistent with the kernel routing and blackhole model. Only changed
//! marks are touched.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};

use crate::node::wireguard_apply::{CommandRunner, CommandSpec, SystemRunner};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapeSpec {
    pub fwmark: u64,
    pub interface: String,
    /// Bits per second. Zero installs a hard-drop filter.
    pub rate_bps: u64,
    /// Burst in bytes.
    pub burst_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShapeReport {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
}

/// Police action counters for one shaped mark.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShapeStats {
    pub fwmark: u64,
    pub sent_bytes: u64,
    pub sent_packets: u64,
    pub drops: u64,
    pub overlimits: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AppliedShape {
    interface: String,
    pref: u16,
    rate_bps: u64,
    burst_bytes: u64,
}

pub struct KernelShaper {
    runner: Box<dyn CommandRunner>,
    applied: BTreeMap<u64, AppliedShape>,
    interfaces: BTreeSet<String>,
}

impl KernelShaper {
    pub fn new() -> Self {
        Self::with_runner(Box::new(SystemRunner))
    }

    pub fn with_runner(runner: Box<dyn CommandRunner>) -> Self {
        Self {
            runner,
            applied: BTreeMap::new(),
            interfaces: BTreeSet::new(),
        }
    }

    pub fn apply(&mut self, specs: &[ShapeSpec]) -> Result<ShapeReport> {
        let mut desired: BTreeMap<u64, &ShapeSpec> = BTreeMap::new();
        let mut used_prefs: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
        for spec in specs {
            if spec.interface.trim().is_empty() {
                bail!("shape mark {} has no interface", spec.fwmark);
            }
            if desired.insert(spec.fwmark, spec).is_some() {
                bail!("duplicate shape mark {}", spec.fwmark);
            }
        }

        let mut report = ShapeReport::default();
        for (mark, spec) in &desired {
            self.ensure_clsact(&spec.interface)?;
            if let Some(current) = self.applied.get(mark) {
                used_prefs
                    .entry(current.interface.clone())
                    .or_default()
                    .insert(current.pref);
            }
        }

        for (mark, spec) in &desired {
            let existing = self.applied.get(mark).cloned();
            if let Some(current) = &existing
                && current.interface != spec.interface
            {
                self.delete_filter(&current.interface, current.pref)?;
                self.applied.remove(mark);
            }
            let pref = self
                .applied
                .get(mark)
                .map(|current| current.pref)
                .or_else(|| {
                    let used = used_prefs.entry(spec.interface.clone()).or_default();
                    (1..=60_000u16).find(|candidate| used.insert(*candidate))
                })
                .with_context(|| format!("no free tc preference for mark {mark}"))?;
            let current = self.applied.get(mark);
            if current.is_some_and(|current| {
                current.interface == spec.interface
                    && current.rate_bps == spec.rate_bps
                    && current.burst_bytes == spec.burst_bytes
            }) {
                continue;
            }
            self.add_filter(*mark, spec, pref)?;
            self.applied.insert(
                *mark,
                AppliedShape {
                    interface: spec.interface.clone(),
                    pref,
                    rate_bps: spec.rate_bps,
                    burst_bytes: spec.burst_bytes,
                },
            );
            if existing.is_some() {
                report.updated += 1;
            } else {
                report.added += 1;
            }
        }

        let stale: Vec<u64> = self
            .applied
            .keys()
            .filter(|mark| !desired.contains_key(mark))
            .copied()
            .collect();
        for mark in stale {
            if let Some(current) = self.applied.remove(&mark) {
                self.delete_filter(&current.interface, current.pref)?;
                report.removed += 1;
            }
        }
        Ok(report)
    }

    /// Read police counters for every shaped mark.
    ///
    /// Counters are cumulative since the filter was installed, matching the
    /// kernel accounting model.
    pub fn stats(&mut self) -> Result<Vec<ShapeStats>> {
        let interfaces: BTreeSet<String> = self
            .applied
            .values()
            .map(|applied| applied.interface.clone())
            .collect();
        let mut stats = Vec::new();
        for interface in interfaces {
            let output = self.runner.run(&CommandSpec::new(
                "tc",
                ["-s", "filter", "show", "dev", &interface, "egress"],
            ))?;
            if !output.success {
                bail!("tc filter show dev {interface} failed: {}", output.detail());
            }
            stats.extend(parse_tc_stats(&String::from_utf8_lossy(&output.stdout)));
        }
        stats.sort_by_key(|stats| stats.fwmark);
        Ok(stats)
    }

    fn ensure_clsact(&mut self, interface: &str) -> Result<()> {
        if self.interfaces.contains(interface) {
            return Ok(());
        }
        let output = self
            .runner
            .run(&CommandSpec::new("tc", ["qdisc", "show", "dev", interface]))?;
        if !output.success {
            bail!("tc qdisc show dev {interface} failed: {}", output.detail());
        }
        if !String::from_utf8_lossy(&output.stdout).contains("clsact") {
            self.run(CommandSpec::new(
                "tc",
                ["qdisc", "add", "dev", interface, "clsact"],
            ))?;
        }
        self.interfaces.insert(interface.to_owned());
        Ok(())
    }

    fn add_filter(&mut self, mark: u64, spec: &ShapeSpec, pref: u16) -> Result<()> {
        let mut args = vec![
            "filter".to_owned(),
            "replace".to_owned(),
            "dev".to_owned(),
            spec.interface.clone(),
            "egress".to_owned(),
            "pref".to_owned(),
            pref.to_string(),
            "protocol".to_owned(),
            "all".to_owned(),
            "handle".to_owned(),
            mark.to_string(),
            "fw".to_owned(),
            "action".to_owned(),
        ];
        if spec.rate_bps == 0 {
            // Zero is a hard stop, not "unshaped". A missing police action
            // here would let an exhausted quota run at line rate.
            args.push("drop".to_owned());
        } else {
            args.extend([
                "police".to_owned(),
                "rate".to_owned(),
                format!("{}bit", spec.rate_bps),
                "burst".to_owned(),
                spec.burst_bytes.to_string(),
                "drop".to_owned(),
            ]);
        }
        self.run(CommandSpec::new("tc", args))
    }

    fn delete_filter(&mut self, interface: &str, pref: u16) -> Result<()> {
        self.run(CommandSpec::new(
            "tc",
            [
                "filter",
                "del",
                "dev",
                interface,
                "egress",
                "pref",
                &pref.to_string(),
                "protocol",
                "all",
            ],
        ))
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

impl Default for KernelShaper {
    fn default() -> Self {
        Self::new()
    }
}

fn parse_tc_stats(output: &str) -> Vec<ShapeStats> {
    fn push(
        stats: &mut Vec<ShapeStats>,
        mark: Option<u64>,
        have_action: bool,
        sent_bytes: u64,
        sent_packets: u64,
        drops: u64,
        overlimits: u64,
    ) {
        if have_action && let Some(fwmark) = mark {
            stats.push(ShapeStats {
                fwmark,
                sent_bytes,
                sent_packets,
                drops,
                overlimits,
            });
        }
    }

    let mut stats = Vec::new();
    let mut mark: Option<u64> = None;
    let mut sent_bytes = 0u64;
    let mut sent_packets = 0u64;
    let mut drops = 0u64;
    let mut overlimits = 0u64;
    let mut have_action = false;
    let mut fw_filter = false;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("filter ") {
            push(
                &mut stats,
                mark,
                have_action,
                sent_bytes,
                sent_packets,
                drops,
                overlimits,
            );
            mark = None;
            sent_bytes = 0;
            sent_packets = 0;
            drops = 0;
            overlimits = 0;
            have_action = false;
            fw_filter = trimmed.split_whitespace().any(|token| token == "fw");
            if fw_filter {
                mark = parse_tc_handle(trimmed);
            }
            continue;
        }
        if fw_filter
            && mark.is_none()
            && let Some(value) = parse_tc_handle(trimmed)
        {
            mark = Some(value);
        }
        if let Some(value) = trimmed.strip_prefix("fwmark ") {
            push(
                &mut stats,
                mark,
                have_action,
                sent_bytes,
                sent_packets,
                drops,
                overlimits,
            );
            if let Some(parsed) =
                parse_hex_or_decimal(value.split_whitespace().next().unwrap_or(""))
            {
                mark = Some(parsed);
            }
            sent_bytes = 0;
            sent_packets = 0;
            drops = 0;
            overlimits = 0;
            have_action = false;
            continue;
        }
        if trimmed.starts_with("action") && trimmed.contains("police ") {
            have_action = true;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Sent ") {
            let mut parts = rest.split_whitespace();
            sent_bytes = parts
                .next()
                .and_then(|value| value.parse().ok())
                .unwrap_or(0);
            let _ = parts.next();
            sent_packets = parts
                .next()
                .and_then(|value| value.parse().ok())
                .unwrap_or(0);
            if let Some(dropped) = rest
                .split("dropped ")
                .nth(1)
                .and_then(|value| value.split(',').next())
                .and_then(|value| value.trim().parse::<u64>().ok())
            {
                drops = dropped;
            }
            if let Some(value) = rest
                .split("overlimits ")
                .nth(1)
                .and_then(|value| value.split_whitespace().next())
                .and_then(|value| value.parse::<u64>().ok())
            {
                overlimits = value;
            }
        }
    }
    push(
        &mut stats,
        mark,
        have_action,
        sent_bytes,
        sent_packets,
        drops,
        overlimits,
    );
    stats
}

fn parse_tc_handle(line: &str) -> Option<u64> {
    let mut tokens = line.split_whitespace();
    while let Some(token) = tokens.next() {
        if token == "handle" {
            return tokens.next().and_then(parse_hex_or_decimal);
        }
    }
    None
}

fn parse_hex_or_decimal(value: &str) -> Option<u64> {
    let value = value.trim();
    match value.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => value.parse().ok(),
    }
}

#[cfg(test)]
mod tests;
