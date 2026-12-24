use super::*;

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
pub(super) struct AccountingRule {
    pub(super) mark: u64,
    pub(super) handle: u64,
    pub(super) packets: u64,
    pub(super) bytes: u64,
}

pub(super) fn parse_accounting_rules(output: &str) -> Vec<AccountingRule> {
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
