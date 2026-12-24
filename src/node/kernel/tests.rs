use super::accounting::parse_accounting_rules;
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
    fn run(&mut self, spec: &CommandSpec) -> Result<crate::node::wireguard_apply::CommandOutput> {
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
    fn run(&mut self, spec: &CommandSpec) -> Result<crate::node::wireguard_apply::CommandOutput> {
        self.calls.lock().unwrap().push(spec.clone());
        let listed = spec.program == "nft" && spec.args.first().map(String::as_str) == Some("list");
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
    fn run(&mut self, spec: &CommandSpec) -> Result<crate::node::wireguard_apply::CommandOutput> {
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
        all.iter()
            .any(|call| call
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
