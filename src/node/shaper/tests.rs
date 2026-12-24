use super::*;
use crate::node::wireguard_apply::CommandOutput;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

struct FakeRunner {
    calls: Arc<Mutex<Vec<CommandSpec>>>,
    responses: VecDeque<CommandOutput>,
}

impl FakeRunner {
    fn with(responses: Vec<CommandOutput>) -> (Self, Arc<Mutex<Vec<CommandSpec>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                calls: calls.clone(),
                responses: responses.into(),
            },
            calls,
        )
    }
}

impl CommandRunner for FakeRunner {
    fn run(&mut self, spec: &CommandSpec) -> Result<CommandOutput> {
        self.calls.lock().unwrap().push(spec.clone());
        Ok(self.responses.pop_front().unwrap_or(CommandOutput {
            success: true,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }))
    }
}

fn ok(stdout: &str) -> CommandOutput {
    CommandOutput {
        success: true,
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    }
}

fn spec(mark: u64, rate_bps: u64) -> ShapeSpec {
    ShapeSpec {
        fwmark: mark,
        interface: "wg0".into(),
        rate_bps,
        burst_bytes: 32_000,
    }
}

#[test]
fn creates_clsact_and_police_filter() {
    let (runner, calls) = FakeRunner::with(vec![ok("qdisc noqueue 0: root")]);
    let mut shaper = KernelShaper::with_runner(Box::new(runner));
    let report = shaper.apply(&[spec(1_000_000, 10_000_000)]).unwrap();
    assert_eq!(report.added, 1);
    let calls = calls.lock().unwrap();
    assert_eq!(calls[0].program, "tc");
    assert_eq!(calls[1].args, vec!["qdisc", "add", "dev", "wg0", "clsact"]);
    assert_eq!(calls[2].args[0..4], ["filter", "replace", "dev", "wg0"]);
    assert!(calls[2].args.contains(&"handle".to_owned()));
    assert!(calls[2].args.contains(&"1000000".to_owned()));
    assert!(calls[2].args.contains(&"fw".to_owned()));
    assert!(!calls[2].args.contains(&"flower".to_owned()));
    assert!(calls[2].args.contains(&"police".to_owned()));
    assert!(calls[2].args.contains(&"10000000bit".to_owned()));
}

#[test]
fn unchanged_spec_is_not_rewritten() {
    let (runner, calls) = FakeRunner::with(vec![ok("qdisc clsact 0: root")]);
    let mut shaper = KernelShaper::with_runner(Box::new(runner));
    shaper.apply(&[spec(1_000_000, 10_000_000)]).unwrap();
    let count = calls.lock().unwrap().len();
    shaper.apply(&[spec(1_000_000, 10_000_000)]).unwrap();
    assert_eq!(calls.lock().unwrap().len(), count);
}

#[test]
fn rate_change_replaces_only_that_filter() {
    let (runner, calls) = FakeRunner::with(vec![ok("qdisc clsact 0: root")]);
    let mut shaper = KernelShaper::with_runner(Box::new(runner));
    shaper.apply(&[spec(1_000_000, 10_000_000)]).unwrap();
    calls.lock().unwrap().clear();
    let report = shaper.apply(&[spec(1_000_000, 20_000_000)]).unwrap();
    assert_eq!(report.updated, 1);
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].args.contains(&"20000000bit".to_owned()));
}

#[test]
fn zero_rate_installs_a_drop_filter() {
    let (runner, calls) = FakeRunner::with(vec![ok("qdisc clsact 0: root")]);
    let mut shaper = KernelShaper::with_runner(Box::new(runner));
    let report = shaper.apply(&[spec(1_000_000, 0)]).unwrap();
    assert_eq!(report.added, 1);
    let calls = calls.lock().unwrap();
    let filter = &calls.last().unwrap().args;
    assert!(filter.contains(&"action".to_owned()));
    assert!(filter.contains(&"drop".to_owned()));
    assert!(!filter.contains(&"police".to_owned()));
}

#[test]
fn removing_a_mark_deletes_its_filter() {
    let (runner, calls) = FakeRunner::with(vec![ok("qdisc clsact 0: root")]);
    let mut shaper = KernelShaper::with_runner(Box::new(runner));
    shaper.apply(&[spec(1_000_000, 10_000_000)]).unwrap();
    calls.lock().unwrap().clear();
    let report = shaper.apply(&[]).unwrap();
    assert_eq!(report.removed, 1);
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].args[0..3], ["filter", "del", "dev"]);
}

#[test]
fn duplicate_marks_are_rejected() {
    let (runner, _) = FakeRunner::with(vec![]);
    let mut shaper = KernelShaper::with_runner(Box::new(runner));
    assert!(shaper.apply(&[spec(1, 1), spec(1, 2)]).is_err());
}

#[test]
fn parses_police_counters() {
    let text = r#"
filter protocol all pref 49152 flower chain 0
filter protocol all pref 49152 flower chain 0 handle 0x1
  eth_type ipv4
  fwmark 0x1
  not_in_hw
	action order 1:  police 0x1 rate 10000Kbit burst 32Kb mtu 64Kb action drop/pipe overhead 0b
	ref 1 bind 1 installed 10 sec used 0 sec firstused 10 sec
 	Action statistics:
	Sent 1234 bytes 12 pkt (dropped 3, overlimits 5 requeues 0)
	backlog 0b 0p requeues 0
filter protocol all pref 49153 flower chain 0 handle 0x2
  fwmark 0x10
  not_in_hw
	action order 1:  police 0x2 rate 20000Kbit burst 64Kb mtu 64Kb action drop/pipe overhead 0b
 	Action statistics:
	Sent 5000 bytes 40 pkt (dropped 1, overlimits 2 requeues 0)
"#;
    let stats = parse_tc_stats(text);
    assert_eq!(stats.len(), 2);
    assert_eq!(stats[0].fwmark, 1);
    assert_eq!(stats[0].sent_bytes, 1234);
    assert_eq!(stats[0].sent_packets, 12);
    assert_eq!(stats[0].drops, 3);
    assert_eq!(stats[0].overlimits, 5);
    assert_eq!(stats[1].fwmark, 16);
    assert_eq!(stats[1].drops, 1);
    assert_eq!(stats[1].overlimits, 2);
}

#[test]
fn parses_fw_classifier_police_counters() {
    let text = r#"
filter protocol all pref 2 fw chain 0
filter protocol all pref 2 fw chain 0 handle 0x1

	action order 1:  police 0x1 rate 1Mbit burst 32Kb mtu 2Kb action drop overhead 0b
	ref 1 bind 1
	Sent 1234 bytes 12 pkt (dropped 3, overlimits 5 requeues 0)
	backlog 0b 0p requeues 0
filter protocol all pref 3 fw chain 0
filter protocol all pref 3 fw chain 0 handle 0x10

	action order 1:  police 0x2 rate 2Mbit burst 32Kb mtu 2Kb action drop overhead 0b
	ref 1 bind 1
	Sent 5000 bytes 40 pkt (dropped 1, overlimits 2 requeues 0)
"#;
    let stats = parse_tc_stats(text);
    assert_eq!(stats.len(), 2);
    assert_eq!(stats[0].fwmark, 1);
    assert_eq!(stats[0].sent_bytes, 1234);
    assert_eq!(stats[0].sent_packets, 12);
    assert_eq!(stats[0].drops, 3);
    assert_eq!(stats[0].overlimits, 5);
    assert_eq!(stats[1].fwmark, 16);
    assert_eq!(stats[1].drops, 1);
}

#[test]
fn stats_reads_each_shaped_interface() {
    let (runner, calls) = FakeRunner::with(vec![
        ok("qdisc clsact 0: root"),
        ok(""),
        ok(
            "fwmark 0x1\n\taction order 1: police 0x1\n\tSent 10 bytes 1 pkt (dropped 2, overlimits 3 requeues 0)",
        ),
    ]);
    let mut shaper = KernelShaper::with_runner(Box::new(runner));
    shaper.apply(&[spec(1, 10_000_000)]).unwrap();
    calls.lock().unwrap().clear();
    let stats = shaper.stats().unwrap();
    assert_eq!(stats[0].drops, 2);
    assert_eq!(stats[0].overlimits, 3);
    let calls = calls.lock().unwrap();
    assert_eq!(
        calls[0].args,
        vec!["-s", "filter", "show", "dev", "wg0", "egress"]
    );
}
