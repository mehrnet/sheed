use super::*;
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

fn ok(stdout: &[u8]) -> CommandOutput {
    CommandOutput {
        success: true,
        stdout: stdout.to_vec(),
        stderr: Vec::new(),
    }
}

fn fail(stderr: &[u8]) -> CommandOutput {
    CommandOutput {
        success: false,
        stdout: Vec::new(),
        stderr: stderr.to_vec(),
    }
}

#[test]
fn missing_interface_is_brought_up() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("sheed0.conf");
    fs::write(&config, "config").unwrap();
    let (runner, calls) = FakeRunner::with(vec![fail(b"not found"), ok(b"")]);
    let mut applier = WireGuardApplier::with_runner(&config, Box::new(runner)).unwrap();
    assert_eq!(applier.apply(&config).unwrap(), ApplyOutcome::BroughtUp);
    let calls = calls.lock().unwrap();
    assert_eq!(
        calls[0],
        CommandSpec::new("ip", ["link", "show", "dev", "sheed0"])
    );
    assert_eq!(
        calls[1],
        CommandSpec::new("wg-quick", ["up", config.to_str().unwrap()])
    );
}

#[test]
fn peer_transfer_parses_dump() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("sheed0.conf");
    fs::write(&config, "config").unwrap();
    let dump = b"priv\tpub\t51820\toff\n\
peer1\t(none)\t1.2.3.4:51820\t10.66.0.2/32\t0\t100\t200\t25\n\
peer2\t(none)\t5.6.7.8:51820\t10.66.0.3/32\t0\t300\t400\toff\n";
    let (runner, calls) = FakeRunner::with(vec![ok(dump)]);
    let mut applier = WireGuardApplier::with_runner(&config, Box::new(runner)).unwrap();
    let transfer = applier.peer_transfer().unwrap();
    assert_eq!(transfer["peer1"], (100, 200));
    assert_eq!(transfer["peer2"], (300, 400));
    assert_eq!(
        calls.lock().unwrap()[0],
        CommandSpec::new("wg", ["show", "sheed0", "dump"])
    );
}

#[test]
fn existing_interface_is_synced_without_teardown() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("sheed0.conf");
    fs::write(&config, "config").unwrap();
    let (runner, calls) = FakeRunner::with(vec![ok(b""), ok(b"[Peer]\nPublicKey = x\n"), ok(b"")]);
    let mut applier = WireGuardApplier::with_runner(&config, Box::new(runner)).unwrap();
    assert_eq!(applier.apply(&config).unwrap(), ApplyOutcome::Synced);
    let calls = calls.lock().unwrap();
    assert_eq!(
        calls[0],
        CommandSpec::new("ip", ["link", "show", "dev", "sheed0"])
    );
    assert_eq!(
        calls[1],
        CommandSpec::new("wg-quick", ["strip", config.to_str().unwrap()])
    );
    assert_eq!(calls[2].program, "wg");
    assert_eq!(calls[2].args[0], "syncconf");
    assert_eq!(calls[2].args[1], "sheed0");
}

const OLD_CONFIG: &str = "# generated\n[Interface]\nPrivateKey = key\nAddress = 10.66.0.1/24\n\n[Peer]\nPublicKey = peer-a\nAllowedIPs = 10.66.0.2/32\n\n[Peer]\nPublicKey = peer-b\nAllowedIPs = 10.66.0.3/32\n";
const NEW_CONFIG: &str = "# generated\n[Interface]\nPrivateKey = key\nAddress = 10.66.0.1/24\n\n[Peer]\nPublicKey = peer-a\nAllowedIPs = 10.66.0.2/32\n\n[Peer]\nPublicKey = peer-c\nAllowedIPs = 10.66.0.4/32\n";

#[test]
fn amneziawg_uses_awg_tools() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("awg0.conf");
    fs::write(&config, OLD_CONFIG).unwrap();
    let (runner, calls) = FakeRunner::with(vec![fail(b"not found"), ok(b"")]);
    let mut applier = WireGuardApplier::with_runner_and_tools(
        &config,
        WireGuardTools::AmneziaWg,
        Box::new(runner),
    )
    .unwrap();
    assert_eq!(applier.apply(&config).unwrap(), ApplyOutcome::BroughtUp);
    let calls = calls.lock().unwrap();
    assert_eq!(calls[1].program, "awg-quick");
    assert_eq!(calls[1].args[0], "up");
}

#[test]
fn amneziawg_existing_interface_uses_setconf() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("awg0.conf");
    fs::write(&config, OLD_CONFIG).unwrap();
    let (runner, calls) = FakeRunner::with(vec![ok(b""), ok(b"[Peer]\nPublicKey = x\n"), ok(b"")]);
    let mut applier = WireGuardApplier::with_runner_and_tools(
        &config,
        WireGuardTools::AmneziaWg,
        Box::new(runner),
    )
    .unwrap();
    assert_eq!(applier.apply(&config).unwrap(), ApplyOutcome::Synced);
    let calls = calls.lock().unwrap();
    assert_eq!(calls[1].program, "awg-quick");
    assert_eq!(calls[1].args[0], "strip");
    assert_eq!(calls[2].program, "awg");
    assert_eq!(calls[2].args[0], "setconf");
    assert_eq!(calls[2].args[1], "awg0");
}

#[test]
fn amneziawg_peer_removal_uses_awg() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("awg0.conf");
    fs::write(&config, NEW_CONFIG).unwrap();
    let (runner, calls) = FakeRunner::with(vec![ok(b""), ok(b""), ok(b"")]);
    let mut applier = WireGuardApplier::with_runner_and_tools(
        &config,
        WireGuardTools::AmneziaWg,
        Box::new(runner),
    )
    .unwrap();
    assert_eq!(
        applier.sync(&config, Some(OLD_CONFIG), NEW_CONFIG).unwrap(),
        ApplyOutcome::PeersSynced
    );
    let calls = calls.lock().unwrap();
    assert_eq!(calls[1].program, "awg");
    assert_eq!(calls[1].args, ["set", "awg0", "peer", "peer-b", "remove"]);
    assert_eq!(calls[2].program, "awg");
}

#[test]
fn peer_changes_use_incremental_wg_set() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("sheed0.conf");
    fs::write(&config, NEW_CONFIG).unwrap();
    let (runner, calls) = FakeRunner::with(vec![ok(b"")]);
    let mut applier = WireGuardApplier::with_runner(&config, Box::new(runner)).unwrap();
    let outcome = applier.sync(&config, Some(OLD_CONFIG), NEW_CONFIG).unwrap();
    assert_eq!(outcome, ApplyOutcome::PeersSynced);
    let calls = calls.lock().unwrap();
    assert_eq!(
        calls[0],
        CommandSpec::new("ip", ["link", "show", "dev", "sheed0"])
    );
    assert_eq!(
        calls[1],
        CommandSpec::new("wg", ["set", "sheed0", "peer", "peer-b", "remove"])
    );
    assert_eq!(
        calls[2],
        CommandSpec::new(
            "wg",
            [
                "set",
                "sheed0",
                "peer",
                "peer-c",
                "allowed-ips",
                "10.66.0.4/32"
            ]
        )
    );
    assert!(
        calls
            .iter()
            .all(|call| call.args.first().map(String::as_str) != Some("syncconf"))
    );
}

#[test]
fn interface_changes_fall_back_to_full_sync() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("sheed0.conf");
    fs::write(&config, NEW_CONFIG).unwrap();
    let changed = NEW_CONFIG.replace("10.66.0.1/24", "10.66.1.1/24");
    let (runner, calls) = FakeRunner::with(vec![ok(b""), ok(b"[Peer]\n")]);
    let mut applier = WireGuardApplier::with_runner(&config, Box::new(runner)).unwrap();
    let outcome = applier.sync(&config, Some(OLD_CONFIG), &changed).unwrap();
    assert_eq!(outcome, ApplyOutcome::Synced);
    let calls = calls.lock().unwrap();
    assert_eq!(calls[1].program, "wg-quick");
    assert_eq!(calls[1].args[0], "strip");
    assert_eq!(calls[2].args[0], "syncconf");
}

#[test]
fn unchanged_peers_produce_no_writes() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("sheed0.conf");
    fs::write(&config, OLD_CONFIG).unwrap();
    let (runner, calls) = FakeRunner::with(vec![ok(b"")]);
    let mut applier = WireGuardApplier::with_runner(&config, Box::new(runner)).unwrap();
    let outcome = applier.sync(&config, Some(OLD_CONFIG), OLD_CONFIG).unwrap();
    assert_eq!(outcome, ApplyOutcome::Unchanged);
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn teardown_skips_missing_interfaces_and_downs_existing_ones() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("sheed0.conf");
    fs::write(&config, "config").unwrap();

    let (runner, calls) = FakeRunner::with(vec![fail(b"not found")]);
    let mut applier = WireGuardApplier::with_runner(&config, Box::new(runner)).unwrap();
    applier.down(&config).unwrap();
    assert_eq!(calls.lock().unwrap().len(), 1);

    let (runner, calls) = FakeRunner::with(vec![ok(b""), ok(b"")]);
    let mut applier = WireGuardApplier::with_runner(&config, Box::new(runner)).unwrap();
    applier.down(&config).unwrap();
    let calls = calls.lock().unwrap();
    assert_eq!(
        calls[1],
        CommandSpec::new("wg-quick", ["down", config.to_str().unwrap()])
    );
}

#[test]
fn failed_privileged_update_reports_the_command_error() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("sheed0.conf");
    fs::write(&config, "config").unwrap();
    let (runner, _calls) =
        FakeRunner::with(vec![fail(b"not found"), fail(b"operation not permitted")]);
    let mut applier = WireGuardApplier::with_runner(&config, Box::new(runner)).unwrap();
    let error = applier.apply(&config).unwrap_err();
    assert!(error.to_string().contains("operation not permitted"));
}

#[test]
fn counts_peers_with_recent_handshakes() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("sheed0.conf");
    fs::write(&config, "config").unwrap();
    let (runner, calls) = FakeRunner::with(vec![ok(b"abc 1000\ndef 500\nghi 0\n")]);
    let mut applier = WireGuardApplier::with_runner(&config, Box::new(runner)).unwrap();
    assert_eq!(applier.active_peers(1_000, 180).unwrap(), 1);
    assert_eq!(
        calls.lock().unwrap()[0].args,
        vec!["show", "sheed0", "latest-handshakes"]
    );
}

#[test]
fn invalid_interface_names_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["has space.conf", "this-name-is-way-too-long.conf", "sheed0"] {
        let path = dir.path().join(name);
        assert!(WireGuardApplier::for_config(&path).is_err(), "{name}");
    }
}

#[test]
fn parses_interface_mtu() {
    assert_eq!(interface_mtu("[Interface]\nMTU = 1280\n"), Some(1280));
    assert_eq!(interface_mtu("[Interface]\nMTU=1420\n"), Some(1420));
    assert_eq!(interface_mtu("[Interface]\nAddress = 10.0.0.1/24\n"), None);
}
