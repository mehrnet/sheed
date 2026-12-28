//! Node-directory CLI tests.

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

fn sheed_node() -> Command {
    Command::cargo_bin("sheed-node").unwrap()
}

#[test]
fn init_and_config_are_node_scoped() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().join("node-1");

    sheed_node()
        .args([
            "-C",
            root.to_str().unwrap(),
            "init",
            "--name",
            "node-1",
            "--control",
            "tls://panel.example:54331",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("initialized"))
        .stdout(predicate::str::contains("generated node token"))
        .stdout(predicate::str::contains("sheed-node"));

    assert!(root.join("sheed-node.toml").is_file());
    assert!(root.join("secrets/node.token").is_file());
    assert!(root.join("state").is_dir());

    let output = sheed_node()
        .args(["-C", root.to_str().unwrap(), "config", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let config: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(config["name"], "node-1");
    assert_eq!(config["id"].as_str().unwrap().len(), 26);
    assert_eq!(config["panel"], "tls://panel.example:54331");
    assert_eq!(config["root"], root.to_str().unwrap());
}

#[test]
fn init_refuses_to_rewrite_identity_without_force() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().join("node-2");
    sheed_node()
        .args(["-C", root.to_str().unwrap(), "init", "--name", "two"])
        .assert()
        .success();

    sheed_node()
        .args(["-C", root.to_str().unwrap(), "init", "--name", "three"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
}

#[test]
fn run_fails_clearly_when_certificates_are_missing() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().join("node-3");
    sheed_node()
        .args(["-C", root.to_str().unwrap(), "init"])
        .assert()
        .success();

    sheed_node()
        .args(["-C", root.to_str().unwrap(), "run"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("CA certificate"));
}

#[test]
fn status_reports_not_running() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().join("node-4");
    sheed_node()
        .args(["-C", root.to_str().unwrap(), "init"])
        .assert()
        .success();

    sheed_node()
        .args(["-C", root.to_str().unwrap(), "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("state: not running"));
}

#[test]
fn check_reports_missing_certificates_as_errors() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().join("node-5");
    sheed_node()
        .args(["-C", root.to_str().unwrap(), "init"])
        .assert()
        .success();

    let output = sheed_node()
        .args(["-C", root.to_str().unwrap(), "check", "--json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert!(report["errors"].as_array().unwrap().iter().any(|error| {
        error
            .as_str()
            .unwrap_or_default()
            .contains("CA certificate")
    }));
}

#[test]
fn check_rejects_stale_unknown_config_fields() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().join("node-6");
    sheed_node()
        .args(["-C", root.to_str().unwrap(), "init"])
        .assert()
        .success();

    let config_path = root.join("sheed-node.toml");
    let mut config = std::fs::read_to_string(&config_path).unwrap();
    config.push_str("halfmt_config = \"state/halfmt.toml\"\n");
    std::fs::write(&config_path, config).unwrap();

    sheed_node()
        .args(["-C", root.to_str().unwrap(), "check"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown field `halfmt_config`"));
}

#[test]
fn update_subcommand_exposes_check_and_mirror_options() {
    sheed_node()
        .args(["update", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--check"))
        .stdout(predicate::str::contains("--mirror"))
        .stdout(predicate::str::contains("--version"));
}

#[test]
fn openvpn_auth_subcommand_accepts_and_rejects_credentials() {
    use sha2::{Digest, Sha256};

    let workspace = TempDir::new().unwrap();
    let digest = Sha256::digest(b"secret")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let database = workspace.path().join("auth.json");
    std::fs::write(
        &database,
        format!("{{\"users\":{{\"alice\":{{\"sha256\":\"{digest}\"}}}}}}"),
    )
    .unwrap();
    let good = workspace.path().join("good");
    std::fs::write(&good, "alice\nsecret\n").unwrap();
    let bad = workspace.path().join("bad");
    std::fs::write(&bad, "alice\nwrong\n").unwrap();

    sheed_node()
        .args(["openvpn-auth", good.to_str().unwrap()])
        .env("SHEED_OPENVPN_AUTH", &database)
        .assert()
        .success();

    sheed_node()
        .args(["openvpn-auth", bad.to_str().unwrap()])
        .env("SHEED_OPENVPN_AUTH", &database)
        .assert()
        .code(1);
}
