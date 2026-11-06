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
            "--id",
            "7",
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
    assert_eq!(config["id"], "7");
    assert_eq!(config["panel"], "tls://panel.example:54331");
    assert_eq!(config["root"], root.to_str().unwrap());
}

#[test]
fn init_refuses_to_rewrite_identity_without_force() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().join("node-2");
    sheed_node()
        .args(["-C", root.to_str().unwrap(), "init", "--id", "2"])
        .assert()
        .success();

    sheed_node()
        .args(["-C", root.to_str().unwrap(), "init", "--id", "3"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
}

#[test]
fn run_fails_clearly_when_certificates_are_missing() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().join("node-3");
    sheed_node()
        .args(["-C", root.to_str().unwrap(), "init", "--id", "3"])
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
        .args(["-C", root.to_str().unwrap(), "init", "--id", "4"])
        .assert()
        .success();

    sheed_node()
        .args(["-C", root.to_str().unwrap(), "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("state: not running"));
}
