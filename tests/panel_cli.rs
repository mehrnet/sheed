//! Instance-directory CLI tests.

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

fn sheed() -> Command {
    Command::cargo_bin("sheed-panel").unwrap()
}

#[test]
fn init_and_config_are_directory_scoped() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().join("one");
    let database_url = "postgres://sheed@127.0.0.1:5432/one";

    sheed()
        .args([
            "-C",
            root.to_str().unwrap(),
            "init",
            "--name",
            "one",
            "--database-url",
            database_url,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("initialized"))
        .stdout(predicate::str::contains("sheed-panel -C"))
        .stdout(predicate::str::contains(" setup --username root"));

    assert!(root.join("sheed.toml").is_file());
    assert!(root.join("secrets/master.key").is_file());
    assert!(root.join("data").is_dir());

    let output = sheed()
        .args(["-C", root.to_str().unwrap(), "config", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let config: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(config["name"], "one");
    assert_eq!(config["id"].as_str().unwrap().len(), 26);
    assert_eq!(config["root"], root.to_str().unwrap());
    assert_eq!(config["api_listen"], "127.0.0.1:54330");
    assert!(
        config["database"]
            .as_str()
            .unwrap()
            .contains("127.0.0.1:5432/one")
    );
}

#[test]
fn config_path_can_select_an_instance_without_chdir() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().join("two");
    sheed()
        .args(["-C", root.to_str().unwrap(), "init", "--name", "two"])
        .assert()
        .success();

    let output = sheed()
        .args([
            "--config",
            root.join("sheed.toml").to_str().unwrap(),
            "config",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let config: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(config["name"], "two");
    assert_eq!(config["root"], root.to_str().unwrap());
}

#[test]
fn init_refuses_to_rewrite_an_existing_instance() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().join("three");
    sheed()
        .args(["-C", root.to_str().unwrap(), "init", "--name", "three"])
        .assert()
        .success();

    sheed()
        .args(["-C", root.to_str().unwrap(), "init", "--name", "renamed"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
}

#[test]
fn service_unit_uses_the_instance_directory() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().join("four");
    sheed()
        .args(["-C", root.to_str().unwrap(), "init", "--name", "four"])
        .assert()
        .success();

    sheed()
        .args(["-C", root.to_str().unwrap(), "service", "unit"])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "WorkingDirectory={}",
            root.display()
        )))
        .stdout(predicate::str::contains(format!(
            "-C {} serve",
            root.display()
        )));
}

#[test]
fn curated_commands_are_listed_and_expose_catalog_flags() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().join("curated-cli");
    sheed()
        .args(["-C", root.to_str().unwrap(), "init", "--name", "curated"])
        .assert()
        .success();

    sheed()
        .args(["--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Curated commands"))
        .stdout(predicate::str::contains("users"))
        .stdout(predicate::str::contains("nodes"))
        .stdout(predicate::str::contains("tui"));

    sheed()
        .args(["users", "create", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--name"))
        .stdout(predicate::str::contains("--template-id"))
        .stdout(predicate::str::contains("--bytes"))
        .stdout(predicate::str::contains("--expires-at"));

    sheed()
        .args(["nodes", "update", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--node-id"));
}

#[test]
fn node_cert_issues_a_client_certificate_and_fingerprint() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().join("five");
    let certs = workspace.path().join("node-certs");
    sheed()
        .args([
            "-C",
            root.to_str().unwrap(),
            "init",
            "--name",
            "five",
            "--generate-certs",
        ])
        .assert()
        .success();

    sheed()
        .args([
            "-C",
            root.to_str().unwrap(),
            "node-cert",
            "--node-id",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "--output",
            certs.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("issued node"))
        .stdout(predicate::str::contains("fingerprint:"));

    assert!(certs.join("node.crt").is_file());
    assert!(certs.join("node.key").is_file());
    assert!(certs.join("ca.crt").is_file());
}
