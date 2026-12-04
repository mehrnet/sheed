use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::json;
use sheed_api::{
    ActionSpec, DangerLevel, Field, FieldKind, MANIFEST_VERSION, Manifest, NavItem, Principal,
};
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn manifest() -> Manifest {
    let action = ActionSpec {
        id: "test.echo".into(),
        title: "Echo".into(),
        description: "Echo a value.".into(),
        category: "overview".into(),
        method: "POST".into(),
        path: "/api/v1/actions/test.echo".into(),
        permissions: vec![],
        fields: vec![Field::new("value", "Value", FieldKind::String).required()],
        confirm: None,
        danger: DangerLevel::Normal,
        result: "Echoed value.".into(),
        safe: false,
        previewable: false,
        audit_read: false,
    };
    Manifest {
        version: MANIFEST_VERSION,
        generated_at: 0,
        principal: Principal {
            user_id: 1,
            username: "root".into(),
            role: "owner".into(),
            permissions: vec!["*".into()],
            own_permissions: Vec::new(),
        },
        navigation: vec![NavItem {
            id: "overview".into(),
            label: "Overview".into(),
            icon: "dashboard".into(),
            order: 0,
            actions: vec!["test.echo".into()],
        }],
        actions: vec![action],
    }
}

#[tokio::test]
async fn actions_are_discovered_and_executed_from_the_manifest() {
    let server = MockServer::start().await;
    let manifest = manifest();

    Mock::given(method("GET"))
        .and(path("/api/v1/manifest"))
        .and(header("authorization", "Bearer test"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(manifest)))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/v1/actions/test.echo"))
        .and(header("authorization", "Bearer test"))
        .and(body_json(json!({"value": "hello"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"echo": "hello"})))
        .mount(&server)
        .await;

    Command::cargo_bin("sheedctl")
        .unwrap()
        .args(["--server", &server.uri(), "--token", "test", "actions"])
        .assert()
        .success()
        .stdout(predicate::str::contains("test.echo"));

    Command::cargo_bin("sheedctl")
        .unwrap()
        .args([
            "--server",
            &server.uri(),
            "--token",
            "test",
            "show",
            "test.echo",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("value"))
        .stdout(predicate::str::contains("Echo a value"));

    Command::cargo_bin("sheedctl")
        .unwrap()
        .args([
            "--server",
            &server.uri(),
            "--token",
            "test",
            "run",
            "test.echo",
            "--field",
            "value=hello",
            "--yes",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"echo\": \"hello\""));
}

#[tokio::test]
async fn missing_required_fields_fail_without_a_tty() {
    let server = MockServer::start().await;
    let manifest = manifest();
    Mock::given(method("GET"))
        .and(path("/api/v1/manifest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(manifest)))
        .mount(&server)
        .await;

    Command::cargo_bin("sheedctl")
        .unwrap()
        .args([
            "--server",
            &server.uri(),
            "--token",
            "test",
            "run",
            "test.echo",
            "--yes",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("missing required fields"));
}
