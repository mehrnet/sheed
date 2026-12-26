use super::*;
use crate::api::{ActionSpec, DangerLevel, Field, FieldKind};

fn action() -> ActionSpec {
    ActionSpec {
        id: "test.echo".into(),
        title: "Echo".into(),
        description: String::new(),
        category: "overview".into(),
        method: "POST".into(),
        path: "/api/v1/actions/test.echo".into(),
        permissions: vec![],
        fields: vec![
            Field::new("text", "Text", FieldKind::String).required(),
            Field::new("count", "Count", FieldKind::Integer)
                .required()
                .min(1),
            Field::new("enabled", "Enabled", FieldKind::Boolean),
            Field::new("mode", "Mode", FieldKind::Select)
                .choices([("fast", "Fast"), ("safe", "Safe")]),
            Field::new("scopes", "Scopes", FieldKind::MultiSelect)
                .choices([("fast", "Fast"), ("safe", "Safe")]),
            Field::new("extra", "Extra", FieldKind::Json),
        ],
        confirm: None,
        danger: DangerLevel::Normal,
        result: String::new(),
        safe: false,
        previewable: false,
        audit_read: false,
    }
}

#[test]
fn parses_typed_fields() {
    let action = action();
    let body = build_input(
        &action,
        &[
            "text=hello".into(),
            "count=3".into(),
            "enabled=yes".into(),
            "mode=safe".into(),
            "scopes=safe, fast".into(),
            "extra={\"a\":1}".into(),
        ],
        None,
    )
    .unwrap();
    assert_eq!(body["text"], "hello");
    assert_eq!(body["count"], 3);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["mode"], "safe");
    assert_eq!(body["scopes"], serde_json::json!(["safe", "fast"]));
    assert_eq!(body["extra"]["a"], 1);
}

#[test]
fn parses_multi_select_json_array() {
    let action = action();
    let body = build_input(
        &action,
        &[
            "text=hello".into(),
            "count=1".into(),
            "scopes=[\"fast\",\"safe\"]".into(),
        ],
        None,
    )
    .unwrap();
    assert_eq!(body["scopes"], serde_json::json!(["fast", "safe"]));
}

#[test]
fn rejects_unknown_invalid_and_missing_fields() {
    let action = action();
    assert!(build_input(&action, &["bogus=1".into()], None).is_err());
    assert!(build_input(&action, &["count=no".into()], None).is_err());
    assert!(build_input(&action, &["mode=slow".into()], None).is_err());
    assert!(
        build_input(
            &action,
            &[
                "text=hello".into(),
                "count=1".into(),
                "scopes=fast,slow".into()
            ],
            None
        )
        .is_err()
    );
    assert!(build_input(&action, &["text=hello".into()], None).is_err());
}

#[test]
fn json_body_and_field_override() {
    let action = action();
    let body = build_input(
        &action,
        &["text=field".into()],
        Some("{\"count\":2,\"text\":\"json\"}"),
    )
    .unwrap();
    assert_eq!(body["count"], 2);
    assert_eq!(body["text"], "field");
}

#[test]
fn api_paths_stay_within_the_configured_origin() {
    for valid in ["/api/v1/manifest", "/api/v1/actions/test.echo"] {
        assert!(validate_local_api_path(valid).is_ok(), "{valid}");
    }
    for invalid in [
        "api/v1/manifest",
        "//evil.example/manifest",
        "https://evil.example/manifest",
        "/api/../manifest",
        "/api/./manifest",
        "/api/manifest?x=1",
        "/api/manifest#fragment",
        "/api\\evil",
        "/api/evil path",
    ] {
        assert!(validate_local_api_path(invalid).is_err(), "{invalid}");
    }
    let client = ApiClient::new("https://panel.example/base".into(), None).unwrap();
    assert_eq!(
        client.url("/api/v1/manifest").unwrap(),
        "https://panel.example/base/api/v1/manifest"
    );
    assert!(client.url("//evil.example/api").is_err());
}
