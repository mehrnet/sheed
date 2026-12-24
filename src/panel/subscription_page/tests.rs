use super::*;

#[test]
fn merges_settings_recursively() {
    let defaults = json!({
        "title": "Default",
        "theme": {"accent": "blue", "radius": 8},
        "links": ["one"]
    });
    let overrides = json!({
        "title": "User",
        "theme": {"accent": "red"},
        "links": ["two"]
    });
    let merged = merge_settings(&defaults, &overrides);
    assert_eq!(merged["title"], "User");
    assert_eq!(merged["theme"]["accent"], "red");
    assert_eq!(merged["theme"]["radius"], 8);
    assert_eq!(merged["links"], json!(["two"]));
}

#[test]
fn renders_and_autoescapes() {
    let context = sample_context(&json!({"title": "<script>alert(1)</script>"}));
    let html = render_template("<p>{{ name }}</p><p>{{ settings.title }}</p>", &context).unwrap();
    assert!(html.contains("Sample subscription"));
    assert!(html.contains("&lt;script&gt;"));
    assert!(!html.contains("<script>"));
}

#[test]
fn rejects_invalid_templates() {
    assert!(validate_template("{% if %}").is_err());
}

#[test]
fn user_agent_rules_pick_the_first_match() {
    let settings = json!({
        "user_agent_rules": [
            {"match": "v2rayng", "format": "base64"},
            {"match": "hiddify", "format": "v2ray-links"},
            {"match": "*", "format": "html"}
        ]
    });
    assert_eq!(
        user_agent_format(&settings, Some("v2rayNG/1.10.12")).as_deref(),
        Some("base64")
    );
    assert_eq!(
        user_agent_format(&settings, Some("Hiddify/2.0")).as_deref(),
        Some("base64")
    );
    assert_eq!(
        user_agent_format(&settings, Some("Mozilla/5.0")).as_deref(),
        Some("html")
    );
    assert_eq!(user_agent_format(&settings, None).as_deref(), Some("html"));
}

#[test]
fn legacy_format_names_map_to_the_supported_set() {
    assert_eq!(canonical_format("links"), "base64");
    assert_eq!(canonical_format("bundle"), "hybrid");
    assert!(
        validate_settings(&json!({
            "user_agent_rules": [{ "match": "x", "format": "hybrid" }]
        }))
        .is_ok()
    );
    assert!(
        validate_settings(&json!({
            "user_agent_rules": [{ "match": "x", "format": "bundle" }]
        }))
        .is_ok()
    );
    assert_eq!(canonical_format("v2rayng"), "xray");
    assert!(
        validate_settings(&json!({
            "user_agent_rules": [{ "match": "x", "format": "v2rayng" }]
        }))
        .is_ok()
    );
}

#[test]
fn user_agent_rules_ignore_malformed_entries() {
    let settings = json!({
        "user_agent_rules": [
            {"match": "", "format": "base64"},
            {"match": "clash", "format": "unknown"},
            {"match": "sing-box", "format": "base64"}
        ]
    });
    assert_eq!(
        user_agent_format(&settings, Some("sing-box/1.12")).as_deref(),
        Some("base64")
    );
    assert!(validate_settings(&settings).is_err());
}
