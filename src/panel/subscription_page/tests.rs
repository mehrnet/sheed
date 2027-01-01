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
fn default_policy_routes_plugin_unsupported_clients_to_xray() {
    let settings = default_settings();
    assert!(validate_settings(&settings).is_ok());
    for agent in [
        "v2rayNG/1.10.12",
        "v2RayTun/1.0",
        "V2Box/2.0",
        "Happ/1.0",
        "Streisand/1.2",
        "Ktor/1.0",
    ] {
        assert_eq!(
            user_agent_format(&settings, Some(agent)).as_deref(),
            Some("xray"),
            "{agent}"
        );
    }
    for agent in [
        "v2rayN/7.25.6",
        "HiddifyNext/4.0.0(android) like ClashMeta v2ray sing-box",
        "NekoBox/1.3.2",
        "Karing/1.0",
        "Shadowrocket/2.2.60",
        "sing-box 1.12.0",
        "ClashMeta/1.19.0",
    ] {
        assert_eq!(
            user_agent_format(&settings, Some(agent)).as_deref(),
            Some("base64"),
            "{agent}"
        );
    }
    assert_eq!(
        user_agent_format(&settings, Some("Bamdad/1.9.3")).as_deref(),
        Some("hybrid")
    );
    assert_eq!(
        user_agent_format(&settings, Some("Mozilla/5.0")).as_deref(),
        Some("html")
    );
}

#[test]
fn stored_rules_replace_or_disable_default_policy() {
    let custom = effective_settings(&json!({
        "user_agent_rules": [{"match": "v2rayNG", "format": "base64"}]
    }));
    assert_eq!(
        user_agent_format(&custom, Some("v2rayNG/1.10.12")).as_deref(),
        Some("base64")
    );
    assert_eq!(user_agent_format(&custom, Some("Happ/1.0")), None);

    let disabled = effective_settings(&json!({"user_agent_rules": []}));
    assert_eq!(user_agent_format(&disabled, Some("v2rayNG/1.10.12")), None);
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
