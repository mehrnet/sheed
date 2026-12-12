//! Subscription page template resolution and rendering.

use minijinja::{AutoEscape, Environment};
use serde_json::{Value, json};
use sheed_store::{PgStore, StoreError, SubscriptionTemplateRecord};

pub const MAX_TEMPLATE_BYTES: usize = 512 * 1024;
pub const MAX_RENDERED_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ResolvedSubscriptionPage {
    pub template: Option<SubscriptionTemplateRecord>,
    pub settings: Value,
}

/// Resolve a user's page precedence: user template, then admin default, then
/// the built-in SolidJS page. Settings are merged default < user.
pub async fn resolve(
    store: &PgStore,
    user_id: u64,
) -> Result<ResolvedSubscriptionPage, StoreError> {
    let defaults = store.subscription_page_settings().await?;
    let user = store.subscription_user_page(user_id).await?;
    let settings = merge_settings(
        &defaults.settings,
        user.as_ref()
            .map(|page| &page.settings)
            .unwrap_or(&Value::Null),
    );
    let user_template_id = user.as_ref().and_then(|page| page.template_id.as_deref());
    let mut template = None;
    if let Some(template_id) = user_template_id
        && let Some(candidate) = store.subscription_template(template_id).await?
        && candidate.enabled
    {
        template = Some(candidate);
    }
    if template.is_none()
        && let Some(template_id) = defaults.default_template_id.as_deref()
        && let Some(candidate) = store.subscription_template(template_id).await?
        && candidate.enabled
    {
        template = Some(candidate);
    }
    Ok(ResolvedSubscriptionPage { template, settings })
}

/// Recursively merge JSON objects. Arrays and scalars replace the base value.
pub fn merge_settings(base: &Value, override_value: &Value) -> Value {
    match (base, override_value) {
        (Value::Object(base), Value::Object(override_map)) => {
            let mut merged = base.clone();
            for (key, value) in override_map {
                let next = merged
                    .get(key)
                    .map(|current| merge_settings(current, value))
                    .unwrap_or_else(|| value.clone());
                merged.insert(key.clone(), next);
            }
            Value::Object(merged)
        }
        (_, Value::Null) => base.clone(),
        (_, value) => value.clone(),
    }
}

/// Canonical output format name used by user-agent rules and `?format=`.
pub fn canonical_format(value: &str) -> String {
    match value.trim().to_ascii_lowercase().as_str() {
        "v2ray" | "v2ray-links" | "v2ray_links" | "subscription" | "base64" | "links" => {
            "base64".into()
        }
        "page" => "html".into(),
        "bundle" => "hybrid".into(),
        "v2rayng" => "xray".into(),
        other => other.into(),
    }
}

fn allowed_format(value: &str) -> bool {
    matches!(
        canonical_format(value).as_str(),
        "base64" | "xray" | "hybrid" | "json" | "html" | "wireguard" | "openvpn" | "link"
    )
}

/// Resolve the first matching user-agent rule from subscription page settings.
///
/// Rules are evaluated in order. Matching is case-insensitive substring match;
/// `*` matches every request, including clients that send no User-Agent.
pub fn user_agent_format(settings: &Value, user_agent: Option<&str>) -> Option<String> {
    let rules = settings.get("user_agent_rules")?.as_array()?;
    let agent = user_agent.unwrap_or("").to_ascii_lowercase();
    for rule in rules {
        let Some(rule) = rule.as_object() else {
            continue;
        };
        if rule.get("enabled").and_then(Value::as_bool) == Some(false) {
            continue;
        }
        let Some(pattern) = rule.get("match").and_then(Value::as_str) else {
            continue;
        };
        let pattern = pattern.trim().to_ascii_lowercase();
        let matched = pattern == "*" || (!agent.is_empty() && agent.contains(&pattern));
        if !matched {
            continue;
        }
        let Some(format) = rule.get("format").and_then(Value::as_str) else {
            continue;
        };
        let format = canonical_format(format);
        if allowed_format(&format) {
            return Some(format);
        }
    }
    None
}

/// Validate the optional `user_agent_rules` setting.
pub fn validate_settings(settings: &Value) -> Result<(), String> {
    crate::subscription_headers::validate_settings(settings)?;
    if settings
        .get("enforce_device_limit")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err("`enforce_device_limit` must be boolean".to_owned());
    }
    let Some(rules) = settings.get("user_agent_rules") else {
        return Ok(());
    };
    let rules = rules
        .as_array()
        .ok_or_else(|| "`user_agent_rules` must be an array".to_owned())?;
    for (index, rule) in rules.iter().enumerate() {
        let rule = rule
            .as_object()
            .ok_or_else(|| format!("user_agent_rules[{index}] must be an object"))?;
        let pattern = rule
            .get("match")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("user_agent_rules[{index}].match is required"))?;
        if pattern.chars().count() > 256 {
            return Err(format!("user_agent_rules[{index}].match is too long"));
        }
        let format = rule
            .get("format")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("user_agent_rules[{index}].format is required"))?;
        if !allowed_format(format) {
            return Err(format!(
                "user_agent_rules[{index}].format must be base64, xray, hybrid, json, html, wireguard, openvpn, or link"
            ));
        }
        if rule.get("enabled").is_some_and(|value| !value.is_boolean()) {
            return Err(format!("user_agent_rules[{index}].enabled must be boolean"));
        }
    }
    Ok(())
}

fn environment() -> Environment<'static> {
    let mut environment = Environment::new();
    environment.set_auto_escape_callback(|name| {
        if name.ends_with(".html") {
            AutoEscape::Html
        } else {
            AutoEscape::None
        }
    });
    environment
}

pub fn validate_template(content: &str) -> Result<(), String> {
    if content.len() > MAX_TEMPLATE_BYTES {
        return Err(format!(
            "template content exceeds {MAX_TEMPLATE_BYTES} bytes"
        ));
    }
    let mut environment = environment();
    environment
        .add_template_owned("page.html", content.to_owned())
        .map_err(|error| error.to_string())?;
    environment
        .get_template("page.html")
        .map(|_| ())
        .map_err(|error| error.to_string())
}

pub fn render_template(content: &str, context: &Value) -> Result<String, String> {
    if content.len() > MAX_TEMPLATE_BYTES {
        return Err(format!(
            "template content exceeds {MAX_TEMPLATE_BYTES} bytes"
        ));
    }
    let mut environment = environment();
    environment
        .add_template_owned("page.html", content.to_owned())
        .map_err(|error| error.to_string())?;
    let template = environment
        .get_template("page.html")
        .map_err(|error| error.to_string())?;
    let rendered = template
        .render(context)
        .map_err(|error| error.to_string())?;
    if rendered.len() > MAX_RENDERED_BYTES {
        return Err(format!(
            "rendered template exceeds {MAX_RENDERED_BYTES} bytes"
        ));
    }
    Ok(rendered)
}

/// Sample data for the template editor's preview.
pub fn sample_context(settings: &Value) -> Value {
    let option = json!({
        "protocol": "wireguard",
        "url": "/sub/sample-package/sample-token?format=wireguard",
        "websocket": false
    });
    let endpoint = json!({
        "node_id": "sample-node",
        "address": "vpn.example.com",
        "options": [option]
    });
    let profile = json!({
        "id": "sample-outbound:node",
        "name": "direct",
        "display_name": "Sample location",
        "country": "NL",
        "country_name": "Netherlands",
        "endpoints": [endpoint]
    });
    let package = json!({
        "channel_id": 1,
        "channel_name": "Sample",
        "package_id": "sample-package",
        "subscription_url": "/sub/sample-package/sample-token",
        "template_id": "sample-template",
        "name": "Sample package",
        "description": "Preview package",
        "quota_gb": 10,
        "duration_h": 720,
        "device_limit": 3,
        "burnable": false,
        "created_at": 0,
        "revoked": false,
        "active": true,
        "total_bytes": 10 * 1024 * 1024 * 1024u64,
        "remaining_bytes": 7 * 1024 * 1024 * 1024u64,
        "overage_bytes": 0,
        "net_remaining_bytes": 7 * 1024 * 1024 * 1024u64,
        "used_bytes": 3 * 1024 * 1024 * 1024u64,
        "expires_at": null,
        "profiles": [profile],
        "quotas": []
    });
    json!({
        "subscription_id": 1,
        "user_id": 1,
        "package_id": "sample-package",
        "name": "Sample subscription",
        "subscription_url": "/sub/sample-package/sample-token",
        "settings": settings,
        "page_template": { "id": null, "name": "Preview" },
        "packages": [package]
    })
}

#[cfg(test)]
mod tests {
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
        let html =
            render_template("<p>{{ name }}</p><p>{{ settings.title }}</p>", &context).unwrap();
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
}
