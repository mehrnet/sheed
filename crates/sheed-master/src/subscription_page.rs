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
}
