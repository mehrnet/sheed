//! Subscription page template resolution and rendering.

use crate::store::{PgStore, StoreError, SubscriptionTemplateRecord};
use serde_json::{Value, json};

pub use crate::subscription_render::{
    MAX_RENDERED_BYTES, MAX_TEMPLATE_BYTES, PageTemplateRef, SubscriptionLivePage,
    SubscriptionPageContext, render_template, validate_template,
};

#[derive(Debug, Clone)]
pub struct ResolvedSubscriptionPage {
    pub template: Option<SubscriptionTemplateRecord>,
    pub settings: Value,
}

/// Resolve a user's page precedence: user template, then admin default, then
/// the built-in SolidJS page. Settings are merged built-in < admin < user.
pub async fn resolve(
    store: &PgStore,
    user_id: u64,
) -> Result<ResolvedSubscriptionPage, StoreError> {
    let mut snapshot = store.read_snapshot().await?;
    let resolved = resolve_from(&mut snapshot, user_id).await?;
    snapshot.finish().await?;
    Ok(resolved)
}

/// Resolve a user's page from an already pinned read snapshot.
pub async fn resolve_from(
    snapshot: &mut crate::store::ReadSnapshot<'_>,
    user_id: u64,
) -> Result<ResolvedSubscriptionPage, StoreError> {
    let defaults = snapshot.subscription_page_settings().await?;
    let user = snapshot.subscription_user_page(user_id).await?;
    let stored = merge_settings(
        &defaults.settings,
        user.as_ref()
            .map(|page| &page.settings)
            .unwrap_or(&Value::Null),
    );
    let settings = effective_settings(&stored);
    let page_template_id = user.as_ref().and_then(|page| page.template_id.as_deref());
    let mut template = None;
    if let Some(template_id) = page_template_id
        && let Some(candidate) = snapshot.subscription_template(template_id).await?
        && candidate.enabled
    {
        template = Some(candidate);
    }
    if template.is_none()
        && let Some(template_id) = defaults.default_template_id.as_deref()
        && let Some(candidate) = snapshot.subscription_template(template_id).await?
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

/// Built-in subscription client policy.
///
/// Xray-core clients that do not parse SIP003 `plugin` options from `ss://`
/// links request full Xray JSON configs through the `xray` rule. The API
/// serves those clients share links instead when the selected inbounds do not
/// need Xray-only output. Clients that implement `v2ray-plugin` keep receiving
/// share links, Bamdad receives the adaptive hybrid format, and browser
/// navigations get the HTML page. Admin rules replace this list; an explicit
/// empty array disables it.
pub fn default_settings() -> Value {
    json!({
        "user_agent_rules": [
            {"match": "v2rayNG", "format": "xray"},
            {"match": "v2RayTun", "format": "xray"},
            {"match": "V2Box", "format": "xray"},
            {"match": "Happ", "format": "xray"},
            {"match": "Streisand", "format": "xray"},
            {"match": "Ktor", "format": "xray"},
            {"match": "v2rayN", "format": "base64"},
            {"match": "Hiddify", "format": "base64"},
            {"match": "NekoBox", "format": "base64"},
            {"match": "Karing", "format": "base64"},
            {"match": "Shadowrocket", "format": "base64"},
            {"match": "sing-box", "format": "base64"},
            {"match": "Clash", "format": "base64"},
            {"match": "Bamdad", "format": "hybrid"},
            {"match": "Mozilla", "format": "html"}
        ]
    })
}

/// Merge stored settings over the built-in defaults. Arrays replace the
/// default value, so `user_agent_rules: []` explicitly disables the policy.
pub fn effective_settings(stored: &Value) -> Value {
    merge_settings(&default_settings(), stored)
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
    crate::panel::subscription_headers::validate_settings(settings)?;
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

/// Sample data for the template editor's preview.
pub fn sample_context(settings: &Value) -> Value {
    let option = json!({
        "protocol": "wireguard",
        "url": "/sub/sample-token?format=wireguard",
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
    let quota = json!({
        "quota_id": 0,
        "total_bytes": 10 * 1024 * 1024 * 1024u64,
        "remaining_bytes": 7 * 1024 * 1024 * 1024u64,
        "overage_bytes": 0,
        "net_remaining_bytes": 7 * 1024 * 1024 * 1024u64,
        "used_bytes": 3 * 1024 * 1024 * 1024u64,
        "expires_at": null,
        "burned": false,
        "exhausted": false,
        "expired": false,
        "active": true,
        "burnable": false
    });
    SubscriptionPageContext {
        subscription_id: 1,
        user_id: 1,
        name: Some("Sample subscription".into()),
        access_group_id: Some("sample-access-group".into()),
        access_group_name: Some("Sample".into()),
        access_group_description: "Sample access group".into(),
        subscription_url: "/sub/sample-token".into(),
        settings: settings.clone(),
        page_template: Some(PageTemplateRef {
            id: None,
            name: Some("Preview".into()),
        }),
        live: Some(SubscriptionLivePage {
            total_bytes: Some(10 * 1024 * 1024 * 1024u64),
            remaining_bytes: Some(7 * 1024 * 1024 * 1024u64),
            overage_bytes: 0,
            net_remaining_bytes: Some(7i64 * 1024 * 1024 * 1024),
            used_bytes: 3 * 1024 * 1024 * 1024u64,
            expires_at: None,
            active: true,
            quotas: vec![quota],
            profiles: vec![profile],
            observations: crate::panel::observations::sample_json(),
        }),
        replica: false,
        projection_version: 0,
        voucher_state: false,
    }
    .to_value()
}

#[cfg(test)]
mod tests;
