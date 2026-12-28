//! Shared subscription-page template rendering and context schema.
//!
//! The panel and replica nodes both render subscription page templates with
//! the same escaping rules, size limits, and top-level fields.

use std::io::{self, Write};

use minijinja::{AutoEscape, Environment};
use serde_json::{Value, json};

pub const MAX_TEMPLATE_BYTES: usize = 512 * 1024;
pub const MAX_RENDERED_BYTES: usize = 2 * 1024 * 1024;
/// Instruction budget for one template render so loops cannot pin a worker.
pub const MAX_TEMPLATE_FUEL: u64 = 2_000_000;
pub const PAGE_CSP: &str = "sandbox allow-scripts allow-forms allow-popups allow-modals; \
                            default-src * data: blob: 'unsafe-inline' 'unsafe-eval'; \
                            base-uri 'none'";

fn environment() -> Environment<'static> {
    let mut environment = Environment::new();
    environment.set_auto_escape_callback(|name| {
        if name.ends_with(".html") {
            AutoEscape::Html
        } else {
            AutoEscape::None
        }
    });
    environment.set_fuel(Some(MAX_TEMPLATE_FUEL));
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

struct LimitedWriter {
    buffer: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl LimitedWriter {
    fn new(limit: usize) -> Self {
        Self {
            buffer: Vec::new(),
            limit,
            exceeded: false,
        }
    }
}

impl Write for LimitedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buffer.len().saturating_add(data.len()) > self.limit {
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "rendered template exceeds output limit",
            ));
        }
        self.buffer.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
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
    let mut writer = LimitedWriter::new(MAX_RENDERED_BYTES);
    if let Err(error) = template.render_captured_to(context, &mut writer) {
        if writer.exceeded {
            return Err(format!(
                "rendered template exceeds {MAX_RENDERED_BYTES} bytes"
            ));
        }
        return Err(error.to_string());
    }
    String::from_utf8(writer.buffer).map_err(|error| error.to_string())
}

pub fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageTemplateRef {
    pub id: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SubscriptionLivePage {
    /// Aggregate data allowance; `None` means unlimited.
    pub total_bytes: Option<u64>,
    /// Aggregate remaining allowance; `None` means unlimited.
    pub remaining_bytes: Option<u64>,
    pub overage_bytes: u64,
    /// Net remaining allowance; `None` means unlimited.
    pub net_remaining_bytes: Option<i64>,
    pub used_bytes: u64,
    pub expires_at: Option<u64>,
    pub active: bool,
    pub quotas: Vec<Value>,
    pub profiles: Vec<Value>,
    pub observations: Value,
}

#[derive(Debug, Clone)]
pub struct SubscriptionPageContext {
    pub subscription_id: u64,
    pub user_id: u64,
    pub name: Option<String>,
    pub access_group_id: Option<String>,
    pub access_group_name: Option<String>,
    pub access_group_description: String,
    pub subscription_url: String,
    pub settings: Value,
    pub page_template: Option<PageTemplateRef>,
    pub live: Option<SubscriptionLivePage>,
    pub replica: bool,
    /// Replica projection contract version (`0` for a live panel render).
    pub projection_version: u32,
    /// Whether voucher state is projected onto this render (`false`: panel-only).
    pub voucher_state: bool,
}

impl SubscriptionPageContext {
    pub fn to_value(&self) -> Value {
        let page_template = match &self.page_template {
            Some(template) => json!({
                "id": template.id,
                "name": template.name,
            }),
            None => json!({ "id": null, "name": null }),
        };
        let live = self.live.as_ref();
        json!({
            "subscription_id": self.subscription_id,
            "user_id": self.user_id,
            "name": self.name,
            "description": self.access_group_description,
            "access_group_id": self.access_group_id,
            "access_group_name": self.access_group_name,
            "access_group_description": self.access_group_description,
            "subscription_url": self.subscription_url,
            "settings": self.settings,
            "page_template": page_template,
            "total_bytes": live.map(|live| live.total_bytes),
            "remaining_bytes": live.map(|live| live.remaining_bytes),
            "overage_bytes": live.map(|live| live.overage_bytes),
            "net_remaining_bytes": live.map(|live| live.net_remaining_bytes),
            "used_bytes": live.map(|live| live.used_bytes),
            "expires_at": live.and_then(|live| live.expires_at),
            "active": live.map(|live| live.active),
            "quotas": live.map(|live| live.quotas.clone()).unwrap_or_default(),
            "profiles": live.map(|live| live.profiles.clone()).unwrap_or_default(),
            "observations": live
                .map(|live| live.observations.clone())
                .unwrap_or(Value::Null),
            "replica": self.replica,
            "projection_version": self.projection_version,
            "voucher_state": self.voucher_state,
            "live_data": live.is_some(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_and_autoescapes_html() {
        let context = SubscriptionPageContext {
            subscription_id: 1,
            user_id: 1,
            name: Some("Sample <name>".into()),
            access_group_id: Some("ag".into()),
            access_group_name: Some("Plan".into()),
            access_group_description: "Desc".into(),
            subscription_url: "/sub/token".into(),
            settings: json!({"title": "<script>alert(1)</script>"}),
            page_template: Some(PageTemplateRef {
                id: Some("t1".into()),
                name: Some("Template".into()),
            }),
            live: None,
            replica: false,
            projection_version: 0,
            voucher_state: false,
        }
        .to_value();
        let html =
            render_template("<p>{{ name }}</p><p>{{ settings.title }}</p>", &context).unwrap();
        assert!(html.contains("Sample &lt;name&gt;"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>"));
        assert_eq!(context["live_data"], false);
        assert_eq!(context["replica"], false);
        assert_eq!(context["profiles"], json!([]));
    }

    #[test]
    fn validates_templates() {
        assert!(validate_template("{% if %}").is_err());
        assert!(validate_template("<p>{{ name }}</p>").is_ok());
    }

    #[test]
    fn template_fuel_bounds_pathological_loops() {
        let context = json!({"name": "Sample"});
        let error = render_template(
            "{% for i in range(0, 10000) %}{% for j in range(0, 10000) %}{% endfor %}{% endfor %}",
            &context,
        )
        .unwrap_err();
        assert!(error.contains("fuel"), "{error}");
    }

    #[test]
    fn render_limit_stops_before_allocating_unbounded_output() {
        let context = json!({ "payload": "x".repeat(MAX_RENDERED_BYTES + 1) });
        let error = render_template("{{ payload }}", &context).unwrap_err();
        assert!(error.contains("exceeds"), "{error}");
    }

    #[test]
    fn live_and_replica_contexts_share_the_same_schema() {
        let base = SubscriptionPageContext {
            subscription_id: 1,
            user_id: 1,
            name: Some("Sample".into()),
            access_group_id: Some("ag".into()),
            access_group_name: Some("Plan".into()),
            access_group_description: "Desc".into(),
            subscription_url: "/sub/token".into(),
            settings: json!({}),
            page_template: None,
            live: None,
            replica: true,
            projection_version: 2,
            voucher_state: false,
        };
        let replica = base.to_value();
        let live = SubscriptionPageContext {
            live: Some(SubscriptionLivePage {
                total_bytes: Some(10),
                remaining_bytes: Some(8),
                overage_bytes: 0,
                net_remaining_bytes: Some(8),
                used_bytes: 2,
                expires_at: None,
                active: true,
                quotas: vec![],
                profiles: vec![],
                observations: json!(null),
            }),
            replica: false,
            ..base
        }
        .to_value();
        let replica_keys: Vec<_> = replica.as_object().unwrap().keys().cloned().collect();
        let live_keys: Vec<_> = live.as_object().unwrap().keys().cloned().collect();
        assert_eq!(replica_keys, live_keys);
        assert_eq!(replica["live_data"], false);
        assert_eq!(replica["projection_version"], 2);
        assert_eq!(replica["voucher_state"], false);
        assert_eq!(live["live_data"], true);
        assert_eq!(replica["profiles"], json!([]));
        assert_eq!(replica["page_template"], json!({"id": null, "name": null}));
    }
}
