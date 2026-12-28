//! Optional subscription response headers.
//!
//! Clients such as Hiddify, v2RayTun, and Shadowrocket read metadata from
//! response headers instead of parsing the subscription body. Admins can enable
//! and customize these in `settings.response_headers`:
//!
//! ```json
//! {
//!   "subscription_userinfo": true,
//!   "profile_title": "My VPN",
//!   "profile_web_page_url": "https://panel.example",
//!   "profile_update_interval": 12
//! }
//! ```

use crate::store::PersistedSubscription;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::Value;
use std::collections::BTreeMap;

use axum::http::{HeaderName, HeaderValue};

const SETTINGS_KEY: &str = "response_headers";
const MAX_TITLE_CHARS: usize = 256;
const MAX_UPDATE_INTERVAL_HOURS: u64 = 168;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Config {
    subscription_userinfo: bool,
    profile_title: Option<String>,
    profile_web_page_url: bool,
    profile_update_interval: Option<u64>,
    inject_body_comments: bool,
}

/// Headers and optional body comments for one subscription response.
#[derive(Debug, Default, Clone)]
pub struct SubscriptionHeaders {
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub comments: Vec<String>,
}

impl Config {
    fn from_settings(settings: &Value) -> Self {
        let Some(headers) = settings.get(SETTINGS_KEY).and_then(Value::as_object) else {
            return Self::default();
        };
        Self {
            subscription_userinfo: headers
                .get("subscription_userinfo")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            profile_title: string_value(headers.get("profile_title")),
            // The value is intentionally ignored: the header always points at
            // the real subscription URL for the current subscription. A boolean or
            // a legacy non-empty URL both enable it.
            profile_web_page_url: headers.get("profile_web_page_url").is_some_and(|value| {
                value
                    .as_bool()
                    .unwrap_or_else(|| value.as_str().is_some_and(|text| !text.trim().is_empty()))
            }),
            profile_update_interval: headers
                .get("profile_update_interval")
                .and_then(Value::as_u64)
                .filter(|hours| (1..=MAX_UPDATE_INTERVAL_HOURS).contains(hours)),
            inject_body_comments: headers
                .get("inject_body_comments")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }
    }

    fn is_empty(&self) -> bool {
        !self.subscription_userinfo
            && self.profile_title.is_none()
            && !self.profile_web_page_url
            && self.profile_update_interval.is_none()
            && !self.inject_body_comments
    }
}

/// Build headers from subscription state already loaded in a read snapshot.
pub fn build_from_snapshot(
    persisted: Option<&PersistedSubscription>,
    overage: &BTreeMap<u64, u64>,
    settings: &Value,
    now: u64,
    subscription_url: &str,
) -> SubscriptionHeaders {
    let config = Config::from_settings(settings);
    if config.is_empty() {
        return SubscriptionHeaders::default();
    }
    build_with_config(config, persisted, overage, now, subscription_url)
}

fn build_with_config(
    config: Config,
    persisted: Option<&PersistedSubscription>,
    overage: &BTreeMap<u64, u64>,
    now: u64,
    subscription_url: &str,
) -> SubscriptionHeaders {
    let mut values: Vec<(&'static str, String)> = Vec::new();
    if config.subscription_userinfo {
        values.push(("subscription-userinfo", userinfo(persisted, overage, now)));
    }
    if let Some(title) = config.profile_title {
        values.push(("profile-title", profile_title_value(&title)));
    }
    if config.profile_web_page_url {
        values.push(("profile-web-page-url", subscription_url.to_owned()));
    }
    if let Some(hours) = config.profile_update_interval {
        values.push(("profile-update-interval", hours.to_string()));
    }
    let comments = if config.inject_body_comments {
        values
            .iter()
            .map(|(name, value)| format!("#{name}: {value}"))
            .collect()
    } else {
        Vec::new()
    };
    let mut headers = Vec::with_capacity(values.len());
    for (name, value) in values {
        push(&mut headers, name, &value);
    }
    SubscriptionHeaders { headers, comments }
}

/// Validate the optional `response_headers` settings object.
pub fn validate_settings(settings: &Value) -> Result<(), String> {
    let Some(headers) = settings.get(SETTINGS_KEY) else {
        return Ok(());
    };
    let headers = headers
        .as_object()
        .ok_or_else(|| format!("`{SETTINGS_KEY}` must be an object"))?;
    if headers
        .get("subscription_userinfo")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err("`subscription_userinfo` must be boolean".to_owned());
    }
    if let Some(value) = headers.get("profile_title") {
        let title = value
            .as_str()
            .ok_or_else(|| "`profile_title` must be a string".to_owned())?
            .trim();
        if title.chars().count() > MAX_TITLE_CHARS {
            return Err(format!(
                "`profile_title` must be at most {MAX_TITLE_CHARS} characters"
            ));
        }
        if title.chars().any(char::is_control) {
            return Err("`profile_title` must not contain control characters".to_owned());
        }
    }
    if let Some(value) = headers.get("profile_web_page_url")
        && !value.is_boolean()
        && !value.is_string()
    {
        return Err("`profile_web_page_url` must be boolean or a string".to_owned());
    }
    if let Some(value) = headers.get("profile_update_interval") {
        let hours = value
            .as_u64()
            .ok_or_else(|| "`profile_update_interval` must be an integer".to_owned())?;
        if !(1..=MAX_UPDATE_INTERVAL_HOURS).contains(&hours) {
            return Err(format!(
                "`profile_update_interval` must be between 1 and {MAX_UPDATE_INTERVAL_HOURS} hours"
            ));
        }
    }
    if headers
        .get("inject_body_comments")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err("`inject_body_comments` must be boolean".to_owned());
    }
    Ok(())
}

fn profile_title_value(title: &str) -> String {
    if title.starts_with("base64:") || title.is_ascii() {
        title.to_owned()
    } else {
        format!("base64:{}", BASE64.encode(title.as_bytes()))
    }
}

fn string_value(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn push(headers: &mut Vec<(HeaderName, HeaderValue)>, name: &'static str, value: &str) {
    if let (Ok(name), Ok(value)) = (HeaderName::try_from(name), HeaderValue::try_from(value)) {
        headers.push((name, value));
    }
}

/// Render the standard `upload=…; download=…; total=…; expire=…` header.
///
/// The panel tracks one bidirectional usage counter, so `upload` stays zero and
/// `download` carries total used bytes. Expired quotas still contribute their
/// total, which makes the client show the quota as exhausted.
fn userinfo(
    persisted: Option<&PersistedSubscription>,
    overage: &BTreeMap<u64, u64>,
    now: u64,
) -> String {
    let mut total = 0u64;
    let mut remaining = 0u64;
    let mut extra = 0u64;
    let mut actual_used = 0u64;
    let mut unlimited = false;
    let mut expires_at: Option<u64> = None;
    if let Some(persisted) = persisted {
        for quota in persisted.subscription.quotas() {
            if quota.burned() {
                continue;
            }
            actual_used = actual_used.saturating_add(quota.used_bytes());
            match quota.terms().bytes {
                Some(limit) => total = total.saturating_add(limit),
                None => unlimited = true,
            }
            let expiry = quota.expires_at();
            if expiry.is_none_or(|expiry| expiry > now) {
                match quota.remaining_bytes() {
                    Some(remaining_bytes) => {
                        remaining = remaining.saturating_add(remaining_bytes);
                    }
                    None => unlimited = true,
                }
            }
            if let Some(expiry) = expiry {
                expires_at = Some(expires_at.map_or(expiry, |current| current.max(expiry)));
            }
            extra = extra.saturating_add(overage.get(&quota.id()).copied().unwrap_or(0));
        }
    }
    let (total_field, used) = if unlimited {
        (0, actual_used.saturating_add(extra))
    } else {
        (
            total,
            total.saturating_sub(remaining).saturating_add(extra),
        )
    };
    format!(
        "upload=0; download={used}; total={total_field}; expire={}",
        expires_at.unwrap_or(0)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_header_settings() {
        assert!(validate_settings(&json!({})).is_ok());
        assert!(
            validate_settings(&json!({
                "response_headers": {
                    "subscription_userinfo": true,
                    "profile_title": "My VPN",
                    "profile_web_page_url": "https://example.com",
                    "profile_update_interval": 12
                }
            }))
            .is_ok()
        );
        assert!(
            validate_settings(&json!({
                "response_headers": { "profile_web_page_url": true }
            }))
            .is_ok()
        );
        assert!(
            validate_settings(&json!({
                "response_headers": { "profile_update_interval": 0 }
            }))
            .is_err()
        );
    }

    #[test]
    fn profile_titles_encode_non_ascii_values() {
        assert_eq!(profile_title_value("My VPN"), "My VPN");
        assert_eq!(profile_title_value("base64:already"), "base64:already");
        assert_eq!(
            profile_title_value("شبکه من"),
            format!("base64:{}", BASE64.encode("شبکه من"))
        );
    }
}
