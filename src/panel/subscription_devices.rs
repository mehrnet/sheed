//! Client telemetry parsed from subscription requests.

use crate::store::SubscriptionDeviceInput;
use axum::http::{HeaderMap, header};

const MAX_HWID_CHARS: usize = 256;
const MAX_DEVICE_OS_CHARS: usize = 64;
const MAX_VER_OS_CHARS: usize = 64;
const MAX_DEVICE_MODEL_CHARS: usize = 128;
const MAX_USER_AGENT_CHARS: usize = 256;

/// Device metadata sent by clients with a subscription request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientTelemetry {
    pub hwid: Option<String>,
    pub device_os: Option<String>,
    pub ver_os: Option<String>,
    pub device_model: Option<String>,
    pub user_agent: Option<String>,
}

impl ClientTelemetry {
    pub fn from_headers(headers: &HeaderMap) -> Self {
        Self {
            hwid: header_text(headers, "x-hwid", MAX_HWID_CHARS),
            device_os: header_text(headers, "x-device-os", MAX_DEVICE_OS_CHARS),
            ver_os: header_text(headers, "x-ver-os", MAX_VER_OS_CHARS),
            device_model: header_text(headers, "x-device-model", MAX_DEVICE_MODEL_CHARS),
            user_agent: headers
                .get(header::USER_AGENT)
                .and_then(|value| value.to_str().ok())
                .map(|value| truncated(value, MAX_USER_AGENT_CHARS))
                .filter(|value| !value.is_empty()),
        }
    }

    pub fn device_input(&self) -> Option<SubscriptionDeviceInput> {
        Some(SubscriptionDeviceInput {
            hwid: self.hwid.clone()?,
            device_os: self.device_os.clone().unwrap_or_default(),
            ver_os: self.ver_os.clone().unwrap_or_default(),
            device_model: self.device_model.clone().unwrap_or_default(),
            user_agent: self.user_agent.clone().unwrap_or_default(),
        })
    }
}

fn header_text(headers: &HeaderMap, name: &str, max: usize) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(|value| truncated(value, max))
        .filter(|value| !value.is_empty())
}

fn truncated(value: &str, max: usize) -> String {
    value.trim().chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn parses_and_truncates_device_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("x-hwid", HeaderValue::from_static("device-1"));
        headers.insert("x-device-os", HeaderValue::from_static("Android"));
        headers.insert("x-ver-os", HeaderValue::from_static("15"));
        headers.insert("x-device-model", HeaderValue::from_static("Pixel 9"));
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static("Bamdad/1.9.3 (Android)"),
        );
        let telemetry = ClientTelemetry::from_headers(&headers);
        let input = telemetry.device_input().unwrap();
        assert_eq!(input.hwid, "device-1");
        assert_eq!(input.device_os, "Android");
        assert_eq!(input.ver_os, "15");
        assert_eq!(input.device_model, "Pixel 9");
        assert_eq!(input.user_agent, "Bamdad/1.9.3 (Android)");
    }

    #[test]
    fn a_missing_hwid_does_not_create_a_device() {
        let telemetry = ClientTelemetry::from_headers(&HeaderMap::new());
        assert!(telemetry.device_input().is_none());
    }
}
