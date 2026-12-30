use super::redacted_value;
use serde_json::json;

#[test]
fn data_plane_secrets_are_redacted_recursively() {
    let value = json!({
        "name": "wg-main",
        "settings": {
            "interface": { "private_key": "key-material", "address": "10.66.0.1/24" }
        },
        "users": [{
            "subscription_id": 1,
            "credentials": { "public_key": "peer", "preshared_key": "psk" }
        }],
        "token_hint": "keep-out",
        "subscription_url": "http://panel/sub/token",
    });
    let redacted = redacted_value(&value);
    assert_eq!(redacted["name"], "wg-main");
    assert_eq!(
        redacted["settings"]["interface"]["private_key"],
        "[redacted]"
    );
    assert_eq!(redacted["settings"]["interface"]["address"], "10.66.0.1/24");
    assert_eq!(redacted["users"][0]["credentials"], "[redacted]");
    assert_eq!(redacted["token_hint"], "[redacted]");
    assert_eq!(redacted["subscription_url"], "[redacted]");
}

#[test]
fn otpauth_and_public_subscription_paths_are_redacted() {
    let value = json!({
        "secret": "SECRET",
        "otpauth_url": "otpauth://totp/sheed:root?secret=SECRET",
    });
    let redacted = redacted_value(&value);
    assert_eq!(redacted["secret"], "[redacted]");
    assert_eq!(redacted["otpauth_url"], "[redacted]");
    assert_eq!(
        super::audit_request_path("/sub/secret-token", "sub"),
        "/sub/[redacted]"
    );
    assert_eq!(
        super::audit_request_path("/links/secret-token", "links"),
        "/links/[redacted]"
    );
    assert_eq!(
        super::audit_request_path("/api/v1/manifest", "links"),
        "/api/v1/manifest"
    );
}

#[test]
fn forwarded_https_requires_trusted_proxy_header() {
    use super::forwarded_https;
    use axum::http::{HeaderMap, HeaderValue};
    let mut headers = HeaderMap::new();
    assert!(!forwarded_https(&headers, true));
    assert!(!forwarded_https(&headers, false));
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    assert!(forwarded_https(&headers, true));
    assert!(!forwarded_https(&headers, false));
    headers.insert("x-forwarded-proto", HeaderValue::from_static("http"));
    assert!(!forwarded_https(&headers, true));
    headers.insert("x-forwarded-proto", HeaderValue::from_static("HTTPS"));
    assert!(forwarded_https(&headers, true));
}
