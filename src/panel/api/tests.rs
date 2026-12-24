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
