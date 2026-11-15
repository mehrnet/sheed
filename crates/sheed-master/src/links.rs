//! Client links generated from inbound settings and user credentials.
//!
//! The panel is the source of truth for inbound settings, so it can render the
//! exact link an app should import without asking the node.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::Value;
use sheed_store::InboundRecord;

/// Build a `vless://` link for one subscription on one inbound.
///
/// `host` is the advertised node address. Returns `None` when the inbound is
/// not VLESS, the subscription has no enabled client, or the settings lack the
/// fields a client needs.
pub fn vless_link(inbound: &InboundRecord, subscription_id: u64, host: &str) -> Option<String> {
    if inbound.protocol != "vless" || !inbound.enabled {
        return None;
    }
    let settings = &inbound.settings;
    let port = settings.get("port")?.as_u64()?;
    if !(1..=u16::MAX as u64).contains(&port) {
        return None;
    }
    let user = inbound
        .users
        .iter()
        .find(|user| user.subscription_id == subscription_id && user.enabled)?;
    let id = user.credentials.get("id")?.as_str()?;

    let stream = settings.get("streamSettings");
    let network = text(stream, "network").unwrap_or("tcp");
    let security = text(stream, "security").unwrap_or("none");

    let mut params: Vec<(String, String)> = vec![
        ("encryption".into(), "none".into()),
        ("security".into(), security.into()),
        ("type".into(), network.into()),
    ];
    match security {
        "tls" => {
            let tls = stream.and_then(|stream| stream.get("tlsSettings"));
            if let Some(sni) =
                text(tls, "serverName").or_else(|| text(Some(settings), "serverName"))
            {
                params.push(("sni".into(), sni.into()));
            }
            if let Some(alpn) = tls
                .and_then(|tls| tls.get("alpn"))
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .filter(|value| !value.is_empty())
            {
                params.push(("alpn".into(), alpn));
            }
            if let Some(fingerprint) = text(tls, "fingerprint") {
                params.push(("fp".into(), fingerprint.into()));
            }
        }
        "reality" => {
            let reality = stream.and_then(|stream| stream.get("realitySettings"));
            if let Some(private_key) = text(reality, "privateKey")
                && let Some(public_key) = crate::provision::reality_public_key(private_key)
            {
                params.push(("pbk".into(), public_key));
            }
            if let Some(sni) = reality
                .and_then(|reality| reality.get("serverNames"))
                .and_then(Value::as_array)
                .and_then(|values| values.first())
                .and_then(Value::as_str)
            {
                params.push(("sni".into(), sni.into()));
            }
            if let Some(sid) = reality
                .and_then(|reality| reality.get("shortIds"))
                .and_then(Value::as_array)
                .and_then(|values| values.first())
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
            {
                params.push(("sid".into(), sid.into()));
            }
            if let Some(spider) = text(reality, "spiderX") {
                params.push(("spx".into(), spider.into()));
            }
        }
        _ => {}
    }
    match network {
        "ws" => {
            let ws = stream.and_then(|stream| stream.get("wsSettings"));
            if let Some(path) = text(ws, "path") {
                params.push(("path".into(), path.into()));
            }
            if let Some(host_header) = ws
                .and_then(|ws| ws.get("headers"))
                .and_then(|headers| headers.get("Host"))
                .and_then(Value::as_str)
            {
                params.push(("host".into(), host_header.into()));
            }
        }
        "grpc" => {
            if let Some(service) = text(
                stream.and_then(|stream| stream.get("grpcSettings")),
                "serviceName",
            ) {
                params.push(("serviceName".into(), service.into()));
            }
        }
        "xhttp" => {
            let xhttp = stream.and_then(|stream| stream.get("xhttpSettings"));
            if let Some(path) = text(xhttp, "path") {
                params.push(("path".into(), path.into()));
            }
            if let Some(mode) = text(xhttp, "mode") {
                params.push(("mode".into(), mode.into()));
            }
        }
        _ => {}
    }

    let query = params
        .into_iter()
        .map(|(key, value)| format!("{key}={}", percent_encode(&value)))
        .collect::<Vec<_>>()
        .join("&");
    Some(format!(
        "vless://{id}@{}:{port}?{query}#{}",
        bracket(host),
        percent_encode(&inbound.name)
    ))
}

/// Base64 of newline-separated links, the shape v2rayNG and friends import.
pub fn encode_subscription(links: &[String]) -> String {
    BASE64.encode(links.join("\n"))
}

fn text<'a>(value: Option<&'a Value>, key: &str) -> Option<&'a str> {
    value
        .and_then(|value| value.get(key))
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
}

fn bracket(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sheed_store::InboundUserRecord;

    fn inbound(protocol: &str, settings: Value) -> InboundRecord {
        InboundRecord {
            id: "inbound-1".into(),
            name: "EU tcp".into(),
            protocol: protocol.into(),
            settings,
            enabled: true,
            generation: 1,
            nodes: vec!["node-1".into()],
            users: vec![InboundUserRecord {
                subscription_id: 7,
                credentials: json!({ "id": "11111111-1111-1111-1111-111111111111" }),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn renders_a_tls_vless_link() {
        let record = inbound(
            "vless",
            json!({
                "port": 443,
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": { "serverName": "vpn.example", "alpn": ["h2", "http/1.1"] }
                }
            }),
        );
        let link = vless_link(&record, 7, "node.example").unwrap();
        assert!(link.starts_with("vless://11111111-1111-1111-1111-111111111111@node.example:443?"));
        assert!(link.contains("encryption=none"));
        assert!(link.contains("security=tls"));
        assert!(link.contains("type=tcp"));
        assert!(link.contains("sni=vpn.example"));
        assert!(link.contains("alpn=h2%2Chttp%2F1.1"));
        assert!(link.ends_with("#EU%20tcp"));
    }

    #[test]
    fn renders_websocket_and_grpc_transports() {
        let ws = inbound(
            "vless",
            json!({
                "port": 8443,
                "streamSettings": {
                    "network": "ws",
                    "security": "none",
                    "wsSettings": { "path": "/ray", "headers": { "Host": "cdn.example" } }
                }
            }),
        );
        let link = vless_link(&ws, 7, "1.2.3.4").unwrap();
        assert!(link.contains("type=ws"));
        assert!(link.contains("path=%2Fray"));
        assert!(link.contains("host=cdn.example"));

        let grpc = inbound(
            "vless",
            json!({
                "port": 443,
                "streamSettings": {
                    "network": "grpc",
                    "security": "none",
                    "grpcSettings": { "serviceName": "svc" }
                }
            }),
        );
        assert!(
            vless_link(&grpc, 7, "1.2.3.4")
                .unwrap()
                .contains("serviceName=svc")
        );
    }

    #[test]
    fn skips_inbounds_without_a_client_or_port() {
        let mut record = inbound("vless", json!({ "port": 443 }));
        assert!(vless_link(&record, 99, "h").is_none());
        record.settings = json!({});
        assert!(vless_link(&record, 7, "h").is_none());
        record.settings = json!({ "port": 443 });
        record.protocol = "wireguard".into();
        assert!(vless_link(&record, 7, "h").is_none());
    }

    #[test]
    fn encodes_the_subscription_body() {
        let body = encode_subscription(&["vless://a".into(), "vless://b".into()]);
        let decoded = BASE64.decode(body).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "vless://a\nvless://b");
    }
}
