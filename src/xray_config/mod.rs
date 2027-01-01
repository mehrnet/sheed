//! Shared Xray settings, validation, and client/server stream rendering.
//!
//! Both the panel (validation, share links, client outbounds) and the node
//! (server configs) use these types so transport, TLS/REALITY, FinalMask, and
//! mux fields cannot drift between what the panel advertises and what the node
//! serves.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use curve25519_dalek::montgomery::MontgomeryPoint;
use serde_json::{Map, Value, json};

mod model;
mod parse;
mod stream;

pub use model::*;
pub use parse::parse_settings;

#[cfg(test)]
mod tests;

pub const SUPPORTED_PROTOCOLS: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "socks",
    "http",
    "mixed",
];

/// Protocols that can opt into the Xray core with `settings.engine = "xray"`.
pub const ENGINE_PROTOCOLS: &[&str] = &["trojan", "shadowsocks", "socks", "http", "mixed"];

/// Whether this inbound should be served by the generic Xray core.
pub fn uses_xray_engine(protocol: &str, settings: &Value) -> bool {
    if matches!(protocol, "vless" | "vmess") {
        return true;
    }
    if !ENGINE_PROTOCOLS.contains(&protocol) {
        return false;
    }
    settings
        .get("engine")
        .and_then(Value::as_str)
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("xray"))
}

/// String-settings convenience for node filters.
pub fn uses_xray_engine_str(protocol: &str, settings: &str) -> bool {
    serde_json::from_str::<Value>(settings)
        .ok()
        .is_some_and(|settings| uses_xray_engine(protocol, &settings))
}

/// Whether a standard share link can faithfully represent this Xray-engine
/// inbound. Exotic transports or unsupported protocol transports require the
/// Xray JSON subscription format instead.
pub fn link_representable(protocol: &str, settings: &Value) -> bool {
    if !uses_xray_engine(protocol, settings) {
        return true;
    }
    let Ok(cfg) = parse_settings(protocol, settings) else {
        return false;
    };
    let shaped = cfg.finalmask.is_some() || cfg.fragment.is_some() || cfg.noises.is_some();
    let advanced_tls = cfg.tls.insecure
        || !cfg.tls.alpn.is_empty()
        || cfg.tls.fingerprint.is_some()
        || cfg.tls.ech_config_list.is_some()
        || cfg.tls.ech_force_query.is_some()
        || cfg.tls.pinned_peer_cert_sha256.is_some()
        || !cfg.tls.verify_peer_cert_by_name.is_empty()
        || cfg.tls.cipher_suites.is_some();
    match protocol {
        "shadowsocks" => {
            !shaped
                && match (cfg.network, cfg.security) {
                    (XrayNetwork::Tcp, XraySecurity::None) => true,
                    (XrayNetwork::Ws, XraySecurity::None) => true,
                    (XrayNetwork::Ws, XraySecurity::Tls) => !advanced_tls,
                    _ => false,
                }
        }
        "socks" | "http" | "mixed" => {
            !shaped && cfg.network == XrayNetwork::Tcp && cfg.security == XraySecurity::None
        }
        _ => cfg.network != XrayNetwork::Xdrive,
    }
}

/// Validate a panel-owned VLESS/VMess credential and return its UUID.
pub fn validate_user(credentials: &Value) -> Result<String, String> {
    let uuid = credentials
        .get("uuid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "user needs credentials.uuid".to_owned())?;
    if !valid_uuid(uuid) {
        return Err("credentials.uuid must be a standard UUID".into());
    }
    Ok(uuid.to_owned())
}

pub fn valid_uuid(value: &str) -> bool {
    if value.len() != 36 {
        return false;
    }
    for (index, ch) in value.chars().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if ch != '-' {
                    return false;
                }
            }
            _ => {
                if !ch.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

/// Derive the REALITY public key from a base64url X25519 private key.
pub fn public_key(private_key: &str) -> Option<String> {
    let decoded = URL_SAFE_NO_PAD.decode(private_key.trim()).ok()?;
    let secret: [u8; 32] = decoded.try_into().ok()?;
    let public = MontgomeryPoint::mul_base_clamped(secret).to_bytes();
    Some(URL_SAFE_NO_PAD.encode(public))
}

/// Generate a new base64url X25519 private key for REALITY.
pub fn generate_private_key() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Generate a random REALITY short id (8 bytes / 16 hex chars).
pub fn generate_short_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

impl XraySettings {
    /// Compact normalized FinalMask JSON for the `fm` share-link parameter.
    pub fn finalmask_link(&self) -> Option<String> {
        self.finalmask
            .as_ref()
            .and_then(crate::xray_finalmask::client_view)
            .map(|mask| crate::xray_finalmask::compact(&mask))
    }

    /// Legacy fragment link parameter (`length,interval,packets`).
    pub fn legacy_fragment_link(&self) -> Option<String> {
        crate::xray_finalmask::legacy_fragment_link(self.fragment.as_ref())
    }
}

fn mux_values(mux: &XrayMux) -> Value {
    let mut map = Map::new();
    map.insert("enabled".into(), Value::Bool(true));
    if let Some(concurrency) = mux.concurrency {
        map.insert("concurrency".into(), json!(concurrency));
    }
    if let Some(concurrency) = mux.xudp_concurrency {
        map.insert("xudpConcurrency".into(), json!(concurrency));
    }
    if let Some(mode) = &mux.xudp_proxy_udp_443 {
        map.insert("xudpProxyUDP443".into(), Value::String(mode.clone()));
    }
    Value::Object(map)
}

/// Build the primary Xray outbound plus any fragment/noise dialer outbounds.
pub fn client_outbounds(
    protocol: &str,
    settings: &XraySettings,
    credentials: &Value,
    address: &str,
    port: u16,
    remark: &str,
) -> Result<Vec<Value>, String> {
    let stream = settings.client_stream_settings()?;
    let mut outbound_settings = Map::new();
    outbound_settings.insert("address".into(), Value::String(address.to_owned()));
    outbound_settings.insert("port".into(), json!(port));
    let outbound_protocol = match protocol {
        "vless" => {
            let uuid = validate_user(credentials)?;
            outbound_settings.insert("id".into(), Value::String(uuid));
            outbound_settings.insert(
                "encryption".into(),
                Value::String(settings.encryption.clone()),
            );
            if let Some(flow) = &settings.flow {
                outbound_settings.insert("flow".into(), Value::String(flow.clone()));
            }
            "vless"
        }
        "vmess" => {
            let uuid = validate_user(credentials)?;
            outbound_settings.insert("id".into(), Value::String(uuid));
            outbound_settings.insert(
                "security".into(),
                Value::String(settings.vmess_security.clone()),
            );
            "vmess"
        }
        "trojan" => {
            let password = credentials
                .get("password")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| "user needs credentials.password".to_owned())?;
            outbound_settings.insert("password".into(), Value::String(password.to_owned()));
            if let Some(flow) = &settings.flow {
                outbound_settings.insert("flow".into(), Value::String(flow.clone()));
            }
            "trojan"
        }
        "shadowsocks" => {
            let method = settings
                .shadowsocks_method
                .as_deref()
                .ok_or_else(|| "Shadowsocks settings need method".to_owned())?;
            let server_psk = settings
                .shadowsocks_server_psk
                .as_deref()
                .ok_or_else(|| "Shadowsocks settings need server_psk".to_owned())?;
            let user_psk = credentials
                .get("u_psk")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| "user needs credentials.u_psk".to_owned())?;
            outbound_settings.insert("method".into(), Value::String(method.to_owned()));
            outbound_settings.insert(
                "password".into(),
                Value::String(format!("{server_psk}:{user_psk}")),
            );
            "shadowsocks"
        }
        "socks" | "http" | "mixed" => {
            if settings.proxy_auth_userpass {
                let username = credentials
                    .get("username")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| "user needs credentials.username".to_owned())?;
                let password = credentials
                    .get("password")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| "user needs credentials.password".to_owned())?;
                outbound_settings.insert("user".into(), Value::String(username.to_owned()));
                outbound_settings.insert("pass".into(), Value::String(password.to_owned()));
            }
            if protocol == "mixed" {
                "socks"
            } else {
                protocol
            }
        }
        other => return Err(format!("unsupported Xray protocol {other}")),
    };
    let mut outbound = json!({
        "tag": remark.trim(),
        "protocol": outbound_protocol,
        "settings": Value::Object(outbound_settings),
        "streamSettings": stream,
    });
    if let Some(mux) = &settings.mux {
        if mux.enabled {
            outbound["mux"] = mux_values(mux);
        }
    } else if settings.network == XrayNetwork::Xdrive {
        outbound["mux"] = json!({"enabled": true});
    }
    let mut outbounds = vec![outbound];
    if let Some(dialer) =
        crate::xray_finalmask::dialer_outbound(settings.fragment.as_ref(), settings.noises.as_ref())
    {
        outbounds.push(dialer);
    }
    Ok(outbounds)
}

/// Build the primary client Xray outbound for one Xray-engine user.
pub fn client_outbound(
    protocol: &str,
    settings: &XraySettings,
    credentials: &Value,
    address: &str,
    port: u16,
    remark: &str,
) -> Result<Value, String> {
    client_outbounds(protocol, settings, credentials, address, port, remark)?
        .into_iter()
        .next()
        .ok_or_else(|| "Xray outbound builder returned no outbound".to_owned())
}
