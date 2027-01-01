//! Parsing and validation for shared Xray settings.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value, json};

use super::model::*;
use super::public_key;

type ParseResult<T> = Result<T, String>;

fn field<'a>(object: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|key| object.get(*key))
}

pub fn parse_settings(protocol: &str, settings: &Value) -> ParseResult<XraySettings> {
    if !super::SUPPORTED_PROTOCOLS.contains(&protocol) {
        return Err(format!("unsupported Xray protocol {protocol}"));
    }
    let normalized = normalize_legacy_ws(protocol, settings)?;
    let object = normalized
        .as_object()
        .ok_or_else(|| "Xray settings must be a JSON object".to_owned())?;
    let listen =
        optional_string(object, &["listen"], "listen")?.unwrap_or_else(|| "0.0.0.0".into());
    validate_listen(&listen, "listen")?;
    let port = required_port(object, "port", "port")?;
    let client_host = optional_string(object, &["client_host", "clientHost"], "client_host")?;
    if let Some(host) = &client_host {
        validate_host(host, "client_host")?;
    }
    let client_port = optional_u16(object, &["client_port", "clientPort"], "client_port")?;
    let network = parse_network(object)?;
    let security = parse_security(object)?;
    let flow = parse_flow(object, network, security)?;
    let sni = optional_string_or_first(object, &["sni"], "sni")?;
    if let Some(sni) = &sni {
        validate_host(sni, "sni")?;
    }
    let vmess_security = parse_vmess_security(object)?;
    let tls = parse_tls(object)?;
    let reality = parse_reality(object)?;
    let ws = parse_ws(object, "ws")?;
    let httpupgrade = parse_httpupgrade(object, network)?;
    let grpc = parse_grpc(object, network)?;
    let xhttp = parse_xhttp(object)?;
    let xdrive = parse_xdrive(object)?;
    let quic = parse_quic(object)?;
    let kcp = parse_kcp(object, network)?;
    let h2 = parse_h2(object, network)?;
    let tcp = parse_tcp(object, network)?;
    let mux = parse_mux(object)?;
    let sockopt = parse_sockopt(object)?;
    let finalmask = match field(object, &["finalmask"]) {
        None | Some(Value::Null) => None,
        Some(value) => {
            let normalized = crate::xray_finalmask::normalize(value)
                .map_err(|error| format!("finalmask: {error}"))?;
            normalized
                .as_object()
                .is_some_and(|object| !object.is_empty())
                .then_some(normalized)
        }
    };
    let (fragment, noises) = crate::xray_finalmask::legacy_dialer(&normalized)?;
    let (encryption, decryption) = parse_vless_encryption(protocol, object)?;
    if flow.is_some()
        && security == XraySecurity::Tls
        && tls.cert_pem.is_none()
        && tls.key_pem.is_none()
        && tls.cert.is_none()
        && tls.key.is_none()
    {
        return Err(
            "xtls-rprx-vision over tls requires node TLS certificates; external TLS termination is not supported with vision"
                .into(),
        );
    }
    if security == XraySecurity::Reality {
        if reality.dest.is_empty()
            || reality.server_names.is_empty()
            || reality.private_key.is_empty()
            || reality.short_ids.is_empty()
        {
            return Err(
                "REALITY settings need dest, server_names, private_key, and short_ids".into(),
            );
        }
        if public_key(&reality.private_key).is_none() {
            return Err("REALITY private_key must be 32-byte base64url".into());
        }
    }
    if security == XraySecurity::Tls {
        let pem = tls.cert_pem.is_some() || tls.key_pem.is_some();
        let paths = tls.cert.is_some() || tls.key.is_some();
        if pem != (tls.cert_pem.is_some() && tls.key_pem.is_some())
            || (pem && (tls.cert_pem.is_none() || tls.key_pem.is_none()))
        {
            return Err("tls cert_pem and key_pem must be set together".into());
        }
        if paths && (tls.cert.is_none() || tls.key.is_none()) {
            return Err("tls cert and key must be set together".into());
        }
    }
    let mut shadowsocks_method = None;
    let mut shadowsocks_server_psk = None;
    let mut proxy_auth_userpass = false;
    let mut proxy_udp = true;
    match protocol {
        "shadowsocks" => {
            let method = optional_string(object, &["method"], "method")?
                .ok_or_else(|| "Shadowsocks settings need method".to_owned())?;
            let server_psk = optional_string(object, &["server_psk", "serverPsk"], "server_psk")?
                .ok_or_else(|| "Shadowsocks settings need server_psk".to_owned())?;
            shadowsocks_method = Some(method);
            shadowsocks_server_psk = Some(server_psk);
        }
        "socks" | "http" | "mixed" => {
            let auth = optional_string(object, &["auth"], "auth")?.unwrap_or_else(|| "none".into());
            if !matches!(auth.as_str(), "none" | "userpass") {
                return Err("auth must be none or userpass".into());
            }
            proxy_auth_userpass = auth == "userpass";
            if let Some(value) = field(object, &["udp"]) {
                proxy_udp = value
                    .as_bool()
                    .ok_or_else(|| "udp must be boolean".to_owned())?;
            }
        }
        _ => {}
    }
    Ok(XraySettings {
        listen,
        port,
        client_host,
        client_port,
        network,
        security,
        flow,
        sni,
        vmess_security,
        tls,
        reality,
        ws,
        httpupgrade,
        grpc,
        xhttp,
        xdrive,
        quic,
        kcp,
        h2,
        tcp,
        mux,
        sockopt,
        finalmask,
        fragment,
        noises,
        encryption,
        decryption,
        shadowsocks_method,
        shadowsocks_server_psk,
        proxy_auth_userpass,
        proxy_udp,
    })
}

fn parse_network(object: &Map<String, Value>) -> ParseResult<XrayNetwork> {
    let Some(value) = field(object, &["network"]) else {
        return Ok(XrayNetwork::Tcp);
    };
    let raw = value
        .as_str()
        .ok_or_else(|| "network must be a string".to_owned())?
        .trim()
        .to_ascii_lowercase();
    match raw.as_str() {
        "tcp" | "raw" => Ok(XrayNetwork::Tcp),
        "ws" | "websocket" => Ok(XrayNetwork::Ws),
        "httpupgrade" => Ok(XrayNetwork::HttpUpgrade),
        "grpc" | "gun" => Ok(XrayNetwork::Grpc),
        "xhttp" | "splithttp" => Ok(XrayNetwork::Xhttp),
        "xdrive" => Ok(XrayNetwork::Xdrive),
        "quic" => Ok(XrayNetwork::Quic),
        "kcp" | "mkcp" => Ok(XrayNetwork::Kcp),
        "h2" | "http" => Ok(XrayNetwork::H2),
        "h3" => Ok(XrayNetwork::H3),
        other => Err(format!(
            "network must be tcp, ws, httpupgrade, grpc, xhttp, xdrive, quic, kcp, h2, or h3, got {other}"
        )),
    }
}

fn parse_security(object: &Map<String, Value>) -> ParseResult<XraySecurity> {
    let Some(value) = field(object, &["security"]) else {
        return Ok(XraySecurity::None);
    };
    let raw = value
        .as_str()
        .ok_or_else(|| "security must be a string".to_owned())?
        .trim()
        .to_ascii_lowercase();
    match raw.as_str() {
        "none" | "" => Ok(XraySecurity::None),
        "tls" => Ok(XraySecurity::Tls),
        "reality" => Ok(XraySecurity::Reality),
        other => Err(format!(
            "security must be none, tls, or reality, got {other}"
        )),
    }
}

fn parse_flow(
    object: &Map<String, Value>,
    network: XrayNetwork,
    security: XraySecurity,
) -> ParseResult<Option<String>> {
    let Some(flow) = optional_string(object, &["flow"], "flow")? else {
        return Ok(None);
    };
    if flow.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    if flow != "xtls-rprx-vision" {
        return Err("flow must be xtls-rprx-vision".into());
    }
    if network != XrayNetwork::Tcp || !matches!(security, XraySecurity::Tls | XraySecurity::Reality)
    {
        return Err("xtls-rprx-vision requires tcp transport and tls or reality".into());
    }
    Ok(Some(flow))
}

fn parse_vmess_security(object: &Map<String, Value>) -> ParseResult<String> {
    let value = optional_string(
        object,
        &["vmess_security", "vmessSecurity"],
        "vmess_security",
    )?
    .unwrap_or_else(|| "auto".into())
    .to_ascii_lowercase();
    if !matches!(
        value.as_str(),
        "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero"
    ) {
        return Err(
            "vmess_security must be auto, aes-128-gcm, chacha20-poly1305, none, or zero".into(),
        );
    }
    Ok(value)
}

fn parse_vless_encryption(
    protocol: &str,
    object: &Map<String, Value>,
) -> ParseResult<(String, String)> {
    if protocol != "vless" {
        return Ok(("none".into(), "none".into()));
    }
    let encryption = optional_string(
        object,
        &["encryption", "vless_encryption", "vlessEncryption"],
        "encryption",
    )?
    .unwrap_or_else(|| "none".into());
    let decryption = optional_string(
        object,
        &["decryption", "vless_decryption", "vlessDecryption"],
        "decryption",
    )?
    .unwrap_or_else(|| "none".into());
    for (label, value) in [("encryption", &encryption), ("decryption", &decryption)] {
        if value.len() > 1024
            || value
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(format!("{label} must be a single token without whitespace"));
        }
    }
    if decryption != "none" && encryption == "none" {
        return Err("'encryption' key must be provided when decryption is set".into());
    }
    Ok((encryption, decryption))
}

fn normalize_legacy_ws(protocol: &str, settings: &Value) -> ParseResult<Value> {
    if !matches!(protocol, "trojan" | "shadowsocks") || settings.get("network").is_some() {
        return Ok(settings.clone());
    }
    let Some(ws) = crate::control::ws_transport(settings) else {
        return Ok(settings.clone());
    };
    if settings.get("transport").and_then(Value::as_str) == Some("tcp") {
        return Ok(settings.clone());
    }
    ws.validate().map_err(|error| error.to_string())?;
    let mut out = settings.clone();
    let object = out
        .as_object_mut()
        .ok_or_else(|| "Xray settings must be a JSON object".to_owned())?;
    object.insert("network".into(), json!("ws"));
    object.insert(
        "security".into(),
        json!(if ws.tls { "tls" } else { "none" }),
    );
    if object.get("listen").is_none() && !ws.listen.trim().is_empty() {
        object.insert("listen".into(), json!(ws.listen));
    }
    if object.get("client_host").is_none() {
        let host = ws
            .client_host
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(ws.host.trim());
        object.insert("client_host".into(), json!(host));
    }
    object.insert("client_port".into(), json!(ws.client_port));
    if ws.tls && object.get("tls").is_none() {
        object.insert("tls".into(), json!({"server_name": ws.host}));
    }
    object.insert("ws".into(), json!({"host": ws.host, "path": ws.path}));
    Ok(out)
}

fn parse_tls(object: &Map<String, Value>) -> ParseResult<XrayTls> {
    let Some(value) = field(object, &["tls", "tlsSettings", "tls_settings"]) else {
        return Ok(XrayTls::default());
    };
    if value.is_null() {
        return Ok(XrayTls::default());
    }
    let tls = value
        .as_object()
        .ok_or_else(|| "tls must be a JSON object".to_owned())?;
    let mut out = XrayTls {
        server_name: optional_string_or_first(
            tls,
            &["server_name", "serverName", "sni"],
            "tls.server_name",
        )?,
        cert_pem: optional_text(tls, &["cert_pem", "certPem"], "tls.cert_pem")?,
        key_pem: optional_text(tls, &["key_pem", "keyPem"], "tls.key_pem")?,
        cert: optional_string(tls, &["cert"], "tls.cert")?,
        key: optional_string(tls, &["key"], "tls.key")?,
        alpn: parse_alpn(tls)?,
        insecure: optional_bool(
            tls,
            &[
                "insecure",
                "allow_insecure",
                "allowInsecure",
                "allowinsecure",
            ],
            "tls.insecure",
        )?
        .unwrap_or(false),
        fingerprint: optional_token(tls, &["fingerprint", "fp"], "tls.fingerprint", 128)?,
        ech_config_list: optional_text(
            tls,
            &["ech_config_list", "echConfigList", "ech"],
            "tls.ech_config_list",
        )?,
        ech_force_query: parse_ech_query(tls)?,
        pinned_peer_cert_sha256: optional_token(
            tls,
            &["pinned_peer_cert_sha256", "pinnedPeerCertSha256"],
            "tls.pinned_peer_cert_sha256",
            256,
        )?,
        verify_peer_cert_by_name: parse_verify_names(tls)?,
        cipher_suites: optional_string(
            tls,
            &["cipher_suites", "cipherSuites"],
            "tls.cipher_suites",
        )?,
    };
    if let Some(server_name) = &out.server_name {
        validate_host(server_name, "tls.server_name")?;
    }
    for (value, label) in [(&out.cert, "tls.cert"), (&out.key, "tls.key")] {
        if let Some(value) = value
            && value.chars().any(char::is_control)
        {
            return Err(format!("{label} contains control characters"));
        }
    }
    if let Some(value) = &out.ech_config_list
        && (value.chars().any(char::is_control) || value.contains(' '))
    {
        return Err("tls.ech_config_list must not contain whitespace or control".into());
    }
    if let Some(value) = &out.cipher_suites
        && value.chars().any(char::is_control)
    {
        return Err("tls.cipher_suites must not contain control characters".into());
    }
    Ok(out)
}

fn parse_alpn(tls: &Map<String, Value>) -> ParseResult<Vec<String>> {
    let Some(value) = field(tls, &["alpn", "alpn_list", "alpnList"]) else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    if let Some(text) = value.as_str() {
        items.extend(
            text.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned),
        );
    } else if let Some(array) = value.as_array() {
        for item in array {
            let item = item
                .as_str()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| "tls.alpn entries must be non-empty strings".to_owned())?;
            items.push(item.to_owned());
        }
    } else {
        return Err("tls.alpn must be an array of strings".into());
    }
    for item in &items {
        if item.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            return Err("tls.alpn entries must not contain whitespace or control".into());
        }
    }
    Ok(items)
}

fn parse_ech_query(tls: &Map<String, Value>) -> ParseResult<Option<String>> {
    let Some(value) = optional_string(
        tls,
        &["ech_force_query", "echForceQuery", "ech_query_strategy"],
        "tls.ech_force_query",
    )?
    else {
        return Ok(None);
    };
    let lower = value.to_ascii_lowercase();
    if !matches!(lower.as_str(), "none" | "half" | "full") {
        return Err("tls.ech_force_query must be none, half, or full".into());
    }
    Ok(Some(lower))
}

fn parse_verify_names(tls: &Map<String, Value>) -> ParseResult<Vec<String>> {
    let Some(value) = field(tls, &["verify_peer_cert_by_name", "verifyPeerCertByName"]) else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    if let Some(text) = value.as_str() {
        for item in text
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
        {
            validate_host(item, "tls.verify_peer_cert_by_name")?;
            names.push(item.to_owned());
        }
    } else if let Some(items) = value.as_array() {
        for item in items {
            let item = item
                .as_str()
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .ok_or_else(|| "tls.verify_peer_cert_by_name entries must be strings".to_owned())?;
            validate_host(item, "tls.verify_peer_cert_by_name")?;
            names.push(item.to_owned());
        }
    } else {
        return Err("tls.verify_peer_cert_by_name must be an array or string".into());
    }
    Ok(names)
}

fn parse_reality(object: &Map<String, Value>) -> ParseResult<XrayReality> {
    let Some(value) = field(object, &["reality", "realitySettings", "reality_settings"]) else {
        return Ok(XrayReality::default());
    };
    if value.is_null() {
        return Ok(XrayReality::default());
    }
    let reality = value
        .as_object()
        .ok_or_else(|| "reality must be a JSON object".to_owned())?;
    let dest = optional_string(reality, &["dest", "target"], "reality.dest")?.unwrap_or_default();
    if !dest.is_empty() {
        validate_dest(&dest)?;
    }
    let server_names = parse_reality_names(reality)?;
    let private_key = optional_string(
        reality,
        &["private_key", "privateKey"],
        "reality.private_key",
    )?
    .unwrap_or_default();
    if !private_key.is_empty() && public_key(&private_key).is_none() {
        return Err("reality.private_key must be 32-byte base64url".into());
    }
    let short_ids = parse_reality_short_ids(reality)?;
    let fingerprint = optional_token(reality, &["fingerprint", "fp"], "reality.fingerprint", 128)?
        .unwrap_or_else(|| "chrome".into());
    let spider_x = optional_string(reality, &["spider_x", "spiderX", "spx"], "reality.spider_x")?
        .unwrap_or_default();
    if spider_x
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("reality.spider_x must not contain whitespace or control".into());
    }
    let mldsa65_seed = parse_mldsa65(
        reality,
        &["mldsa65_seed", "mldsa65Seed"],
        "mldsa65Seed",
        32,
        "Invalid mldsa65Seed length. Must be 32 bytes after decoding.",
    )?;
    let mldsa65_verify = parse_mldsa65(
        reality,
        &["mldsa65_verify", "mldsa65Verify"],
        "mldsa65Verify",
        1952,
        "Invalid mldsa65Verify length. Must be 1952 bytes after decoding.",
    )?;
    if mldsa65_verify.is_some() && mldsa65_seed.is_none() {
        return Err(
            "mldsa65Verify is set without mldsa65Seed. Set both (matching pair) or clear both."
                .into(),
        );
    }
    Ok(XrayReality {
        dest,
        server_names,
        private_key,
        short_ids,
        fingerprint,
        spider_x,
        mldsa65_seed,
        mldsa65_verify,
    })
}

fn parse_reality_names(reality: &Map<String, Value>) -> ParseResult<Vec<String>> {
    let Some(value) = field(
        reality,
        &["server_names", "serverNames", "server_name", "serverName"],
    ) else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    if let Some(text) = value.as_str() {
        let text = text.trim();
        if !text.is_empty() {
            validate_host(text, "reality.server_names")?;
            names.push(text.to_owned());
        }
    } else if let Some(items) = value.as_array() {
        for item in items {
            let item = item
                .as_str()
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .ok_or_else(|| {
                    "reality.server_names entries must be non-empty strings".to_owned()
                })?;
            validate_host(item, "reality.server_names")?;
            names.push(item.to_owned());
        }
    } else {
        return Err("reality.server_names must be an array of strings".into());
    }
    Ok(names)
}

fn parse_reality_short_ids(reality: &Map<String, Value>) -> ParseResult<Vec<String>> {
    let Some(value) = field(reality, &["short_ids", "shortIds", "short_id", "shortId"]) else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let mut ids = Vec::new();
    if let Some(item) = value.as_str() {
        validate_short_id(item)?;
        ids.push(item.to_owned());
    } else if let Some(items) = value.as_array() {
        for item in items {
            let item = item
                .as_str()
                .map(str::trim)
                .ok_or_else(|| "reality.short_ids entries must be strings".to_owned())?;
            validate_short_id(item)?;
            ids.push(item.to_owned());
        }
    } else {
        return Err("reality.short_ids must be an array of strings".into());
    }
    Ok(ids)
}

fn parse_mldsa65(
    reality: &Map<String, Value>,
    keys: &[&str],
    field_name: &str,
    expected: usize,
    length_error: &str,
) -> ParseResult<Option<String>> {
    let Some(value) = optional_string(reality, keys, &format!("reality.{field_name}"))? else {
        return Ok(None);
    };
    let trimmed = value.trim();
    let trimmed = trimmed.trim_end_matches('=');
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|_| format!("Invalid {field_name}."))?;
    if decoded.len() != expected {
        return Err(length_error.to_owned());
    }
    Ok(Some(value))
}

fn parse_ws(object: &Map<String, Value>, key: &str) -> ParseResult<XrayWs> {
    let Some(value) = field(object, &[key, "wsSettings", "ws_settings"]) else {
        return Ok(XrayWs::default());
    };
    if value.is_null() {
        return Ok(XrayWs::default());
    }
    let ws = value
        .as_object()
        .ok_or_else(|| "ws must be a JSON object".to_owned())?;
    let host = optional_string(ws, &["host"], "ws.host")?;
    if let Some(host) = &host {
        validate_host(host, "ws.host")?;
    }
    let path = optional_string(ws, &["path"], "ws.path")?.unwrap_or_else(|| "/".into());
    validate_path(&path, "ws.path")?;
    let headers = match field(ws, &["headers", "http_headers", "httpHeaders"]) {
        Some(value) => parse_headers(value, "ws.headers")?,
        None => Vec::new(),
    };
    let heartbeat_period = optional_u64(
        ws,
        &["heartbeat_period", "heartbeatPeriod"],
        "ws.heartbeat_period",
    )?;
    let random_user_agent = optional_bool(
        ws,
        &["random_user_agent", "randomUserAgent"],
        "ws.random_user_agent",
    )?
    .unwrap_or(false);
    Ok(XrayWs {
        host,
        path,
        headers,
        heartbeat_period,
        random_user_agent,
    })
}

fn parse_httpupgrade(
    object: &Map<String, Value>,
    network: XrayNetwork,
) -> ParseResult<XrayHttpUpgrade> {
    let Some(value) = field(
        object,
        &[
            "httpupgrade",
            "http_upgrade",
            "httpupgradeSettings",
            "httpUpgradeSettings",
        ],
    ) else {
        if network == XrayNetwork::HttpUpgrade {
            let ws = parse_ws(object, "ws")?;
            return Ok(XrayHttpUpgrade {
                host: ws.host,
                path: ws.path,
                headers: ws.headers,
                random_user_agent: ws.random_user_agent,
            });
        }
        return Ok(XrayHttpUpgrade::default());
    };
    if value.is_null() {
        return Ok(XrayHttpUpgrade::default());
    }
    let upgrade = value
        .as_object()
        .ok_or_else(|| "httpupgrade must be a JSON object".to_owned())?;
    let host = optional_string(upgrade, &["host"], "httpupgrade.host")?;
    if let Some(host) = &host {
        validate_host(host, "httpupgrade.host")?;
    }
    let path =
        optional_string(upgrade, &["path"], "httpupgrade.path")?.unwrap_or_else(|| "/".into());
    validate_path(&path, "httpupgrade.path")?;
    let headers = match field(upgrade, &["headers", "http_headers", "httpHeaders"]) {
        Some(value) => parse_headers(value, "httpupgrade.headers")?,
        None => Vec::new(),
    };
    let random_user_agent = optional_bool(
        upgrade,
        &["random_user_agent", "randomUserAgent"],
        "httpupgrade.random_user_agent",
    )?
    .unwrap_or(false);
    Ok(XrayHttpUpgrade {
        host,
        path,
        headers,
        random_user_agent,
    })
}

fn parse_grpc(object: &Map<String, Value>, network: XrayNetwork) -> ParseResult<XrayGrpc> {
    let mut service_name = String::new();
    let mut authority = None;
    let mut multi_mode = false;
    let mut idle_timeout = None;
    let mut health_check_timeout = None;
    let mut permit_without_stream = false;
    let mut initial_windows_size = None;
    let mut user_agent = None;
    let mut random_user_agent = false;
    if let Some(value) = field(object, &["grpc", "grpcSettings", "grpc_settings", "gun"])
        && !value.is_null()
    {
        let grpc = value
            .as_object()
            .ok_or_else(|| "grpc must be a JSON object".to_owned())?;
        service_name =
            optional_string(grpc, &["service_name", "serviceName"], "grpc.service_name")?
                .unwrap_or_default();
        authority = optional_string(grpc, &["authority"], "grpc.authority")?;
        if let Some(authority) = &authority
            && authority
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err("grpc.authority must not contain whitespace or control".into());
        }
        multi_mode =
            optional_bool(grpc, &["multi_mode", "multiMode"], "grpc.multi_mode")?.unwrap_or(false);
        idle_timeout = optional_u64(grpc, &["idle_timeout", "idleTimeout"], "grpc.idle_timeout")?;
        health_check_timeout = optional_u64(
            grpc,
            &["health_check_timeout", "healthCheckTimeout"],
            "grpc.health_check_timeout",
        )?;
        permit_without_stream = optional_bool(
            grpc,
            &["permit_without_stream", "permitWithoutStream"],
            "grpc.permit_without_stream",
        )?
        .unwrap_or(false);
        initial_windows_size = optional_u64(
            grpc,
            &["initial_windows_size", "initialWindowsSize"],
            "grpc.initial_windows_size",
        )?;
        user_agent = optional_token(grpc, &["user_agent", "userAgent"], "grpc.user_agent", 512)?;
        if let Some(headers) = field(grpc, &["headers", "http_headers", "httpHeaders"]) {
            let parsed = parse_headers(headers, "grpc.headers")?;
            if user_agent.is_none() {
                user_agent = parsed
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
                    .map(|(_, value)| value.clone());
            }
        }
        random_user_agent = optional_bool(
            grpc,
            &["random_user_agent", "randomUserAgent"],
            "grpc.random_user_agent",
        )?
        .unwrap_or(false);
    }
    if network == XrayNetwork::Grpc && service_name.trim().is_empty() {
        return Err("grpc.service_name is required for grpc transport".into());
    }
    if service_name
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("grpc.service_name must not contain whitespace or control".into());
    }
    Ok(XrayGrpc {
        service_name,
        authority,
        multi_mode,
        idle_timeout,
        health_check_timeout,
        permit_without_stream,
        initial_windows_size,
        user_agent,
        random_user_agent,
    })
}

fn parse_xhttp(object: &Map<String, Value>) -> ParseResult<XrayXhttp> {
    let Some(value) = field(
        object,
        &[
            "xhttp",
            "splithttp",
            "xhttpSettings",
            "xhttp_settings",
            "splitHttpSettings",
        ],
    ) else {
        return Ok(XrayXhttp::default());
    };
    if value.is_null() {
        return Ok(XrayXhttp::default());
    }
    let xhttp = value
        .as_object()
        .ok_or_else(|| "xhttp must be a JSON object".to_owned())?;
    let host = optional_string(xhttp, &["host"], "xhttp.host")?;
    if let Some(host) = &host {
        validate_host(host, "xhttp.host")?;
    }
    let path = optional_string(xhttp, &["path"], "xhttp.path")?.unwrap_or_else(|| "/".into());
    validate_path(&path, "xhttp.path")?;
    let mode = parse_xhttp_mode(xhttp)?;
    let mut extra = Map::new();
    if let Some(value) = xhttp.get("extra").filter(|value| !value.is_null()) {
        let nested = value
            .as_object()
            .ok_or_else(|| "xhttp.extra must be a JSON object".to_owned())?;
        for (key, value) in nested {
            insert_xhttp_value(&mut extra, key, value, "xhttp.extra")?;
        }
    }
    for (key, value) in xhttp {
        if matches!(
            key.as_str(),
            "host"
                | "path"
                | "mode"
                | "extra"
                | "headers"
                | "http_headers"
                | "httpHeaders"
                | "random_user_agent"
                | "randomUserAgent"
        ) {
            continue;
        }
        insert_xhttp_value(&mut extra, key, value, "xhttp")?;
    }
    let headers = match field(xhttp, &["headers", "http_headers", "httpHeaders"]) {
        Some(value) => Some(parse_headers_map(value, "xhttp.headers")?),
        None => None,
    };
    if let Some(headers) = headers {
        extra.insert("headers".into(), Value::Object(headers));
    }
    let random_user_agent = optional_bool(
        xhttp,
        &["random_user_agent", "randomUserAgent"],
        "xhttp.random_user_agent",
    )?
    .unwrap_or(false);
    Ok(XrayXhttp {
        host,
        path,
        mode,
        extra,
        random_user_agent,
    })
}

fn parse_xhttp_mode(xhttp: &Map<String, Value>) -> ParseResult<Option<String>> {
    let Some(mode) = optional_string(xhttp, &["mode"], "xhttp.mode")? else {
        return Ok(Some("auto".into()));
    };
    let lower = mode.to_ascii_lowercase();
    if !matches!(
        lower.as_str(),
        "auto" | "packet-up" | "stream-up" | "stream-one"
    ) {
        return Err("xhttp.mode must be auto, packet-up, stream-up, or stream-one".into());
    }
    Ok(Some(lower))
}

fn insert_xhttp_value(
    extra: &mut Map<String, Value>,
    key: &str,
    value: &Value,
    label: &str,
) -> ParseResult<()> {
    if value.is_null() {
        return Ok(());
    }
    let Some(canonical) = xhttp_canonical_key(key) else {
        extra.insert(key.to_owned(), strip_nulls(value.clone()));
        return Ok(());
    };
    let normalized = match canonical {
        "headers" => Value::Object(parse_headers_map(value, &format!("{label}.headers"))?),
        "scMaxEachPostBytes"
        | "scMinPostsIntervalMs"
        | "xPaddingBytes"
        | "sessionIDLength"
        | "uplinkChunkSize" => match xhttp_range_value(value, &format!("{label}.{canonical}"))? {
            Some(value) => value,
            None => return Ok(()),
        },
        "noGRPCHeader" | "xPaddingObfsMode" => Value::Bool(
            value
                .as_bool()
                .ok_or_else(|| format!("{label}.{canonical} must be boolean"))?,
        ),
        "xPaddingPlacement" => xhttp_enum_value(
            value,
            &format!("{label}.{canonical}"),
            &["cookie", "header", "query", "queryInHeader"],
            true,
        )?,
        "xPaddingMethod" => xhttp_enum_value(
            value,
            &format!("{label}.{canonical}"),
            &["repeat-x", "tokenish"],
            true,
        )?,
        "sessionIDPlacement" | "seqPlacement" => xhttp_enum_value(
            value,
            &format!("{label}.{canonical}"),
            &["path", "cookie", "header", "query"],
            true,
        )?,
        "uplinkDataPlacement" => xhttp_enum_value(
            value,
            &format!("{label}.{canonical}"),
            &["body", "cookie", "header"],
            true,
        )?,
        "uplinkHTTPMethod" => {
            let text = value
                .as_str()
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .ok_or_else(|| format!("{label}.{canonical} must be a string"))?;
            if !text.chars().all(|ch| ch.is_ascii_uppercase()) {
                return Err(format!("{label}.{canonical} must be an HTTP method"));
            }
            Value::String(text.to_owned())
        }
        "xmux" => parse_xmux_value(value, &format!("{label}.xmux"))?,
        "downloadSettings" => parse_download_settings(value)?,
        "sessionIDTable" => {
            let text = xhttp_text(value, &format!("{label}.{canonical}"))?;
            if text.chars().any(char::is_control) {
                return Err(format!("{label}.{canonical} must be printable ASCII"));
            }
            Value::String(text)
        }
        "xPaddingHeader" => {
            let text = xhttp_text(value, &format!("{label}.{canonical}"))?;
            validate_header_name(&text, &format!("{label}.{canonical}"))?;
            Value::String(text)
        }
        _ => Value::String(xhttp_text(value, &format!("{label}.{canonical}"))?),
    };
    if !normalized.is_null() {
        extra.insert(canonical.to_owned(), normalized);
    }
    Ok(())
}

fn xhttp_canonical_key(key: &str) -> Option<&'static str> {
    match key {
        "headers" | "http_headers" | "httpHeaders" => Some("headers"),
        "scMaxEachPostBytes" | "sc_max_each_post_bytes" => Some("scMaxEachPostBytes"),
        "scMinPostsIntervalMs" | "sc_min_posts_interval_ms" => Some("scMinPostsIntervalMs"),
        "xPaddingBytes" | "x_padding_bytes" => Some("xPaddingBytes"),
        "xPaddingObfsMode" | "x_padding_obfs_mode" => Some("xPaddingObfsMode"),
        "xPaddingKey" | "x_padding_key" => Some("xPaddingKey"),
        "xPaddingHeader" | "x_padding_header" => Some("xPaddingHeader"),
        "xPaddingPlacement" | "x_padding_placement" => Some("xPaddingPlacement"),
        "xPaddingMethod" | "x_padding_method" => Some("xPaddingMethod"),
        "uplinkHTTPMethod" | "uplink_http_method" => Some("uplinkHTTPMethod"),
        "sessionIDPlacement" | "session_placement" | "session_id_placement" => {
            Some("sessionIDPlacement")
        }
        "sessionPlacement" => Some("sessionIDPlacement"),
        "sessionIDKey" | "session_key" | "session_id_key" | "sessionKey" => Some("sessionIDKey"),
        "sessionIDTable" | "session_id_table" => Some("sessionIDTable"),
        "sessionIDLength" | "session_id_length" => Some("sessionIDLength"),
        "seqPlacement" | "seq_placement" => Some("seqPlacement"),
        "seqKey" | "seq_key" => Some("seqKey"),
        "uplinkDataPlacement" | "uplink_data_placement" => Some("uplinkDataPlacement"),
        "uplinkDataKey" | "uplink_data_key" => Some("uplinkDataKey"),
        "uplinkChunkSize" | "uplink_chunk_size" => Some("uplinkChunkSize"),
        "noGRPCHeader" | "no_grpc_header" => Some("noGRPCHeader"),
        "xmux" => Some("xmux"),
        "downloadSettings" | "download_settings" => Some("downloadSettings"),
        _ => None,
    }
}

fn xhttp_text(value: &Value, label: &str) -> ParseResult<String> {
    let text = value
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| format!("{label} must be a non-empty string"))?;
    if text.chars().any(char::is_control) {
        return Err(format!("{label} must not contain control characters"));
    }
    Ok(text.to_owned())
}

fn xhttp_range_value(value: &Value, label: &str) -> ParseResult<Option<Value>> {
    let text = if let Some(text) = value.as_str() {
        text.trim().to_owned()
    } else if let Some(number) = value.as_u64() {
        number.to_string()
    } else {
        return Err(format!("{label} must be an integer or range"));
    };
    if text.is_empty() {
        return Ok(None);
    }
    validate_numeric_range(&text, label)?;
    Ok(Some(Value::String(text)))
}

fn validate_numeric_range(text: &str, label: &str) -> ParseResult<()> {
    let parts: Vec<&str> = text.split('-').collect();
    if parts.is_empty()
        || parts.len() > 2
        || parts.iter().any(|part| {
            part.is_empty() || part.len() > 16 || !part.chars().all(|ch| ch.is_ascii_digit())
        })
    {
        return Err(format!("{label} must be a number or range like 5-10"));
    }
    Ok(())
}

fn xhttp_enum_value(
    value: &Value,
    label: &str,
    choices: &[&str],
    allow_empty: bool,
) -> ParseResult<Value> {
    let text = value
        .as_str()
        .map(str::trim)
        .ok_or_else(|| format!("{label} must be a string"))?;
    if text.is_empty() && allow_empty {
        return Ok(Value::Null);
    }
    if !choices.contains(&text) {
        return Err(format!("{label} must be one of {}", choices.join(", ")));
    }
    Ok(Value::String(text.to_owned()))
}

fn parse_xmux_value(value: &Value, label: &str) -> ParseResult<Value> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("{label} must be a JSON object"))?;
    let mut out = Map::new();
    let ranges = [
        ("maxConcurrency", &["maxConcurrency", "max_concurrency"][..]),
        ("maxConnections", &["maxConnections", "max_connections"][..]),
        (
            "cMaxReuseTimes",
            &["cMaxReuseTimes", "c_max_reuse_times"][..],
        ),
        (
            "hMaxReusableSecs",
            &["hMaxReusableSecs", "h_max_reusable_secs"][..],
        ),
        (
            "hMaxRequestTimes",
            &["hMaxRequestTimes", "h_max_request_times"][..],
        ),
    ];
    for (name, aliases) in ranges {
        if let Some(found) = field(object, aliases) {
            if found.is_null() {
                continue;
            }
            let text = if let Some(text) = found.as_str() {
                text.trim().to_owned()
            } else if let Some(number) = found.as_u64() {
                number.to_string()
            } else {
                return Err(format!("{label}.{name} must be an integer or range"));
            };
            if text.is_empty() {
                continue;
            }
            validate_numeric_range(&text, &format!("{label}.{name}"))?;
            out.insert(name.into(), Value::String(text));
        }
    }
    if let Some(found) = field(object, &["hKeepAlivePeriod", "h_keep_alive_period"]) {
        if !found.is_null() {
            let number = found
                .as_i64()
                .or_else(|| {
                    found
                        .as_str()
                        .and_then(|text| text.trim().parse::<i64>().ok())
                })
                .filter(|value| *value >= 0)
                .ok_or_else(|| {
                    format!("{label}.hKeepAlivePeriod must be a non-negative integer")
                })?;
            out.insert("hKeepAlivePeriod".into(), json!(number));
        }
    }
    for (key, value) in object {
        if value.is_null() {
            continue;
        }
        let known = ranges
            .iter()
            .any(|(_, aliases)| aliases.contains(&key.as_str()))
            || matches!(key.as_str(), "hKeepAlivePeriod" | "h_keep_alive_period");
        if !known {
            out.insert(key.clone(), strip_nulls(value.clone()));
        }
    }
    Ok(Value::Object(out))
}

fn parse_download_settings(value: &Value) -> ParseResult<Value> {
    let object = value
        .as_object()
        .ok_or_else(|| "xhttp downloadSettings must be a JSON object".to_owned())?;
    let address = optional_string(object, &["address"], "downloadSettings.address")?
        .ok_or_else(|| "downloadSettings needs address".to_owned())?;
    validate_host(&address, "downloadSettings.address")?;
    let port = required_port(object, "port", "downloadSettings.port")?;
    let mut nested = Map::new();
    nested.insert("port".into(), json!(port));
    for (key, value) in object {
        let target = match key.as_str() {
            "address" | "port" => continue,
            "network" | "security" | "sni" | "vmess_security" | "flow" | "finalmask"
            | "sockopt" | "fragment" | "noise" | "fragment_settings" | "noise_settings" => {
                key.clone()
            }
            "tls" | "tlsSettings" => "tls".into(),
            "reality" | "realitySettings" => "reality".into(),
            "ws" | "wsSettings" => "ws".into(),
            "httpupgrade" | "httpupgradeSettings" => "httpupgrade".into(),
            "grpc" | "grpcSettings" => "grpc".into(),
            "xhttp" | "xhttpSettings" => "xhttp".into(),
            "xdrive" | "xdriveSettings" => "xdrive".into(),
            "h2" | "http" | "http2" | "h2Settings" | "httpSettings" => "h2".into(),
            "tcp" | "raw" | "tcpSettings" | "rawSettings" => "tcp".into(),
            "sockopt" => "sockopt".into(),
            _ => continue,
        };
        if key == "tlsSettings" || key == "tls" {
            nested.entry("tls".to_owned()).or_insert(value.clone());
        } else {
            nested.entry(target).or_insert(value.clone());
        }
    }
    let parsed = parse_settings("vless", &Value::Object(nested))?;
    let stream = parsed.client_stream_settings()?;
    let mut out = Map::new();
    out.insert("address".into(), Value::String(address));
    out.insert("port".into(), json!(port));
    if let Some(stream) = stream.as_object() {
        for (key, value) in stream {
            out.insert(key.clone(), value.clone());
        }
    }
    Ok(Value::Object(out))
}

fn parse_xdrive(object: &Map<String, Value>) -> ParseResult<XrayXdrive> {
    let Some(value) = field(object, &["xdrive", "xdrive_settings", "xdriveSettings"]) else {
        return Ok(XrayXdrive::default());
    };
    if value.is_null() {
        return Ok(XrayXdrive::default());
    }
    let xdrive = value
        .as_object()
        .ok_or_else(|| "xdrive must be a JSON object".to_owned())?;
    let mut out = Map::new();
    for (canonical, aliases, kind) in [
        (
            "remoteFolder",
            &["remoteFolder", "remote_folder"][..],
            "string",
        ),
        ("service", &["service"][..], "string"),
        ("secrets", &["secrets"][..], "strings"),
        (
            "segmentBytes",
            &["segmentBytes", "segment_bytes"][..],
            "int",
        ),
        (
            "flushIntervalMs",
            &["flushIntervalMs", "flush_interval_ms"][..],
            "int",
        ),
        (
            "pollIntervalMs",
            &["pollIntervalMs", "poll_interval_ms"][..],
            "int",
        ),
        (
            "maxPollIntervalMs",
            &["maxPollIntervalMs", "max_poll_interval_ms"][..],
            "int",
        ),
        (
            "sessionTtlSeconds",
            &["sessionTtlSeconds", "session_ttl_seconds"][..],
            "int",
        ),
        ("concurrency", &["concurrency"][..], "int"),
        (
            "eagerWindowMs",
            &["eagerWindowMs", "eager_window_ms"][..],
            "int",
        ),
        (
            "holeTimeoutMs",
            &["holeTimeoutMs", "hole_timeout_ms"][..],
            "int",
        ),
        ("template", &["template"][..], "object"),
        ("s3", &["s3"][..], "object"),
        ("xmux", &["xmux"][..], "xmux"),
    ] {
        let Some(found) = field(xdrive, aliases) else {
            continue;
        };
        if found.is_null() {
            continue;
        }
        let normalized = match kind {
            "string" => Value::String(xhttp_text(found, &format!("xdrive.{canonical}"))?),
            "strings" => parse_string_array(found, &format!("xdrive.{canonical}"))?,
            "int" => Value::Number(
                found
                    .as_u64()
                    .ok_or_else(|| format!("xdrive.{canonical} must be a non-negative integer"))?
                    .into(),
            ),
            "object" => {
                let map = found
                    .as_object()
                    .ok_or_else(|| format!("xdrive.{canonical} must be a JSON object"))?;
                strip_nulls(Value::Object(map.clone()))
            }
            "xmux" => parse_xmux_value(found, "xdrive.xmux")?,
            _ => unreachable!(),
        };
        out.insert(canonical.into(), normalized);
    }
    Ok(XrayXdrive { settings: out })
}

fn parse_quic(object: &Map<String, Value>) -> ParseResult<XrayQuic> {
    let Some(value) = field(object, &["quic", "quic_settings", "quicSettings"]) else {
        return Ok(XrayQuic::default());
    };
    if value.is_null() {
        return Ok(XrayQuic::default());
    }
    let quic = value
        .as_object()
        .ok_or_else(|| "quic must be a JSON object".to_owned())?;
    let security = optional_string(
        quic,
        &["security", "quic_security", "quicSecurity", "host"],
        "quic.security",
    )?;
    if let Some(security) = &security {
        if security
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err("quic.security must not contain whitespace or control".into());
        }
    }
    let key = optional_string(quic, &["key", "quic_key", "quicKey", "path"], "quic.key")?;
    if let Some(key) = &key
        && key.chars().any(char::is_control)
    {
        return Err("quic.key must not contain control characters".into());
    }
    let header_type = match field(quic, &["header_type", "headerType"]) {
        Some(value) => value
            .as_str()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "quic.header_type must be a string".to_owned())?
            .to_owned(),
        None => match quic.get("header").and_then(Value::as_object) {
            Some(header) => header
                .get("type")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("none")
                .to_owned(),
            None => "none".to_owned(),
        },
    };
    if header_type
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("quic.header_type must not contain whitespace or control".into());
    }
    Ok(XrayQuic {
        security,
        key,
        header_type,
    })
}

fn parse_kcp(object: &Map<String, Value>, network: XrayNetwork) -> ParseResult<XrayKcp> {
    let nested = field(object, &["kcp", "mkcp", "kcp_settings", "kcpSettings"]);
    let source = match nested {
        Some(value) if !value.is_null() => value
            .as_object()
            .ok_or_else(|| "kcp must be a JSON object".to_owned())?,
        Some(_) => return Ok(XrayKcp::default()),
        None if network == XrayNetwork::Kcp => object,
        None => return Ok(XrayKcp::default()),
    };
    let mtu = optional_u64(source, &["mtu"], "kcp.mtu")?;
    let tti = optional_u64(source, &["tti"], "kcp.tti")?;
    let uplink_capacity = optional_u64(
        source,
        &["uplink_capacity", "uplinkCapacity"],
        "kcp.uplink_capacity",
    )?;
    let downlink_capacity = optional_u64(
        source,
        &["downlink_capacity", "downlinkCapacity"],
        "kcp.downlink_capacity",
    )?;
    let congestion = optional_bool(source, &["congestion"], "kcp.congestion")?.unwrap_or(false);
    let read_buffer_size = optional_u64(
        source,
        &["read_buffer_size", "readBufferSize"],
        "kcp.read_buffer_size",
    )?;
    let write_buffer_size = optional_u64(
        source,
        &["write_buffer_size", "writeBufferSize"],
        "kcp.write_buffer_size",
    )?;
    let header_type = optional_string(source, &["header_type", "headerType"], "kcp.header_type")?;
    for (label, value) in [
        ("kcp.mtu", mtu),
        ("kcp.tti", tti),
        ("kcp.uplink_capacity", uplink_capacity),
        ("kcp.downlink_capacity", downlink_capacity),
        ("kcp.read_buffer_size", read_buffer_size),
        ("kcp.write_buffer_size", write_buffer_size),
    ] {
        if value.is_some_and(|value| value > u64::from(u32::MAX)) {
            return Err(format!("{label} is too large"));
        }
    }
    Ok(XrayKcp {
        mtu,
        tti,
        uplink_capacity,
        downlink_capacity,
        congestion,
        read_buffer_size,
        write_buffer_size,
        header_type,
    })
}

fn parse_h2(object: &Map<String, Value>, network: XrayNetwork) -> ParseResult<XrayHttp2> {
    let nested = field(
        object,
        &[
            "h2",
            "http",
            "http2",
            "h2_settings",
            "http_settings",
            "h2Settings",
            "httpSettings",
            "http2Settings",
        ],
    );
    let source = match nested {
        Some(value) if !value.is_null() => value
            .as_object()
            .ok_or_else(|| "h2 must be a JSON object".to_owned())?,
        Some(_) => return Ok(XrayHttp2::default()),
        None if matches!(network, XrayNetwork::H2 | XrayNetwork::H3) => object,
        None => return Ok(XrayHttp2::default()),
    };
    let host = match source.get("host") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => {
            let value = value.trim();
            if value.is_empty() {
                None
            } else {
                validate_host(value, "h2.host")?;
                Some(value.to_owned())
            }
        }
        Some(Value::Array(items)) => {
            let mut first = None;
            for item in items {
                let item = item
                    .as_str()
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .ok_or_else(|| "h2.host entries must be strings".to_owned())?;
                validate_host(item, "h2.host")?;
                if first.is_none() {
                    first = Some(item.to_owned());
                }
            }
            first
        }
        Some(_) => return Err("h2.host must be a string or array".into()),
    };
    let path = optional_string(source, &["path"], "h2.path")?.unwrap_or_else(|| "/".into());
    validate_path(&path, "h2.path")?;
    let mut headers = Vec::new();
    if let Some(value) = field(source, &["headers", "http_headers", "httpHeaders"]) {
        let map = value
            .as_object()
            .ok_or_else(|| "h2.headers must be a JSON object".to_owned())?;
        for (name, value) in map {
            validate_header_name(name, "h2.headers")?;
            let values = match value {
                Value::String(text) => vec![validate_header_value(text, "h2.headers")?],
                Value::Array(items) => {
                    let mut out = Vec::new();
                    for item in items {
                        let text = item
                            .as_str()
                            .ok_or_else(|| "h2.headers values must be strings".to_owned())?;
                        out.push(validate_header_value(text, "h2.headers")?);
                    }
                    out
                }
                _ => return Err("h2.headers values must be strings or arrays".into()),
            };
            headers.push((name.clone(), values));
        }
    }
    let random_user_agent = optional_bool(
        source,
        &["random_user_agent", "randomUserAgent"],
        "h2.random_user_agent",
    )?
    .unwrap_or(false);
    Ok(XrayHttp2 {
        host,
        path,
        headers,
        random_user_agent,
    })
}

fn parse_tcp(object: &Map<String, Value>, network: XrayNetwork) -> ParseResult<XrayTcp> {
    let nested = field(
        object,
        &["tcp", "raw", "tcp_settings", "tcpSettings", "rawSettings"],
    );
    let source = match nested {
        Some(value) if !value.is_null() => value
            .as_object()
            .ok_or_else(|| "tcp must be a JSON object".to_owned())?,
        Some(_) => return Ok(XrayTcp::default()),
        None if network == XrayNetwork::Tcp => object,
        None => return Ok(XrayTcp::default()),
    };
    let header = source.get("header");
    let header_type =
        match optional_string(source, &["header_type", "headerType"], "tcp.header_type")? {
            Some(value) => value,
            None => match header {
                Some(Value::String(value)) => value.trim().to_owned(),
                Some(Value::Object(map)) => optional_string(map, &["type"], "tcp.header.type")?
                    .unwrap_or_else(|| "none".into()),
                _ => "none".into(),
            },
        };
    let header_type = match header_type.to_ascii_lowercase().as_str() {
        "" | "none" => "none".to_owned(),
        "http" => "http".to_owned(),
        other => return Err(format!("tcp.header_type must be none or http, got {other}")),
    };
    let request = field(source, &["request"]).or_else(|| {
        header
            .and_then(Value::as_object)
            .and_then(|map| map.get("request"))
    });
    let response = field(source, &["response"]).or_else(|| {
        header
            .and_then(Value::as_object)
            .and_then(|map| map.get("response"))
    });
    let request = parse_optional_object(request, "tcp.request")?;
    let response = parse_optional_object(response, "tcp.response")?;
    let random_user_agent = optional_bool(
        source,
        &["random_user_agent", "randomUserAgent"],
        "tcp.random_user_agent",
    )?
    .unwrap_or(false);
    Ok(XrayTcp {
        header_type,
        request,
        response,
        random_user_agent,
    })
}

fn parse_optional_object(value: Option<&Value>, label: &str) -> ParseResult<Option<Value>> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let map = value
        .as_object()
        .ok_or_else(|| format!("{label} must be a JSON object"))?;
    Ok(Some(strip_nulls(Value::Object(map.clone()))))
}

fn parse_mux(object: &Map<String, Value>) -> ParseResult<Option<XrayMux>> {
    let Some(value) = field(object, &["mux", "mux_settings"]) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let root = value
        .as_object()
        .ok_or_else(|| "mux must be a JSON object".to_owned())?;
    let mux = match root.get("xray") {
        Some(Value::Object(xray)) => xray,
        Some(Value::Null) => return Ok(None),
        Some(_) => return Err("mux.xray must be a JSON object".into()),
        None => root,
    };
    let enabled = optional_bool(mux, &["enabled"], "mux.enabled")?.unwrap_or(false);
    let concurrency = optional_i64(mux, &["concurrency"], "mux.concurrency")?;
    let xudp_concurrency = optional_i64(
        mux,
        &["xudp_concurrency", "xudpConcurrency"],
        "mux.xudp_concurrency",
    )?;
    let xudp_proxy_udp_443 = optional_string(
        mux,
        &["xudp_proxy_udp_443", "xudpProxyUDP443"],
        "mux.xudp_proxy_udp_443",
    )?
    .map(|value| value.to_ascii_lowercase());
    if let Some(value) = &xudp_proxy_udp_443
        && !matches!(value.as_str(), "reject" | "allow" | "skip")
    {
        return Err("mux.xudp_proxy_udp_443 must be reject, allow, or skip".into());
    }
    for (label, value) in [
        ("mux.concurrency", concurrency),
        ("mux.xudp_concurrency", xudp_concurrency),
    ] {
        if value.is_some_and(|value| !(i64::from(i16::MIN)..=i64::from(u16::MAX)).contains(&value))
        {
            return Err(format!("{label} is out of range"));
        }
    }
    Ok(Some(XrayMux {
        enabled,
        concurrency,
        xudp_concurrency,
        xudp_proxy_udp_443,
    }))
}

fn parse_sockopt(object: &Map<String, Value>) -> ParseResult<Option<Map<String, Value>>> {
    let Some(value) = field(object, &["sockopt", "sock_opts"]) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let map = value
        .as_object()
        .ok_or_else(|| "sockopt must be a JSON object".to_owned())?;
    let cleaned = strip_nulls(Value::Object(map.clone()));
    let cleaned = cleaned
        .as_object()
        .cloned()
        .ok_or_else(|| "sockopt must be a JSON object".to_owned())?;
    Ok((!cleaned.is_empty()).then_some(cleaned))
}

fn parse_headers(value: &Value, label: &str) -> ParseResult<Vec<(String, String)>> {
    let map = parse_headers_map(value, label)?;
    Ok(map
        .into_iter()
        .map(|(name, value)| {
            let text = value.as_str().unwrap_or_default().to_owned();
            (name, text)
        })
        .collect())
}

fn parse_headers_map(value: &Value, label: &str) -> ParseResult<Map<String, Value>> {
    let map = value
        .as_object()
        .ok_or_else(|| format!("{label} must be a JSON object"))?;
    let mut out = Map::new();
    for (name, value) in map {
        validate_header_name(name, label)?;
        let text = value
            .as_str()
            .ok_or_else(|| format!("{label} values must be strings"))?;
        let text = validate_header_value(text, label)?;
        out.insert(name.clone(), Value::String(text));
    }
    Ok(out)
}

fn parse_string_array(value: &Value, label: &str) -> ParseResult<Value> {
    let items = value
        .as_array()
        .ok_or_else(|| format!("{label} must be an array of strings"))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let text = xhttp_text(item, label)?;
        out.push(Value::String(text));
    }
    Ok(Value::Array(out))
}

fn strip_nulls(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(_, value)| !value.is_null())
                .map(|(key, value)| (key, strip_nulls(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .filter(|value| !value.is_null())
                .map(strip_nulls)
                .collect(),
        ),
        other => other,
    }
}

fn validate_header_name(value: &str, label: &str) -> ParseResult<()> {
    if value.is_empty()
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
    {
        return Err(format!("{label} has an invalid header name"));
    }
    Ok(())
}

fn validate_header_value(value: &str, label: &str) -> ParseResult<String> {
    let value = value.trim();
    if value.is_empty() || value.chars().any(|ch| ch.is_control()) {
        return Err(format!("{label} has an invalid header value"));
    }
    Ok(value.to_owned())
}

fn optional_string(
    object: &Map<String, Value>,
    keys: &[&str],
    label: &str,
) -> ParseResult<Option<String>> {
    match field(object, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => {
            let value = value.trim();
            Ok((!value.is_empty()).then(|| value.to_owned()))
        }
        Some(_) => Err(format!("{label} must be a string")),
    }
}

fn optional_string_or_first(
    object: &Map<String, Value>,
    keys: &[&str],
    label: &str,
) -> ParseResult<Option<String>> {
    match field(object, keys) {
        Some(Value::Array(items)) => {
            for item in items {
                let text = item
                    .as_str()
                    .ok_or_else(|| format!("{label} entries must be strings"))?;
                let text = text.trim();
                if !text.is_empty() {
                    return Ok(Some(text.to_owned()));
                }
            }
            Ok(None)
        }
        _ => optional_string(object, keys, label),
    }
}

fn optional_text(
    object: &Map<String, Value>,
    keys: &[&str],
    label: &str,
) -> ParseResult<Option<String>> {
    match field(object, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if !value.trim().is_empty() => {
            if value.contains('\0') {
                return Err(format!("{label} contains NUL"));
            }
            Ok(Some(value.clone()))
        }
        Some(Value::String(_)) => Ok(None),
        Some(_) => Err(format!("{label} must be a string")),
    }
}

fn optional_token(
    object: &Map<String, Value>,
    keys: &[&str],
    label: &str,
    max_len: usize,
) -> ParseResult<Option<String>> {
    let Some(value) = optional_string(object, keys, label)? else {
        return Ok(None);
    };
    if value.len() > max_len
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(format!(
            "{label} must not contain whitespace or control and be at most {max_len} bytes"
        ));
    }
    Ok(Some(value))
}

fn optional_bool(
    object: &Map<String, Value>,
    keys: &[&str],
    label: &str,
) -> ParseResult<Option<bool>> {
    match field(object, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(format!("{label} must be boolean")),
    }
}

fn required_port(object: &Map<String, Value>, key: &str, label: &str) -> ParseResult<u16> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| format!("{label} must be between 1 and {}", u16::MAX))
}

fn optional_u16(
    object: &Map<String, Value>,
    keys: &[&str],
    label: &str,
) -> ParseResult<Option<u16>> {
    match field(object, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .filter(|value| *value > 0)
            .map(Some)
            .ok_or_else(|| format!("{label} must be between 1 and {}", u16::MAX)),
    }
}

fn optional_u64(
    object: &Map<String, Value>,
    keys: &[&str],
    label: &str,
) -> ParseResult<Option<u64>> {
    match field(object, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("{label} must be a non-negative integer")),
    }
}

fn optional_i64(
    object: &Map<String, Value>,
    keys: &[&str],
    label: &str,
) -> ParseResult<Option<i64>> {
    match field(object, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| format!("{label} must be an integer")),
    }
}

fn validate_listen(value: &str, label: &str) -> ParseResult<()> {
    if value.is_empty()
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(format!("{label} must not contain whitespace or control"));
    }
    Ok(())
}

fn validate_host(value: &str, label: &str) -> ParseResult<()> {
    crate::url_util::validate_host(value).map_err(|reason| format!("{label} is invalid: {reason}"))
}

fn validate_path(value: &str, label: &str) -> ParseResult<()> {
    if !value.starts_with('/') {
        return Err(format!("{label} must start with /"));
    }
    if value
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || ch == ';')
    {
        return Err(format!(
            "{label} must not contain whitespace, control, or ';'"
        ));
    }
    Ok(())
}

fn validate_dest(value: &str) -> ParseResult<()> {
    if value
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("reality.dest must not contain whitespace or control".into());
    }
    let Some((host, port)) = value.rsplit_once(':') else {
        return Err("reality.dest must be host:port".into());
    };
    validate_host(host.trim_matches(['[', ']']), "reality.dest host")?;
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| "reality.dest port is invalid".to_owned())?;
    let _ = port;
    Ok(())
}

fn validate_short_id(value: &str) -> ParseResult<()> {
    if value.len() > 16 || value.len() % 2 != 0 || !value.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err("reality short_id must be 0-16 even-length hex characters".into());
    }
    Ok(())
}
