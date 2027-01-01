//! Shared Xray settings, validation, and client/server stream rendering.
//!
//! Both the panel (validation, share links, client outbounds) and the node
//! (server configs) use these types so transport and TLS/REALITY fields cannot
//! drift between what the panel advertises and what the node serves.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use curve25519_dalek::montgomery::MontgomeryPoint;
use serde_json::{Map, Value, json};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XrayNetwork {
    Tcp,
    Ws,
    Grpc,
    Xhttp,
}

impl XrayNetwork {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ws => "ws",
            Self::Grpc => "grpc",
            Self::Xhttp => "xhttp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XraySecurity {
    None,
    Tls,
    Reality,
}

impl XraySecurity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Tls => "tls",
            Self::Reality => "reality",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct XrayTls {
    pub server_name: Option<String>,
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
    pub cert: Option<String>,
    pub key: Option<String>,
    pub alpn: Vec<String>,
    pub insecure: bool,
}

#[derive(Debug, Clone, Default)]
pub struct XrayReality {
    pub dest: String,
    pub server_names: Vec<String>,
    pub private_key: String,
    pub short_ids: Vec<String>,
    pub fingerprint: String,
    pub spider_x: String,
}

#[derive(Debug, Clone)]
pub struct XrayWs {
    pub host: Option<String>,
    pub path: String,
}

impl Default for XrayWs {
    fn default() -> Self {
        Self {
            host: None,
            path: "/".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct XrayGrpc {
    pub service_name: String,
    pub authority: Option<String>,
    pub multi_mode: bool,
}

#[derive(Debug, Clone)]
pub struct XrayXhttp {
    pub host: Option<String>,
    pub path: String,
    pub mode: Option<String>,
}

impl Default for XrayXhttp {
    fn default() -> Self {
        Self {
            host: None,
            path: "/".to_owned(),
            mode: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct XraySettings {
    pub listen: String,
    pub port: u16,
    pub client_host: Option<String>,
    pub client_port: Option<u16>,
    pub network: XrayNetwork,
    pub security: XraySecurity,
    pub flow: Option<String>,
    pub sni: Option<String>,
    pub vmess_security: String,
    pub tls: XrayTls,
    pub reality: XrayReality,
    pub ws: XrayWs,
    pub grpc: XrayGrpc,
    pub xhttp: XrayXhttp,
    pub shadowsocks_method: Option<String>,
    pub shadowsocks_server_psk: Option<String>,
    pub proxy_auth_userpass: bool,
    pub proxy_udp: bool,
}

impl XraySettings {
    /// Host advertised to subscribers. `client_host` wins; WS/XHTTP host
    /// fields are the usual CDN/domain fallback.
    pub fn advertised_host(&self) -> Option<&str> {
        self.client_host.as_deref().or(match self.network {
            XrayNetwork::Ws => self.ws.host.as_deref(),
            XrayNetwork::Xhttp => self.xhttp.host.as_deref(),
            XrayNetwork::Tcp | XrayNetwork::Grpc => None,
        })
    }

    /// Client TLS server name / REALITY SNI.
    pub fn effective_sni(&self) -> Option<&str> {
        match self.security {
            XraySecurity::Reality => self.reality.server_names.first().map(String::as_str),
            XraySecurity::Tls => {
                self.tls
                    .server_name
                    .as_deref()
                    .or(self.sni.as_deref())
                    .or(match self.network {
                        XrayNetwork::Ws => self.ws.host.as_deref(),
                        XrayNetwork::Xhttp => self.xhttp.host.as_deref(),
                        XrayNetwork::Grpc => self.grpc.authority.as_deref(),
                        XrayNetwork::Tcp => None,
                    })
            }
            XraySecurity::None => None,
        }
    }

    pub fn public_key(&self) -> Option<String> {
        public_key(&self.reality.private_key)
    }

    pub fn reality_short_id(&self) -> Option<&str> {
        self.reality.short_ids.first().map(String::as_str)
    }

    pub fn client_stream_settings(&self) -> Result<Value, String> {
        let mut stream = Map::new();
        stream.insert(
            "network".into(),
            Value::String(self.network.as_str().to_owned()),
        );
        stream.insert(
            "security".into(),
            Value::String(self.security.as_str().to_owned()),
        );
        match self.security {
            XraySecurity::None => {}
            XraySecurity::Tls => {
                let mut tls = Map::new();
                if let Some(sni) = self.effective_sni() {
                    tls.insert("serverName".into(), Value::String(sni.to_owned()));
                }
                if self.tls.insecure {
                    tls.insert("allowInsecure".into(), Value::Bool(true));
                }
                if !self.tls.alpn.is_empty() {
                    tls.insert("alpn".into(), json!(self.tls.alpn));
                }
                stream.insert("tlsSettings".into(), Value::Object(tls));
            }
            XraySecurity::Reality => {
                let public = self
                    .public_key()
                    .ok_or_else(|| "REALITY private_key is invalid".to_owned())?;
                let server_name = self
                    .effective_sni()
                    .ok_or_else(|| "REALITY needs server_names".to_owned())?;
                let mut reality = Map::new();
                reality.insert("serverName".into(), Value::String(server_name.to_owned()));
                reality.insert(
                    "fingerprint".into(),
                    Value::String(self.reality.fingerprint.clone()),
                );
                reality.insert("publicKey".into(), Value::String(public));
                reality.insert(
                    "shortId".into(),
                    Value::String(self.reality_short_id().unwrap_or("").to_owned()),
                );
                if !self.reality.spider_x.is_empty() {
                    reality.insert(
                        "spiderX".into(),
                        Value::String(self.reality.spider_x.clone()),
                    );
                }
                stream.insert("realitySettings".into(), Value::Object(reality));
            }
        }
        match self.network {
            XrayNetwork::Tcp => {}
            XrayNetwork::Ws => {
                let mut ws = Map::new();
                ws.insert("path".into(), Value::String(self.ws.path.clone()));
                if let Some(host) = &self.ws.host {
                    ws.insert("host".into(), Value::String(host.clone()));
                }
                stream.insert("wsSettings".into(), Value::Object(ws));
            }
            XrayNetwork::Grpc => {
                let mut grpc = Map::new();
                grpc.insert(
                    "serviceName".into(),
                    Value::String(self.grpc.service_name.clone()),
                );
                if let Some(authority) = &self.grpc.authority {
                    grpc.insert("authority".into(), Value::String(authority.clone()));
                }
                if self.grpc.multi_mode {
                    grpc.insert("multiMode".into(), Value::Bool(true));
                }
                stream.insert("grpcSettings".into(), Value::Object(grpc));
            }
            XrayNetwork::Xhttp => {
                let mut xhttp = Map::new();
                xhttp.insert("path".into(), Value::String(self.xhttp.path.clone()));
                if let Some(host) = &self.xhttp.host {
                    xhttp.insert("host".into(), Value::String(host.clone()));
                }
                if let Some(mode) = &self.xhttp.mode {
                    xhttp.insert("mode".into(), Value::String(mode.clone()));
                }
                stream.insert("xhttpSettings".into(), Value::Object(xhttp));
            }
        }
        Ok(Value::Object(stream))
    }

    /// Server stream settings. TLS termination is native when cert/key files
    /// are present; TLS without an origin certificate is treated as external
    /// proxy/CDN termination, so the Xray listener stays plaintext.
    pub fn server_stream_settings(
        &self,
        cert_path: Option<&str>,
        key_path: Option<&str>,
    ) -> Result<Value, String> {
        let mut stream = Map::new();
        stream.insert(
            "network".into(),
            Value::String(self.network.as_str().to_owned()),
        );
        match self.security {
            XraySecurity::None => {
                stream.insert("security".into(), Value::String("none".into()));
            }
            XraySecurity::Tls => {
                if let (Some(cert), Some(key)) = (cert_path, key_path) {
                    stream.insert("security".into(), Value::String("tls".into()));
                    let mut tls = Map::new();
                    tls.insert(
                        "certificates".into(),
                        json!([{"certificateFile": cert, "keyFile": key}]),
                    );
                    if !self.tls.alpn.is_empty() {
                        tls.insert("alpn".into(), json!(self.tls.alpn));
                    }
                    stream.insert("tlsSettings".into(), Value::Object(tls));
                } else {
                    stream.insert("security".into(), Value::String("none".into()));
                }
            }
            XraySecurity::Reality => {
                if !self.reality.server_names.is_empty() {
                    if public_key(&self.reality.private_key).is_none() {
                        return Err("REALITY private_key is invalid".into());
                    }
                    stream.insert("security".into(), Value::String("reality".into()));
                    let reality = json!({
                        "show": false,
                        "dest": self.reality.dest,
                        "xver": 0,
                        "serverNames": self.reality.server_names,
                        "privateKey": self.reality.private_key,
                        "shortIds": self.reality.short_ids,
                    });
                    stream.insert("realitySettings".into(), reality);
                } else {
                    return Err("REALITY needs server_names".into());
                }
            }
        }
        match self.network {
            XrayNetwork::Tcp => {}
            XrayNetwork::Ws => {
                let mut ws = Map::new();
                ws.insert("path".into(), Value::String(self.ws.path.clone()));
                if let Some(host) = &self.ws.host {
                    ws.insert("host".into(), Value::String(host.clone()));
                }
                stream.insert("wsSettings".into(), Value::Object(ws));
            }
            XrayNetwork::Grpc => {
                let mut grpc = Map::new();
                grpc.insert(
                    "serviceName".into(),
                    Value::String(self.grpc.service_name.clone()),
                );
                if self.grpc.multi_mode {
                    grpc.insert("multiMode".into(), Value::Bool(true));
                }
                stream.insert("grpcSettings".into(), Value::Object(grpc));
            }
            XrayNetwork::Xhttp => {
                let mut xhttp = Map::new();
                xhttp.insert("path".into(), Value::String(self.xhttp.path.clone()));
                if let Some(host) = &self.xhttp.host {
                    xhttp.insert("host".into(), Value::String(host.clone()));
                }
                if let Some(mode) = &self.xhttp.mode {
                    xhttp.insert("mode".into(), Value::String(mode.clone()));
                }
                stream.insert("xhttpSettings".into(), Value::Object(xhttp));
            }
        }
        Ok(Value::Object(stream))
    }
}

pub fn parse_settings(protocol: &str, settings: &Value) -> Result<XraySettings, String> {
    if !SUPPORTED_PROTOCOLS.contains(&protocol) {
        return Err(format!("unsupported Xray protocol {protocol}"));
    }
    let normalized = normalize_legacy_ws(protocol, settings)?;
    let object = normalized
        .as_object()
        .ok_or_else(|| "Xray settings must be a JSON object".to_owned())?;
    let listen = optional_string(object, "listen", "listen")?.unwrap_or_else(|| "0.0.0.0".into());
    validate_listen(&listen, "listen")?;
    let port = required_port(object, "port", "port")?;
    let client_host = optional_string(object, "client_host", "client_host")?;
    if let Some(host) = &client_host {
        validate_host(host, "client_host")?;
    }
    let client_port = optional_u16(object, "client_port", "client_port")?;
    let network = match object
        .get("network")
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| "network must be a string".to_owned())
        })
        .transpose()?
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "tcp" | "raw" => XrayNetwork::Tcp,
        "ws" | "websocket" => XrayNetwork::Ws,
        "grpc" => XrayNetwork::Grpc,
        "xhttp" => XrayNetwork::Xhttp,
        other => {
            return Err(format!(
                "network must be tcp, ws, grpc, or xhttp, got {other}"
            ));
        }
    };
    let security = match object
        .get("security")
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| "security must be a string".to_owned())
        })
        .transpose()?
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "none" | "" => XraySecurity::None,
        "tls" => XraySecurity::Tls,
        "reality" => XraySecurity::Reality,
        other => {
            return Err(format!(
                "security must be none, tls, or reality, got {other}"
            ));
        }
    };
    let flow = optional_string(object, "flow", "flow")?;
    if let Some(flow) = &flow {
        if !matches!(protocol, "vless" | "trojan") {
            return Err("flow is only supported for VLESS or Trojan".into());
        }
        if flow != "xtls-rprx-vision" {
            return Err("flow must be xtls-rprx-vision".into());
        }
        if network != XrayNetwork::Tcp
            || !matches!(security, XraySecurity::Tls | XraySecurity::Reality)
        {
            return Err("xtls-rprx-vision requires tcp transport and tls or reality".into());
        }
    }
    let sni = optional_string(object, "sni", "sni")?;
    if let Some(sni) = &sni {
        validate_host(sni, "sni")?;
    }
    let vmess_security = optional_string(object, "vmess_security", "vmess_security")?
        .unwrap_or_else(|| "auto".into())
        .to_ascii_lowercase();
    if !matches!(
        vmess_security.as_str(),
        "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero"
    ) {
        return Err(
            "vmess_security must be auto, aes-128-gcm, chacha20-poly1305, none, or zero".into(),
        );
    }
    let tls = parse_tls(object)?;
    let reality = parse_reality(object)?;
    let ws = parse_ws(object)?;
    let grpc = parse_grpc(object, network)?;
    let xhttp = parse_xhttp(object)?;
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
            let method = optional_string(object, "method", "method")?
                .ok_or_else(|| "Shadowsocks settings need method".to_owned())?;
            let server_psk = optional_string(object, "server_psk", "server_psk")?
                .ok_or_else(|| "Shadowsocks settings need server_psk".to_owned())?;
            shadowsocks_method = Some(method);
            shadowsocks_server_psk = Some(server_psk);
        }
        "socks" | "http" | "mixed" => {
            let auth = optional_string(object, "auth", "auth")?.unwrap_or_else(|| "none".into());
            if !matches!(auth.as_str(), "none" | "userpass") {
                return Err("auth must be none or userpass".into());
            }
            proxy_auth_userpass = auth == "userpass";
            if let Some(value) = object.get("udp") {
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
        grpc,
        xhttp,
        shadowsocks_method,
        shadowsocks_server_psk,
        proxy_auth_userpass,
        proxy_udp,
    })
}

fn normalize_legacy_ws(protocol: &str, settings: &Value) -> Result<Value, String> {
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

fn parse_tls(object: &Map<String, Value>) -> Result<XrayTls, String> {
    let Some(value) = object.get("tls") else {
        return Ok(XrayTls::default());
    };
    let tls = value
        .as_object()
        .ok_or_else(|| "tls must be a JSON object".to_owned())?;
    let mut out = XrayTls {
        server_name: optional_string(tls, "server_name", "tls.server_name")?,
        cert_pem: optional_text(tls, "cert_pem", "tls.cert_pem")?,
        key_pem: optional_text(tls, "key_pem", "tls.key_pem")?,
        cert: optional_string(tls, "cert", "tls.cert")?,
        key: optional_string(tls, "key", "tls.key")?,
        alpn: Vec::new(),
        insecure: false,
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
    if let Some(value) = tls.get("alpn") {
        let items = value
            .as_array()
            .ok_or_else(|| "tls.alpn must be an array of strings".to_owned())?;
        for item in items {
            let item = item
                .as_str()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| "tls.alpn entries must be non-empty strings".to_owned())?;
            if item.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
                return Err("tls.alpn entries must not contain whitespace or control".into());
            }
            out.alpn.push(item.to_owned());
        }
    }
    if let Some(value) = tls.get("insecure") {
        out.insecure = value
            .as_bool()
            .ok_or_else(|| "tls.insecure must be boolean".to_owned())?;
    }
    Ok(out)
}

fn parse_reality(object: &Map<String, Value>) -> Result<XrayReality, String> {
    let Some(value) = object.get("reality") else {
        return Ok(XrayReality::default());
    };
    let reality = value
        .as_object()
        .ok_or_else(|| "reality must be a JSON object".to_owned())?;
    let dest = optional_string(reality, "dest", "reality.dest")?.unwrap_or_default();
    if !dest.is_empty() {
        validate_dest(&dest)?;
    }
    let mut server_names = Vec::new();
    if let Some(value) = reality.get("server_names") {
        let items = value
            .as_array()
            .ok_or_else(|| "reality.server_names must be an array of strings".to_owned())?;
        for item in items {
            let item = item
                .as_str()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    "reality.server_names entries must be non-empty strings".to_owned()
                })?;
            validate_host(item, "reality.server_names")?;
            server_names.push(item.to_owned());
        }
    }
    if server_names.is_empty()
        && let Some(name) = optional_string(reality, "server_name", "reality.server_name")?
    {
        validate_host(&name, "reality.server_name")?;
        server_names.push(name);
    }
    let private_key =
        optional_string(reality, "private_key", "reality.private_key")?.unwrap_or_default();
    if !private_key.is_empty() && public_key(&private_key).is_none() {
        return Err("reality.private_key must be 32-byte base64url".into());
    }
    let mut short_ids = Vec::new();
    if let Some(value) = reality.get("short_ids") {
        let items = value
            .as_array()
            .ok_or_else(|| "reality.short_ids must be an array of strings".to_owned())?;
        for item in items {
            let item = item
                .as_str()
                .map(str::trim)
                .ok_or_else(|| "reality.short_ids entries must be strings".to_owned())?;
            validate_short_id(item)?;
            short_ids.push(item.to_owned());
        }
    }
    if short_ids.is_empty()
        && let Some(item) = optional_string(reality, "short_id", "reality.short_id")?
    {
        validate_short_id(&item)?;
        short_ids.push(item);
    }
    let fingerprint = optional_string(reality, "fingerprint", "reality.fingerprint")?
        .unwrap_or_else(|| "chrome".into());
    if fingerprint
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("reality.fingerprint must not contain whitespace or control".into());
    }
    let spider_x = optional_string(reality, "spider_x", "reality.spider_x")?.unwrap_or_default();
    if spider_x
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("reality.spider_x must not contain whitespace or control".into());
    }
    Ok(XrayReality {
        dest,
        server_names,
        private_key,
        short_ids,
        fingerprint,
        spider_x,
    })
}

fn parse_ws(object: &Map<String, Value>) -> Result<XrayWs, String> {
    let Some(value) = object.get("ws") else {
        return Ok(XrayWs::default());
    };
    let ws = value
        .as_object()
        .ok_or_else(|| "ws must be a JSON object".to_owned())?;
    let host = optional_string(ws, "host", "ws.host")?;
    if let Some(host) = &host {
        validate_host(host, "ws.host")?;
    }
    let path = optional_string(ws, "path", "ws.path")?.unwrap_or_else(|| "/".into());
    validate_path(&path, "ws.path")?;
    Ok(XrayWs { host, path })
}

fn parse_grpc(object: &Map<String, Value>, network: XrayNetwork) -> Result<XrayGrpc, String> {
    let mut out = XrayGrpc::default();
    if let Some(value) = object.get("grpc") {
        let grpc = value
            .as_object()
            .ok_or_else(|| "grpc must be a JSON object".to_owned())?;
        out.service_name =
            optional_string(grpc, "service_name", "grpc.service_name")?.unwrap_or_default();
        out.authority = optional_string(grpc, "authority", "grpc.authority")?;
        if let Some(authority) = &out.authority
            && authority
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err("grpc.authority must not contain whitespace or control".into());
        }
        if let Some(value) = grpc.get("multi_mode") {
            out.multi_mode = value
                .as_bool()
                .ok_or_else(|| "grpc.multi_mode must be boolean".to_owned())?;
        }
    }
    if network == XrayNetwork::Grpc && out.service_name.trim().is_empty() {
        return Err("grpc.service_name is required for grpc transport".into());
    }
    if out
        .service_name
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("grpc.service_name must not contain whitespace or control".into());
    }
    Ok(out)
}

fn parse_xhttp(object: &Map<String, Value>) -> Result<XrayXhttp, String> {
    let Some(value) = object.get("xhttp") else {
        return Ok(XrayXhttp::default());
    };
    let xhttp = value
        .as_object()
        .ok_or_else(|| "xhttp must be a JSON object".to_owned())?;
    let host = optional_string(xhttp, "host", "xhttp.host")?;
    if let Some(host) = &host {
        validate_host(host, "xhttp.host")?;
    }
    let path = optional_string(xhttp, "path", "xhttp.path")?.unwrap_or_else(|| "/".into());
    validate_path(&path, "xhttp.path")?;
    let mode = optional_string(xhttp, "mode", "xhttp.mode")?.map(|m| m.to_ascii_lowercase());
    if let Some(mode) = &mode
        && !matches!(
            mode.as_str(),
            "auto" | "packet-up" | "stream-up" | "stream-one"
        )
    {
        return Err("xhttp.mode must be auto, packet-up, stream-up, or stream-one".into());
    }
    Ok(XrayXhttp { host, path, mode })
}

fn optional_string(
    object: &Map<String, Value>,
    key: &str,
    label: &str,
) -> Result<Option<String>, String> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => {
            let value = value.trim();
            Ok((!value.is_empty()).then(|| value.to_owned()))
        }
        Some(_) => Err(format!("{label} must be a string")),
    }
}

fn optional_text(
    object: &Map<String, Value>,
    key: &str,
    label: &str,
) -> Result<Option<String>, String> {
    match object.get(key) {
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

fn required_port(object: &Map<String, Value>, key: &str, label: &str) -> Result<u16, String> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| format!("{label} must be between 1 and {}", u16::MAX))
}

fn optional_u16(
    object: &Map<String, Value>,
    key: &str,
    label: &str,
) -> Result<Option<u16>, String> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .filter(|value| *value > 0)
            .map(Some)
            .ok_or_else(|| format!("{label} must be between 1 and {}", u16::MAX)),
    }
}

fn validate_listen(value: &str, label: &str) -> Result<(), String> {
    if value.is_empty()
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(format!("{label} must not contain whitespace or control"));
    }
    Ok(())
}

fn validate_host(value: &str, label: &str) -> Result<(), String> {
    crate::url_util::validate_host(value).map_err(|reason| format!("{label} is invalid: {reason}"))
}

fn validate_path(value: &str, label: &str) -> Result<(), String> {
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

fn validate_dest(value: &str) -> Result<(), String> {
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

fn validate_short_id(value: &str) -> Result<(), String> {
    if value.len() > 16 || value.len() % 2 != 0 || !value.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err("reality short_id must be 0-16 even-length hex characters".into());
    }
    Ok(())
}

/// Whether a standard share link can faithfully represent this Xray-engine
/// inbound. Exotic transports or REALITY on protocols without standard link
/// parameters require the Xray JSON subscription format instead.
pub fn link_representable(protocol: &str, settings: &Value) -> bool {
    if !uses_xray_engine(protocol, settings) {
        return true;
    }
    let Ok(cfg) = parse_settings(protocol, settings) else {
        return false;
    };
    match protocol {
        "shadowsocks" => matches!(
            (cfg.network, cfg.security),
            (XrayNetwork::Tcp, XraySecurity::None)
                | (XrayNetwork::Ws, XraySecurity::None | XraySecurity::Tls)
        ),
        "socks" | "http" | "mixed" => {
            cfg.network == XrayNetwork::Tcp && cfg.security == XraySecurity::None
        }
        _ => true,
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

/// Build a client Xray outbound for one Xray-engine user.
pub fn client_outbound(
    protocol: &str,
    settings: &XraySettings,
    credentials: &Value,
    address: &str,
    port: u16,
    remark: &str,
) -> Result<Value, String> {
    let stream = settings.client_stream_settings()?;
    let mut outbound_settings = Map::new();
    outbound_settings.insert("address".into(), Value::String(address.to_owned()));
    outbound_settings.insert("port".into(), json!(port));
    let outbound_protocol = match protocol {
        "vless" => {
            let uuid = validate_user(credentials)?;
            outbound_settings.insert("id".into(), Value::String(uuid));
            outbound_settings.insert("encryption".into(), Value::String("none".into()));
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
    Ok(json!({
        "tag": remark.trim(),
        "protocol": outbound_protocol,
        "settings": Value::Object(outbound_settings),
        "streamSettings": stream,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_reality_public_key_like_xray() {
        assert_eq!(
            public_key("qMZUvkpk0WGUMX1H1cVIlvLjl37XLxCNL3htgsfdyFY").as_deref(),
            Some("xQbieZeOIaOKHWnxuYsv5bS4LpEplF-pa9CpmSqjhAo")
        );
    }

    #[test]
    fn parses_tls_ws_settings_for_client_and_server() {
        let settings = json!({
            "port": 8443,
            "network": "ws",
            "security": "tls",
            "client_host": "vpn.example.test",
            "client_port": 443,
            "tls": {"server_name": "vpn.example.test", "alpn": ["h2", "http/1.1"]},
            "ws": {"host": "cdn.example.test", "path": "/stream"}
        });
        let parsed = parse_settings("vless", &settings).unwrap();
        assert_eq!(parsed.advertised_host(), Some("vpn.example.test"));
        assert_eq!(parsed.effective_sni(), Some("vpn.example.test"));
        let client = parsed.client_stream_settings().unwrap();
        assert_eq!(client["network"], "ws");
        assert_eq!(client["security"], "tls");
        assert_eq!(client["wsSettings"]["path"], "/stream");
        assert_eq!(client["wsSettings"]["host"], "cdn.example.test");
        assert_eq!(client["tlsSettings"]["serverName"], "vpn.example.test");
        let server = parsed
            .server_stream_settings(Some("/tmp/cert.pem"), Some("/tmp/key.pem"))
            .unwrap();
        assert_eq!(server["security"], "tls");
        assert_eq!(
            server["tlsSettings"]["certificates"][0]["certificateFile"],
            "/tmp/cert.pem"
        );
        let external = parsed.server_stream_settings(None, None).unwrap();
        assert_eq!(external["security"], "none");
    }

    #[test]
    fn parses_reality_xhttp_and_grpc() {
        let key = "qMZUvkpk0WGUMX1H1cVIlvLjl37XLxCNL3htgsfdyFY";
        let settings = json!({
            "port": 443,
            "network": "xhttp",
            "security": "reality",
            "flow": "xtls-rprx-vision",
            "xhttp": {"host": "cdn.example.test", "path": "/x", "mode": "stream-up"},
            "reality": {
                "dest": "example.com:443",
                "server_names": ["example.com"],
                "private_key": key,
                "short_ids": ["0123456789abcdef"],
                "spider_x": "/"
            }
        });
        assert!(parse_settings("vless", &settings).is_err());
        let mut settings = settings;
        settings["network"] = json!("tcp");
        let parsed = parse_settings("vless", &settings).unwrap();
        let client = parsed.client_stream_settings().unwrap();
        assert_eq!(client["security"], "reality");
        assert_eq!(
            client["realitySettings"]["publicKey"],
            "xQbieZeOIaOKHWnxuYsv5bS4LpEplF-pa9CpmSqjhAo"
        );
        assert_eq!(client["realitySettings"]["serverName"], "example.com");
        let server = parsed.server_stream_settings(None, None).unwrap();
        assert_eq!(server["security"], "reality");
        assert_eq!(server["realitySettings"]["privateKey"], key);
        assert_eq!(parsed.flow.as_deref(), Some("xtls-rprx-vision"));

        let grpc = json!({
            "port": 443,
            "network": "grpc",
            "security": "tls",
            "grpc": {"service_name": "svc", "multi_mode": true}
        });
        let parsed = parse_settings("vmess", &grpc).unwrap();
        let client = parsed.client_stream_settings().unwrap();
        assert_eq!(client["grpcSettings"]["serviceName"], "svc");
        assert_eq!(client["grpcSettings"]["multiMode"], true);
    }

    #[test]
    fn engine_override_normalizes_legacy_and_structured_settings() {
        let legacy_trojan = json!({
            "engine": "xray",
            "port": 8443,
            "transport": "websocket",
            "ws": {
                "host": "edge.example.test",
                "path": "/trojan",
                "client_port": 443,
                "tls": true
            }
        });
        assert!(uses_xray_engine("trojan", &legacy_trojan));
        assert!(!uses_xray_engine("trojan", &json!({"port": 8443})));
        let parsed = parse_settings("trojan", &legacy_trojan).unwrap();
        assert_eq!(parsed.network, XrayNetwork::Ws);
        assert_eq!(parsed.security, XraySecurity::Tls);
        assert_eq!(parsed.ws.path, "/trojan");
        assert_eq!(parsed.advertised_host(), Some("edge.example.test"));
        assert_eq!(parsed.client_port, Some(443));

        let legacy_ss = json!({
            "engine": "xray",
            "port": 8388,
            "method": "2022-blake3-aes-128-gcm",
            "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
            "transport": "websocket",
            "ws": {
                "host": "cdn.example.test",
                "path": "/ss",
                "client_port": 443,
                "tls": true
            }
        });
        let parsed_ss = parse_settings("shadowsocks", &legacy_ss).unwrap();
        assert_eq!(parsed_ss.network, XrayNetwork::Ws);
        assert_eq!(parsed_ss.security, XraySecurity::Tls);
        assert_eq!(
            parsed_ss.shadowsocks_method.as_deref(),
            Some("2022-blake3-aes-128-gcm")
        );

        let proxy = parse_settings(
            "socks",
            &json!({"engine": "xray", "port": 1080, "auth": "userpass", "udp": false}),
        )
        .unwrap();
        assert!(proxy.proxy_auth_userpass);
        assert!(!proxy.proxy_udp);
    }

    #[test]
    fn builds_outbounds_for_existing_xray_protocols() {
        let trojan = parse_settings(
            "trojan",
            &json!({"engine": "xray", "port": 443, "network": "ws", "security": "tls"}),
        )
        .unwrap();
        let outbound = client_outbound(
            "trojan",
            &trojan,
            &json!({"username": "t1", "password": "secret"}),
            "edge.example.test",
            443,
            "proxy",
        )
        .unwrap();
        assert_eq!(outbound["protocol"], "trojan");
        assert_eq!(outbound["settings"]["password"], "secret");
        assert_eq!(outbound["streamSettings"]["network"], "ws");

        let ss = parse_settings(
            "shadowsocks",
            &json!({
                "engine": "xray",
                "port": 8388,
                "method": "2022-blake3-aes-128-gcm",
                "server_psk": "qQln3GlVCZi5iJUObJVNCw=="
            }),
        )
        .unwrap();
        let outbound = client_outbound(
            "shadowsocks",
            &ss,
            &json!({"username": "u1", "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="}),
            "ss.example.test",
            8388,
            "proxy",
        )
        .unwrap();
        assert_eq!(outbound["protocol"], "shadowsocks");
        assert_eq!(outbound["settings"]["method"], "2022-blake3-aes-128-gcm");
        assert_eq!(
            outbound["settings"]["password"],
            "qQln3GlVCZi5iJUObJVNCw==:oE/s2z9Q8EWORAB8B3UCxw=="
        );

        let proxy = parse_settings(
            "socks",
            &json!({"engine": "xray", "port": 1080, "auth": "userpass"}),
        )
        .unwrap();
        let outbound = client_outbound(
            "socks",
            &proxy,
            &json!({"username": "u1", "password": "p1"}),
            "proxy.example.test",
            1080,
            "proxy",
        )
        .unwrap();
        assert_eq!(outbound["protocol"], "socks");
        assert_eq!(outbound["settings"]["user"], "u1");
        assert_eq!(outbound["settings"]["pass"], "p1");
    }

    #[test]
    fn rejects_invalid_xray_settings_and_credentials() {
        assert!(parse_settings("vless", &json!({"network": "tcp"})).is_err());
        assert!(
            parse_settings(
                "vless",
                &json!({"port": 443, "security": "reality", "reality": {}})
            )
            .is_err()
        );
        assert!(
            parse_settings(
                "vless",
                &json!({
                    "port": 443,
                    "network": "ws",
                    "flow": "xtls-rprx-vision"
                })
            )
            .is_err()
        );
        assert!(parse_settings("wireguard", &json!({"port": 443})).is_err());
        assert!(valid_uuid("11111111-1111-4111-8111-111111111111"));
        assert!(!valid_uuid("not-a-uuid"));
        assert!(validate_user(&json!({"uuid": "11111111-1111-4111-8111-111111111111"})).is_ok());
        assert!(validate_user(&json!({})).is_err());
    }

    #[test]
    fn builds_vless_and_vmess_outbounds() {
        let settings = parse_settings(
            "vless",
            &json!({
                "port": 443,
                "network": "tcp",
                "security": "tls",
                "tls": {
                    "server_name": "vpn.example.test",
                    "cert_pem": "CERT",
                    "key_pem": "KEY"
                },
                "flow": "xtls-rprx-vision"
            }),
        )
        .unwrap();
        let outbound = client_outbound(
            "vless",
            &settings,
            &json!({"uuid": "11111111-1111-4111-8111-111111111111"}),
            "vpn.example.test",
            443,
            "proxy",
        )
        .unwrap();
        assert_eq!(outbound["protocol"], "vless");
        assert_eq!(outbound["settings"]["address"], "vpn.example.test");
        assert_eq!(outbound["settings"]["port"], 443);
        assert_eq!(outbound["settings"]["flow"], "xtls-rprx-vision");
        assert_eq!(outbound["streamSettings"]["security"], "tls");
    }
}
