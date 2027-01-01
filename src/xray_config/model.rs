//! Shared Xray settings data model.

use serde_json::{Map, Value};

/// Transports supported by Xray settings and share links.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XrayNetwork {
    Tcp,
    Ws,
    HttpUpgrade,
    Grpc,
    Xhttp,
    Xdrive,
    Quic,
    Kcp,
    H2,
    H3,
}

impl XrayNetwork {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ws => "ws",
            Self::HttpUpgrade => "httpupgrade",
            Self::Grpc => "grpc",
            Self::Xhttp => "xhttp",
            Self::Xdrive => "xdrive",
            Self::Quic => "quic",
            Self::Kcp => "kcp",
            Self::H2 => "h2",
            Self::H3 => "h3",
        }
    }

    pub fn settings_key(self) -> &'static str {
        match self {
            Self::Tcp => "tcpSettings",
            Self::Ws => "wsSettings",
            Self::HttpUpgrade => "httpupgradeSettings",
            Self::Grpc => "grpcSettings",
            Self::Xhttp => "xhttpSettings",
            Self::Xdrive => "xdriveSettings",
            Self::Quic => "quicSettings",
            Self::Kcp => "kcpSettings",
            Self::H2 => "h2Settings",
            Self::H3 => "h3Settings",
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
    pub fingerprint: Option<String>,
    pub ech_config_list: Option<String>,
    pub ech_force_query: Option<String>,
    pub pinned_peer_cert_sha256: Option<String>,
    pub verify_peer_cert_by_name: Vec<String>,
    pub cipher_suites: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct XrayReality {
    pub dest: String,
    pub server_names: Vec<String>,
    pub private_key: String,
    pub short_ids: Vec<String>,
    pub fingerprint: String,
    pub spider_x: String,
    pub mldsa65_seed: Option<String>,
    pub mldsa65_verify: Option<String>,
}

#[derive(Debug, Clone)]
pub struct XrayWs {
    pub host: Option<String>,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub heartbeat_period: Option<u64>,
    pub random_user_agent: bool,
}

impl Default for XrayWs {
    fn default() -> Self {
        Self {
            host: None,
            path: "/".to_owned(),
            headers: Vec::new(),
            heartbeat_period: None,
            random_user_agent: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct XrayHttpUpgrade {
    pub host: Option<String>,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub random_user_agent: bool,
}

impl Default for XrayHttpUpgrade {
    fn default() -> Self {
        Self {
            host: None,
            path: "/".to_owned(),
            headers: Vec::new(),
            random_user_agent: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct XrayGrpc {
    pub service_name: String,
    pub authority: Option<String>,
    pub multi_mode: bool,
    pub idle_timeout: Option<u64>,
    pub health_check_timeout: Option<u64>,
    pub permit_without_stream: bool,
    pub initial_windows_size: Option<u64>,
    pub user_agent: Option<String>,
    pub random_user_agent: bool,
}

#[derive(Debug, Clone)]
pub struct XrayXhttp {
    pub host: Option<String>,
    pub path: String,
    pub mode: Option<String>,
    pub extra: Map<String, Value>,
    pub random_user_agent: bool,
}

impl Default for XrayXhttp {
    fn default() -> Self {
        Self {
            host: None,
            path: "/".to_owned(),
            mode: Some("auto".to_owned()),
            extra: Map::new(),
            random_user_agent: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct XrayXdrive {
    pub settings: Map<String, Value>,
}

#[derive(Debug, Clone, Default)]
pub struct XrayQuic {
    pub security: Option<String>,
    pub key: Option<String>,
    pub header_type: String,
}

#[derive(Debug, Clone, Default)]
pub struct XrayKcp {
    pub mtu: Option<u64>,
    pub tti: Option<u64>,
    pub uplink_capacity: Option<u64>,
    pub downlink_capacity: Option<u64>,
    pub congestion: bool,
    pub read_buffer_size: Option<u64>,
    pub write_buffer_size: Option<u64>,
    pub header_type: Option<String>,
}

#[derive(Debug, Clone)]
pub struct XrayHttp2 {
    pub host: Option<String>,
    pub path: String,
    pub headers: Vec<(String, Vec<String>)>,
    pub random_user_agent: bool,
}

impl Default for XrayHttp2 {
    fn default() -> Self {
        Self {
            host: None,
            path: "/".to_owned(),
            headers: Vec::new(),
            random_user_agent: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct XrayTcp {
    pub header_type: String,
    pub request: Option<Value>,
    pub response: Option<Value>,
    pub random_user_agent: bool,
}

impl Default for XrayTcp {
    fn default() -> Self {
        Self {
            header_type: "none".to_owned(),
            request: None,
            response: None,
            random_user_agent: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct XrayMux {
    pub enabled: bool,
    pub concurrency: Option<i64>,
    pub xudp_concurrency: Option<i64>,
    pub xudp_proxy_udp_443: Option<String>,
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
    pub httpupgrade: XrayHttpUpgrade,
    pub grpc: XrayGrpc,
    pub xhttp: XrayXhttp,
    pub xdrive: XrayXdrive,
    pub quic: XrayQuic,
    pub kcp: XrayKcp,
    pub h2: XrayHttp2,
    pub tcp: XrayTcp,
    pub mux: Option<XrayMux>,
    pub sockopt: Option<Map<String, Value>>,
    pub finalmask: Option<Value>,
    pub fragment: Option<Value>,
    pub noises: Option<Value>,
    pub encryption: String,
    pub decryption: String,
    pub shadowsocks_method: Option<String>,
    pub shadowsocks_server_psk: Option<String>,
    pub proxy_auth_userpass: bool,
    pub proxy_udp: bool,
}
