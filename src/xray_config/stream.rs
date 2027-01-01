//! Client and server Xray stream settings rendering.

use rand::RngCore;
use serde_json::{Map, Value, json};

use super::model::*;

const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
];

const GRPC_USER_AGENTS: &[&str] = &[
    "grpc-go/1.65.0",
    "grpc-java/1.65.0",
    "grpc-node/1.65.0",
    "grpc-dotnet/2.65.0",
];

fn random_agent(grpc: bool) -> String {
    let list = if grpc { GRPC_USER_AGENTS } else { USER_AGENTS };
    let mut byte = [0u8; 1];
    rand::rngs::OsRng.fill_bytes(&mut byte);
    list[usize::from(byte[0]) % list.len()].to_owned()
}

impl XraySettings {
    /// Host advertised to subscribers. `client_host` wins; WS/XHTTP/H2 host
    /// fields are the usual CDN/domain fallback.
    pub fn advertised_host(&self) -> Option<&str> {
        self.client_host.as_deref().or(match self.network {
            XrayNetwork::Ws => self.ws.host.as_deref(),
            XrayNetwork::HttpUpgrade => self.httpupgrade.host.as_deref(),
            XrayNetwork::Xhttp => self.xhttp.host.as_deref(),
            XrayNetwork::H2 | XrayNetwork::H3 => self.h2.host.as_deref(),
            XrayNetwork::Tcp
            | XrayNetwork::Grpc
            | XrayNetwork::Xdrive
            | XrayNetwork::Quic
            | XrayNetwork::Kcp => None,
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
                        XrayNetwork::HttpUpgrade => self.httpupgrade.host.as_deref(),
                        XrayNetwork::Xhttp => self.xhttp.host.as_deref(),
                        XrayNetwork::H2 | XrayNetwork::H3 => self.h2.host.as_deref(),
                        XrayNetwork::Grpc => self.grpc.authority.as_deref(),
                        XrayNetwork::Tcp
                        | XrayNetwork::Xdrive
                        | XrayNetwork::Quic
                        | XrayNetwork::Kcp => None,
                    })
            }
            XraySecurity::None => None,
        }
    }

    pub fn public_key(&self) -> Option<String> {
        super::public_key(&self.reality.private_key)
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
        self.apply_client_security(&mut stream)?;
        self.apply_network_settings(&mut stream, true)?;
        self.apply_client_stream_extras(&mut stream);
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
        self.apply_server_security(&mut stream, cert_path, key_path)?;
        self.apply_network_settings(&mut stream, false)?;
        self.apply_server_stream_extras(&mut stream);
        Ok(Value::Object(stream))
    }

    fn apply_client_security(&self, stream: &mut Map<String, Value>) -> Result<(), String> {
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
                if let Some(fingerprint) = &self.tls.fingerprint {
                    tls.insert("fingerprint".into(), Value::String(fingerprint.clone()));
                }
                if let Some(pinned) = &self.tls.pinned_peer_cert_sha256 {
                    tls.insert("pinnedPeerCertSha256".into(), Value::String(pinned.clone()));
                }
                if !self.tls.verify_peer_cert_by_name.is_empty() {
                    tls.insert(
                        "verifyPeerCertByName".into(),
                        Value::String(self.tls.verify_peer_cert_by_name.join(",")),
                    );
                }
                if self.tls.fingerprint.as_deref() == Some("unsafe")
                    && let Some(cipher_suites) = &self.tls.cipher_suites
                {
                    tls.insert("cipherSuites".into(), Value::String(cipher_suites.clone()));
                }
                if let Some(ech) = &self.tls.ech_config_list {
                    tls.insert("echConfigList".into(), Value::String(ech.clone()));
                }
                if let Some(query) = &self.tls.ech_force_query {
                    tls.insert("echForceQuery".into(), Value::String(query.clone()));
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
                reality.insert("show".into(), Value::Bool(false));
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
                if let Some(verify) = &self.reality.mldsa65_verify {
                    reality.insert("mldsa65Verify".into(), Value::String(verify.clone()));
                }
                stream.insert("realitySettings".into(), Value::Object(reality));
            }
        }
        Ok(())
    }

    fn apply_server_security(
        &self,
        stream: &mut Map<String, Value>,
        cert_path: Option<&str>,
        key_path: Option<&str>,
    ) -> Result<(), String> {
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
                if self.reality.server_names.is_empty() {
                    return Err("REALITY needs server_names".into());
                }
                if self.public_key().is_none() {
                    return Err("REALITY private_key is invalid".into());
                }
                stream.insert("security".into(), Value::String("reality".into()));
                let mut reality = Map::new();
                reality.insert("show".into(), Value::Bool(false));
                reality.insert("dest".into(), Value::String(self.reality.dest.clone()));
                reality.insert("xver".into(), json!(0));
                reality.insert(
                    "serverNames".into(),
                    json!(self.reality.server_names.clone()),
                );
                reality.insert(
                    "privateKey".into(),
                    Value::String(self.reality.private_key.clone()),
                );
                reality.insert("shortIds".into(), json!(self.reality.short_ids.clone()));
                if let Some(seed) = &self.reality.mldsa65_seed {
                    reality.insert("mldsa65Seed".into(), Value::String(seed.clone()));
                }
                if let Some(verify) = &self.reality.mldsa65_verify {
                    reality.insert("mldsa65Verify".into(), Value::String(verify.clone()));
                }
                stream.insert("realitySettings".into(), Value::Object(reality));
            }
        }
        Ok(())
    }

    fn apply_client_stream_extras(&self, stream: &mut Map<String, Value>) {
        if let Some(sockopt) = &self.sockopt {
            let mut sockopt = sockopt.clone();
            if self.fragment.is_some() || self.noises.is_some() {
                sockopt.insert("dialerProxy".into(), Value::String("dialer".into()));
            }
            stream.insert("sockopt".into(), Value::Object(sockopt));
        } else if self.fragment.is_some() || self.noises.is_some() {
            stream.insert("sockopt".into(), json!({"dialerProxy": "dialer"}));
        }
        if let Some(finalmask) = &self.finalmask
            && let Some(client_mask) = crate::xray_finalmask::client_view(finalmask)
        {
            stream.insert("finalmask".into(), client_mask);
        }
    }

    fn apply_server_stream_extras(&self, stream: &mut Map<String, Value>) {
        if let Some(sockopt) = &self.sockopt {
            let mut sockopt = sockopt.clone();
            sockopt.remove("dialerProxy");
            if !sockopt.is_empty() {
                stream.insert("sockopt".into(), Value::Object(sockopt));
            }
        }
        if let Some(finalmask) = &self.finalmask {
            stream.insert("finalmask".into(), finalmask.clone());
        }
    }

    fn apply_network_settings(
        &self,
        stream: &mut Map<String, Value>,
        client: bool,
    ) -> Result<(), String> {
        let settings = match self.network {
            XrayNetwork::Tcp => Some(self.tcp_settings(client)),
            XrayNetwork::Ws => Some(self.ws_settings(client)),
            XrayNetwork::HttpUpgrade => Some(self.httpupgrade_settings(client)),
            XrayNetwork::Grpc => Some(self.grpc_settings(client)),
            XrayNetwork::Xhttp => Some(self.xhttp_settings(client)),
            XrayNetwork::Xdrive => self.xdrive_settings(),
            XrayNetwork::Quic => Some(self.quic_settings()),
            XrayNetwork::Kcp => Some(self.kcp_settings()),
            XrayNetwork::H2 | XrayNetwork::H3 => Some(self.h2_settings(client)),
        };
        if let Some(settings) = settings {
            stream.insert(self.network.settings_key().into(), settings);
        }
        Ok(())
    }

    fn tcp_settings(&self, client: bool) -> Value {
        let mut header = Map::new();
        header.insert("type".into(), Value::String(self.tcp.header_type.clone()));
        if self.tcp.header_type == "http" {
            let mut request = self.tcp.request.clone().unwrap_or_else(default_tcp_request);
            if client && self.tcp.random_user_agent {
                request = with_tcp_user_agent(request, &random_agent(false));
            }
            let response = self
                .tcp
                .response
                .clone()
                .unwrap_or_else(default_tcp_response);
            header.insert("request".into(), request);
            header.insert("response".into(), response);
        }
        json!({"header": Value::Object(header)})
    }

    fn ws_settings(&self, client: bool) -> Value {
        let mut ws = Map::new();
        ws.insert("path".into(), Value::String(self.ws.path.clone()));
        if let Some(host) = &self.ws.host {
            ws.insert("host".into(), Value::String(host.clone()));
        }
        let headers = header_map(&self.ws.headers, client && self.ws.random_user_agent, false);
        if !headers.is_empty() {
            ws.insert("headers".into(), Value::Object(headers));
        }
        if let Some(period) = self.ws.heartbeat_period {
            ws.insert("heartbeatPeriod".into(), json!(period));
        }
        Value::Object(ws)
    }

    fn httpupgrade_settings(&self, client: bool) -> Value {
        let mut upgrade = Map::new();
        upgrade.insert("path".into(), Value::String(self.httpupgrade.path.clone()));
        if let Some(host) = &self.httpupgrade.host {
            upgrade.insert("host".into(), Value::String(host.clone()));
        }
        let headers = header_map(
            &self.httpupgrade.headers,
            client && self.httpupgrade.random_user_agent,
            false,
        );
        if !headers.is_empty() {
            upgrade.insert("headers".into(), Value::Object(headers));
        }
        Value::Object(upgrade)
    }

    fn grpc_settings(&self, client: bool) -> Value {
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
        grpc.insert(
            "idle_timeout".into(),
            json!(self.grpc.idle_timeout.unwrap_or(60)),
        );
        grpc.insert(
            "health_check_timeout".into(),
            json!(self.grpc.health_check_timeout.unwrap_or(20)),
        );
        grpc.insert(
            "initial_windows_size".into(),
            json!(self.grpc.initial_windows_size.unwrap_or(35538)),
        );
        if self.grpc.permit_without_stream {
            grpc.insert("permit_without_stream".into(), Value::Bool(true));
        }
        let user_agent = if client && self.grpc.random_user_agent {
            Some(random_agent(true))
        } else {
            self.grpc.user_agent.clone()
        };
        if let Some(user_agent) = user_agent {
            grpc.insert("user_agent".into(), Value::String(user_agent));
        }
        Value::Object(grpc)
    }

    fn xhttp_settings(&self, client: bool) -> Value {
        let mut xhttp = Map::new();
        xhttp.insert("path".into(), Value::String(self.xhttp.path.clone()));
        if let Some(host) = &self.xhttp.host {
            xhttp.insert("host".into(), Value::String(host.clone()));
        }
        if let Some(mode) = &self.xhttp.mode {
            xhttp.insert("mode".into(), Value::String(mode.clone()));
        }
        let mut extra = self.xhttp.extra.clone();
        if client && self.xhttp.random_user_agent {
            let grpc = self
                .xhttp
                .mode
                .as_deref()
                .is_some_and(|mode| matches!(mode, "stream-one" | "stream-up"))
                && !extra
                    .get("noGRPCHeader")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let headers = extra
                .entry("headers".to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            if !headers.is_object() {
                *headers = Value::Object(Map::new());
            }
            if let Some(headers) = headers.as_object_mut() {
                headers.insert("User-Agent".into(), Value::String(random_agent(grpc)));
            }
        }
        if !extra.is_empty() {
            xhttp.insert("extra".into(), Value::Object(extra));
        }
        Value::Object(xhttp)
    }

    fn xdrive_settings(&self) -> Option<Value> {
        (!self.xdrive.settings.is_empty()).then(|| Value::Object(self.xdrive.settings.clone()))
    }

    fn quic_settings(&self) -> Value {
        let mut quic = Map::new();
        if let Some(security) = &self.quic.security {
            quic.insert("security".into(), Value::String(security.clone()));
        }
        if let Some(key) = &self.quic.key {
            quic.insert("key".into(), Value::String(key.clone()));
        }
        quic.insert("header".into(), json!({"type": self.quic.header_type}));
        Value::Object(quic)
    }

    fn kcp_settings(&self) -> Value {
        let mut kcp = Map::new();
        kcp.insert("mtu".into(), json!(self.kcp.mtu.unwrap_or(1350)));
        kcp.insert("tti".into(), json!(self.kcp.tti.unwrap_or(50)));
        kcp.insert(
            "uplinkCapacity".into(),
            json!(self.kcp.uplink_capacity.unwrap_or(5)),
        );
        kcp.insert(
            "downlinkCapacity".into(),
            json!(self.kcp.downlink_capacity.unwrap_or(20)),
        );
        if self.kcp.congestion {
            kcp.insert("congestion".into(), Value::Bool(true));
        }
        kcp.insert(
            "readBufferSize".into(),
            json!(self.kcp.read_buffer_size.unwrap_or(2)),
        );
        kcp.insert(
            "writeBufferSize".into(),
            json!(self.kcp.write_buffer_size.unwrap_or(2)),
        );
        if let Some(header_type) = &self.kcp.header_type {
            kcp.insert("header".into(), json!({"type": header_type}));
        }
        Value::Object(kcp)
    }

    fn h2_settings(&self, client: bool) -> Value {
        let mut http = Map::new();
        http.insert("path".into(), Value::String(self.h2.path.clone()));
        if let Some(host) = &self.h2.host {
            http.insert("host".into(), json!([host]));
        }
        let mut headers = Map::new();
        for (name, values) in &self.h2.headers {
            headers.insert(name.clone(), json!(values));
        }
        if client && self.h2.random_user_agent {
            headers.insert("User-Agent".into(), json!([random_agent(false)]));
        }
        if !headers.is_empty() {
            http.insert("headers".into(), Value::Object(headers));
        }
        Value::Object(http)
    }
}

fn header_map(
    headers: &[(String, String)],
    random_ua: bool,
    lowercase_ua: bool,
) -> Map<String, Value> {
    let mut map = Map::new();
    for (name, value) in headers {
        map.insert(name.clone(), Value::String(value.clone()));
    }
    if random_ua {
        let key = if lowercase_ua {
            "user-agent"
        } else {
            "User-Agent"
        };
        map.insert(key.into(), Value::String(random_agent(false)));
    }
    map
}

fn with_tcp_user_agent(request: Value, user_agent: &str) -> Value {
    let mut request = match request {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    let headers = request
        .entry("headers".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if !headers.is_object() {
        *headers = Value::Object(Map::new());
    }
    if let Some(headers) = headers.as_object_mut() {
        headers.insert("User-Agent".into(), json!([user_agent]));
    }
    Value::Object(request)
}

fn default_tcp_request() -> Value {
    json!({
        "version": "1.1",
        "method": "GET",
        "path": ["/"],
        "headers": {
            "Host": [],
            "User-Agent": [],
            "Accept-Encoding": ["gzip, deflate"],
            "Connection": ["keep-alive"],
            "Pragma": ["no-cache"]
        }
    })
}

fn default_tcp_response() -> Value {
    json!({
        "version": "1.1",
        "status": "200",
        "reason": "OK",
        "headers": {
            "Content-Type": ["application/octet-stream", "video/mpeg"],
            "Transfer-Encoding": ["chunked"],
            "Connection": ["keep-alive"],
            "Pragma": ["no-cache"]
        }
    })
}
