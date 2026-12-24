//! Shared WebSocket transport settings for Shadowsocks inbounds.
//!
//! A Shadowsocks inbound can carry its TCP stream through `v2ray-plugin`
//! (SIP003) while keeping the existing `shadowsocks-go` core. The panel and
//! node read the same `settings.ws` object so links and processes agree.

use serde::Deserialize;
use serde_json::Value;

/// Client-facing and origin-side WebSocket settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WsTransport {
    /// Host header and TLS server name used by the client plugin.
    pub host: String,
    /// WebSocket request path.
    pub path: String,
    /// Plugin listen address on the node. Empty means `0.0.0.0`.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Loopback port used by the Shadowsocks core. Derived from the public
    /// listener port when omitted.
    #[serde(default)]
    pub upstream_port: Option<u16>,
    /// Optional client-facing address when it differs from [`Self::host`].
    #[serde(default)]
    pub client_host: Option<String>,
    /// Client-facing TLS port. Defaults to 443.
    #[serde(default = "default_client_port")]
    pub client_port: u16,
    /// Whether the client plugin should use TLS. The origin plugin stays plain
    /// when TLS is terminated by a CDN or reverse proxy.
    #[serde(default = "default_tls")]
    pub tls: bool,
}

impl WsTransport {
    /// SIP003 plugin option string for a client `ss://` link.
    pub fn plugin_options(&self) -> String {
        let mut options = String::from("v2ray-plugin");
        if self.tls {
            options.push_str(";tls");
        }
        options.push_str(";host=");
        options.push_str(self.host.trim());
        options.push_str(";path=");
        options.push_str(self.path.trim());
        // v2ray-plugin's mux mode must match the server. SS clients commonly
        // default to no mux, so make it explicit in generated links.
        options.push_str(";mux=0");
        options
    }

    /// Address the client should dial.
    pub fn link_host(&self) -> &str {
        self.client_host
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(self.host.trim())
    }

    /// Loopback port for the Shadowsocks core.
    pub fn upstream_port(&self, public_port: u16) -> u16 {
        self.upstream_port.unwrap_or_else(|| {
            if public_port <= u16::MAX - 10_000 {
                public_port + 10_000
            } else {
                public_port.saturating_sub(10_000)
            }
        })
    }

    /// Validate fields that are unsafe to interpolate into a link or argument.
    pub fn validate(&self) -> Result<(), String> {
        crate::url_util::validate_host(&self.host)
            .map_err(|reason| format!("Shadowsocks ws.host is invalid: {reason}"))?;
        if self.host.contains(';') {
            return Err("Shadowsocks ws.host must not contain ';'".to_owned());
        }
        let path = self.path.trim();
        if !path.starts_with('/') {
            return Err("Shadowsocks ws.path must start with '/'".to_owned());
        }
        if path
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ch == ';')
        {
            return Err(
                "Shadowsocks ws.path must not contain whitespace, control, or ';'".to_owned(),
            );
        }
        let listen = self.listen.trim();
        if !listen.is_empty()
            && listen
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err("Shadowsocks ws.listen must not contain whitespace or control".to_owned());
        }
        if let Some(client_host) = self.client_host.as_deref() {
            let client_host = client_host.trim();
            crate::url_util::validate_host(client_host)
                .map_err(|reason| format!("Shadowsocks ws.client_host is invalid: {reason}"))?;
            if client_host.contains(';') {
                return Err("Shadowsocks ws.client_host must not contain ';'".to_owned());
            }
        }
        if self.client_port == 0 {
            return Err("Shadowsocks ws.client_port must be between 1 and 65535".to_owned());
        }
        if let Some(port) = self.upstream_port
            && port == 0
        {
            return Err("Shadowsocks ws.upstream_port must be between 1 and 65535".to_owned());
        }
        Ok(())
    }
}

/// Parse WS settings from an inbound's JSON object.
pub fn ws_transport(settings: &Value) -> Option<WsTransport> {
    let transport = settings.get("transport")?.as_str()?;
    if !matches!(transport, "websocket" | "ws" | "v2ray-plugin") {
        return None;
    }
    serde_json::from_value(settings.get("ws")?.clone()).ok()
}

fn default_listen() -> String {
    "0.0.0.0".to_owned()
}

fn default_client_port() -> u16 {
    443
}

fn default_tls() -> bool {
    true
}
