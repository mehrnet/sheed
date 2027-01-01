//! Client share links generated from inbound settings and user credentials.
//!
//! The panel is the source of truth for inbound settings, so it can render the
//! exact link a client should import without asking the node. Links follow the
//! de-facto `wireguard://` format used by v2rayN/v2rayNG, Hiddify, and NekoBox:
//!
//! ```text
//! wireguard://<client-private-key>@<host>:<port>?publickey=<server-public-key>&address=<client-address>&mtu=<mtu>#<name>
//! ```
//!
//! AmneziaWG uses the same shape with the `awg://` scheme and lower-case
//! obfuscation parameters (`jc`, `jmin`, `jmax`, `s1`, `s2`, `h1`-`h4`).
//! OpenVPN uses `ovpn://` with the complete profile in base64.

use crate::store::InboundRecord;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Default client MTU. Mobile networks commonly need less than WireGuard's
/// 1420, and the rendered `.conf` uses the same default.
const DEFAULT_MTU: u64 = 1280;

/// Whether this protocol's node renderer expects a panel-allocated listener
/// group for every open egress route once grouping is active.
pub(crate) fn grouped_listener_protocol(protocol: &str, settings: &Value) -> bool {
    match protocol {
        "wireguard" | "amneziawg" | "openvpn" | "hysteria2" | "trojan" | "socks" | "http"
        | "mixed" | "vless" | "vmess" => true,
        "shadowsocks" => {
            crate::xray_config::uses_xray_engine("shadowsocks", settings)
                || crate::control::ws_transport(settings).is_none()
        }
        _ => false,
    }
}

/// Whether a protocol can safely share an egress listener group with the
/// selected outbound. Hysteria 2 has no dialer mark support, so only direct
/// egress is safe; every other grouped protocol pins sockets by mark.
pub(crate) fn grouped_egress_supported(protocol: &str, outbound_protocol: Option<&str>) -> bool {
    protocol != "hysteria2" || outbound_protocol == Some("direct")
}

/// Port and optional client subnet for a shared-port egress group.
#[derive(Debug, Clone, Copy)]
pub struct GroupEndpoint<'a> {
    pub port: u16,
    /// Server address (for example `10.66.1.1/24`) for tunnel protocols.
    pub address: Option<&'a str>,
}

/// Build a `wireguard://` or `awg://` share link for one subscription.
///
/// `host` is the advertised node address and `remark` labels the link in the
/// client. Returns `None` when the inbound is not WireGuard/AmneziaWG, is
/// disabled, has no public address, or lacks the settings/credentials a client
/// needs.
pub fn wireguard_link(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
) -> Option<String> {
    wireguard_link_with_group(inbound, subscription_id, host, remark, None)
}

/// Group-aware variant of [`wireguard_link`].
pub fn wireguard_link_with_group(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
    group: Option<GroupEndpoint<'_>>,
) -> Option<String> {
    if !matches!(inbound.protocol.as_str(), "wireguard" | "amneziawg") || !inbound.enabled {
        return None;
    }
    let host = crate::url_util::format_host(host).ok()?;
    let interface = inbound.settings.get("interface")?;
    let server_private = interface.get("private_key")?.as_str()?;
    let server_public = crate::panel::provision::wireguard_public_key(server_private)?;
    let port = match group {
        Some(group) => u64::from(group.port),
        None => interface.get("listen_port")?.as_u64()?,
    };
    if !(1..=u16::MAX as u64).contains(&port) {
        return None;
    }
    let user = inbound
        .users
        .iter()
        .find(|user| user.subscription_id == subscription_id && user.enabled)?;
    let client_private = user.credentials.get("private_key")?.as_str()?;
    let stored_address = user.credentials.get("allowed_ips")?.as_str()?;
    let client_address = match group.and_then(|group| group.address) {
        Some(group_address) => remap_allowed_ips(
            stored_address,
            interface.get("address")?.as_str()?,
            group_address,
        ),
        None => stored_address.to_owned(),
    };
    let mtu = interface
        .get("mtu")
        .and_then(Value::as_u64)
        .filter(|mtu| *mtu > 0)
        .unwrap_or(DEFAULT_MTU);

    let scheme = if inbound.protocol == "amneziawg" {
        "awg"
    } else {
        "wireguard"
    };
    let mut link = format!(
        "{scheme}://{}@{}:{}",
        percent_encode(client_private),
        host,
        port
    );
    link.push_str(&format!("?publickey={}", percent_encode(&server_public)));
    link.push_str(&format!("&address={}", percent_encode(&client_address)));
    link.push_str(&format!("&mtu={mtu}"));
    if let Some(preshared) = user
        .credentials
        .get("preshared_key")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    {
        link.push_str(&format!("&presharedkey={}", percent_encode(preshared)));
    }
    if let Some(keepalive) = user
        .credentials
        .get("persistent_keepalive")
        .and_then(Value::as_u64)
        .filter(|value| *value > 0)
    {
        link.push_str(&format!("&keepalive={keepalive}"));
    }
    if inbound.protocol == "amneziawg" {
        // Hiddify's awg:// parser reads the same lowercase keys as .conf.
        for (key, alias) in [
            ("jc", "Jc"),
            ("jmin", "Jmin"),
            ("jmax", "Jmax"),
            ("s1", "S1"),
            ("s2", "S2"),
            ("h1", "H1"),
            ("h2", "H2"),
            ("h3", "H3"),
            ("h4", "H4"),
        ] {
            if let Some(value) = interface
                .get(key)
                .or_else(|| interface.get(alias))
                .and_then(uri_value)
            {
                link.push('&');
                link.push_str(key);
                link.push('=');
                link.push_str(&percent_encode(&value));
            }
        }
    }
    if !remark.trim().is_empty() {
        link.push('#');
        link.push_str(&percent_encode(remark.trim()));
    }
    Some(link)
}

/// Build an `ovpn://` link carrying the complete OpenVPN profile in base64.
///
/// Hiddify and similar clients read `ovpn://<base64-profile>?user=…&pass=…#Name`.
/// The profile itself must contain inline certificates and keys, which the
/// panel's OpenVPN profile builder already does.
pub fn openvpn_uri(
    profile: &str,
    remark: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> String {
    let mut link = format!("ovpn://{}", BASE64.encode(profile.trim()));
    let mut params = Vec::new();
    if let Some(username) = username.map(str::trim).filter(|value| !value.is_empty()) {
        params.push(format!("user={}", percent_encode(username)));
    }
    if let Some(password) = password.filter(|value| !value.is_empty()) {
        params.push(format!("pass={}", percent_encode(password)));
    }
    if !params.is_empty() {
        link.push('?');
        link.push_str(&params.join("&"));
    }
    if !remark.trim().is_empty() {
        link.push('#');
        link.push_str(&percent_encode(remark.trim()));
    }
    link
}

/// Build a SIP002 `ss://` link for one subscription on one Shadowsocks inbound.
///
/// Shadowsocks 2022 multi-user links carry the identity key and the user key in
/// the userinfo as `method:iPSK:uPSK`, matching v2rayN/v2rayNG, Hiddify, and
/// NekoBox. Returns `None` when the inbound is not Shadowsocks, is disabled, or
/// lacks the settings/credentials a client needs.
pub fn shadowsocks_link(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
) -> Option<String> {
    shadowsocks_link_with_group(inbound, subscription_id, host, remark, None)
}

/// Group-aware variant of [`shadowsocks_link`].
pub fn shadowsocks_link_with_group(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
    group: Option<GroupEndpoint<'_>>,
) -> Option<String> {
    if inbound.protocol != "shadowsocks" || !inbound.enabled {
        return None;
    }
    if crate::xray_config::uses_xray_engine("shadowsocks", &inbound.settings) {
        return shadowsocks_xray_link_with_group(inbound, subscription_id, host, remark, group);
    }
    let host = host.trim();
    if host.is_empty() {
        return None;
    }
    let method = inbound.settings.get("method")?.as_str()?.trim();
    let ws = crate::control::ws_transport(&inbound.settings);
    // WebSocket links dial the public/CDN endpoint, never the node's
    // listener-group origin port. `group.port` only belongs to the server
    // listener that sits behind the WebSocket reverse proxy.
    let port = match (&ws, group) {
        (Some(ws), _) => u64::from(ws.client_port),
        (None, Some(group)) => u64::from(group.port),
        (None, None) => inbound.settings.get("port")?.as_u64()?,
    };
    if !(1..=u16::MAX as u64).contains(&port) {
        return None;
    }
    if let Some(ws) = &ws {
        ws.validate().ok()?;
    }
    let host = ws
        .as_ref()
        .map_or_else(|| host.trim(), crate::control::WsTransport::link_host);
    let host = crate::url_util::format_host(host).ok()?;
    let server_psk = inbound.settings.get("server_psk")?.as_str()?.trim();
    let user = inbound
        .users
        .iter()
        .find(|user| user.subscription_id == subscription_id && user.enabled)?;
    let u_psk = user.credentials.get("u_psk")?.as_str()?.trim();
    let userinfo = format!(
        "{}:{}:{}",
        percent_encode(method),
        percent_encode(server_psk),
        percent_encode(u_psk)
    );
    let mut link = format!("ss://{userinfo}@{host}:{port}");
    if let Some(ws) = &ws {
        link.push_str("?plugin=");
        link.push_str(&percent_encode(&ws.plugin_options()));
    }
    if !remark.trim().is_empty() {
        link.push('#');
        link.push_str(&percent_encode(remark.trim()));
    }
    Some(link)
}

fn shadowsocks_xray_link_with_group(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
    group: Option<GroupEndpoint<'_>>,
) -> Option<String> {
    if !crate::xray_config::link_representable("shadowsocks", &inbound.settings) {
        return None;
    }
    let cfg = crate::xray_config::parse_settings("shadowsocks", &inbound.settings).ok()?;
    let method = cfg.shadowsocks_method.as_deref()?;
    let server_psk = cfg.shadowsocks_server_psk.as_deref()?;
    let user = inbound
        .users
        .iter()
        .find(|user| user.subscription_id == subscription_id && user.enabled)?;
    let u_psk = user.credentials.get("u_psk")?.as_str()?.trim();
    let (host, port) = xray_link_endpoint(&cfg, host, group)?;
    let userinfo = format!(
        "{}:{}:{}",
        percent_encode(method),
        percent_encode(server_psk),
        percent_encode(u_psk)
    );
    let mut link = format!("ss://{userinfo}@{host}:{port}");
    match (cfg.network, cfg.security) {
        (crate::xray_config::XrayNetwork::Tcp, crate::xray_config::XraySecurity::None) => {}
        (
            crate::xray_config::XrayNetwork::Ws,
            crate::xray_config::XraySecurity::None | crate::xray_config::XraySecurity::Tls,
        ) => {
            let tls = cfg.security == crate::xray_config::XraySecurity::Tls;
            let plugin_host = cfg
                .ws
                .host
                .as_deref()
                .or_else(|| cfg.effective_sni())
                .unwrap_or(host.as_str());
            let plugin = format!(
                "v2ray-plugin{};host={};path={};mux=0",
                if tls { ";tls" } else { "" },
                plugin_host,
                cfg.ws.path
            );
            link.push_str("?plugin=");
            link.push_str(&percent_encode(&plugin));
        }
        _ => return None,
    }
    if !remark.trim().is_empty() {
        link.push('#');
        link.push_str(&percent_encode(remark.trim()));
    }
    Some(link)
}

/// Build an Xray custom outbound for clients, such as v2rayNG, that cannot
/// preserve a SIP003 `plugin` query in an `ss://` link.
pub fn shadowsocks_v2rayng_outbound(
    inbound: &InboundRecord,
    subscription_id: u64,
    remark: &str,
) -> Option<Value> {
    if inbound.protocol != "shadowsocks" || !inbound.enabled {
        return None;
    }
    let ws = crate::control::ws_transport(&inbound.settings)?;
    ws.validate().ok()?;
    let method = inbound.settings.get("method")?.as_str()?.trim();
    let server_psk = inbound.settings.get("server_psk")?.as_str()?.trim();
    let user = inbound
        .users
        .iter()
        .find(|user| user.subscription_id == subscription_id && user.enabled)?;
    let u_psk = user.credentials.get("u_psk")?.as_str()?.trim();
    let mut stream = serde_json::json!({
        "network": "ws",
        "security": if ws.tls { "tls" } else { "none" },
        "wsSettings": {
            "path": ws.path.trim(),
            "host": ws.host.trim()
        }
    });
    if ws.tls {
        stream["tlsSettings"] = serde_json::json!({
            "serverName": ws.host.trim()
        });
    }
    Some(serde_json::json!({
        "tag": remark.trim(),
        "protocol": "shadowsocks",
        "mux": {
            "enabled": false,
            "concurrency": -1
        },
        "settings": {
            "address": crate::url_util::normalize_host(ws.link_host()).ok()?,
            "port": ws.client_port,
            "method": method,
            "password": format!("{server_psk}:{u_psk}"),
            "level": 0
        },
        "streamSettings": stream
    }))
}

/// Wrap an Xray proxy outbound in the shared subscription config template.
///
/// Both the v2rayNG compatibility format and the generic `xray` format use the
/// same loopback inbounds, DNS settings, and routing rules. Callers keep their
/// protocol-specific outbound builder and only need to put its proxy outbound
/// in `tag: "proxy"` for the routing rules to select it.
pub fn xray_config_with_outbound(remark: &str, outbound: Value) -> Value {
    xray_config_with_outbounds(remark, vec![outbound])
}

/// Wrap a primary outbound and any extra dialer outbounds in the shared config.
pub fn xray_config_with_outbounds(remark: &str, outbounds: Vec<Value>) -> Value {
    let mut all = outbounds;
    all.push(serde_json::json!({
        "protocol": "freedom",
        "tag": "direct"
    }));
    all.push(serde_json::json!({
        "protocol": "blackhole",
        "settings": {},
        "tag": "block"
    }));
    all.push(serde_json::json!({
        "protocol": "dns",
        "tag": "dns-out"
    }));
    serde_json::json!({
        "remarks": remark.trim(),
        "log": { "loglevel": "warning" },
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {
                    "auth": "noauth",
                    "udp": true
                },
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"]
                }
            },
            {
                "tag": "http",
                "listen": "127.0.0.1",
                "port": 10809,
                "protocol": "http",
                "settings": {},
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"]
                }
            }
        ],
        "outbounds": all,
        "dns": {
            "servers": [
                "https://8.8.8.8/dns-query",
                "https://1.1.1.1/dns-query"
            ],
            "queryStrategy": "UseIPv4"
        },
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {
                    "type": "field",
                    "port": "53",
                    "outboundTag": "dns-out"
                },
                {
                    "type": "field",
                    "network": "udp",
                    "port": "443",
                    "outboundTag": "block"
                },
                {
                    "type": "field",
                    "ip": ["1.1.1.1", "8.8.8.8"],
                    "outboundTag": "proxy"
                },
                {
                    "type": "field",
                    "domain": ["regexp:\\.ir$"],
                    "outboundTag": "direct"
                },
                {
                    "type": "field",
                    "ip": [
                        "127.0.0.0/8",
                        "10.0.0.0/8",
                        "172.16.0.0/12",
                        "192.168.0.0/16",
                        "169.254.0.0/16",
                        "::1/128",
                        "fc00::/7",
                        "fe80::/10"
                    ],
                    "outboundTag": "direct"
                }
            ]
        }
    })
}

/// Wrap a Shadowsocks WS outbound in a minimal full Xray config.
///
/// v2rayNG releases before custom-outbound import support accept this via the
/// long-standing custom-config importer. The client adds its own TUN inbound.
pub fn shadowsocks_v2rayng_config(
    inbound: &InboundRecord,
    subscription_id: u64,
    remark: &str,
) -> Option<Value> {
    let mut outbound = shadowsocks_v2rayng_outbound(inbound, subscription_id, remark)?;
    // Routing rules reference this tag; keep the human-readable remark at the
    // config level instead.
    outbound["tag"] = serde_json::json!("proxy");
    Some(xray_config_with_outbound(remark, outbound))
}

/// SHA-256 of the server certificate's DER, lower-case hex without separators.
///
/// `pinSHA256` lets a client verify a self-signed certificate instead of
/// blindly trusting any TLS endpoint with `insecure=1`.
fn cert_pin_sha256(settings: &Value) -> Option<String> {
    if let Some(pin) = settings
        .get("pin_sha256")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if pin.len() != 64 || !pin.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return None;
        }
        return Some(pin.to_ascii_lowercase());
    }
    let pem = settings.get("cert_pem").and_then(Value::as_str)?;
    let body = pem
        .split("-----BEGIN CERTIFICATE-----")
        .nth(1)?
        .split("-----END CERTIFICATE-----")
        .next()?;
    let der = BASE64
        .decode(body.split_whitespace().collect::<String>())
        .ok()?;
    Some(hex::encode(Sha256::digest(der)))
}

/// Build a `socks5://` link for one subscription on one inbound.
pub fn socks_link_with_group(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
    group: Option<GroupEndpoint<'_>>,
) -> Option<String> {
    proxy_link(
        inbound,
        subscription_id,
        host,
        remark,
        group,
        "socks5",
        &["socks", "mixed"],
    )
}

/// Build an `http://` proxy link for one subscription on one inbound.
pub fn http_link_with_group(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
    group: Option<GroupEndpoint<'_>>,
) -> Option<String> {
    proxy_link(
        inbound,
        subscription_id,
        host,
        remark,
        group,
        "http",
        &["http", "mixed"],
    )
}

fn proxy_link(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
    group: Option<GroupEndpoint<'_>>,
    scheme: &str,
    protocols: &[&str],
) -> Option<String> {
    if !inbound.enabled || !protocols.contains(&inbound.protocol.as_str()) {
        return None;
    }
    let (host, port) = if crate::xray_config::uses_xray_engine(&inbound.protocol, &inbound.settings)
    {
        if !crate::xray_config::link_representable(&inbound.protocol, &inbound.settings) {
            return None;
        }
        let cfg = crate::xray_config::parse_settings(&inbound.protocol, &inbound.settings).ok()?;
        let (host, port) = xray_link_endpoint(&cfg, host, group)?;
        (host, port)
    } else {
        let host = crate::url_util::format_host(host).ok()?;
        let port = match group {
            Some(group) => u64::from(group.port),
            None => inbound.settings.get("port")?.as_u64()?,
        };
        if !(1..=u16::MAX as u64).contains(&port) {
            return None;
        }
        (host, port)
    };
    let auth = inbound
        .settings
        .get("auth")
        .and_then(Value::as_str)
        .unwrap_or("none");
    let mut userinfo = String::new();
    if auth == "userpass" {
        let user = inbound
            .users
            .iter()
            .find(|user| user.subscription_id == subscription_id && user.enabled)?;
        let username = user.credentials.get("username")?.as_str()?.trim();
        let password = user.credentials.get("password")?.as_str()?.trim();
        if username.is_empty() || password.is_empty() {
            return None;
        }
        userinfo = format!("{}:{}@", percent_encode(username), percent_encode(password));
    }
    let mut link = format!("{scheme}://{userinfo}{host}:{port}");
    if !remark.trim().is_empty() {
        link.push('#');
        link.push_str(&percent_encode(remark.trim()));
    }
    Some(link)
}

/// Build a `trojan://` link for one subscription on a CDN/WebSocket inbound.
///
/// The origin uses Trojan-Go's plaintext WebSocket transport; the client dials
/// the CDN host on `ws.client_port` with TLS and the configured WS path.
pub fn trojan_link_with_group(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
    group: Option<GroupEndpoint<'_>>,
) -> Option<String> {
    if inbound.protocol != "trojan" || !inbound.enabled {
        return None;
    }
    if crate::xray_config::uses_xray_engine("trojan", &inbound.settings) {
        return trojan_xray_link_with_group(inbound, subscription_id, host, remark, group);
    }
    let ws = crate::control::ws_transport(&inbound.settings)?;
    ws.validate().ok()?;
    let user = inbound
        .users
        .iter()
        .find(|user| user.subscription_id == subscription_id && user.enabled)?;
    let password = user
        .credentials
        .get("password")?
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    let host = crate::url_util::format_host(ws.link_host()).ok()?;
    let mut params = vec![
        "type=ws".to_owned(),
        format!("security={}", if ws.tls { "tls" } else { "none" }),
        format!("host={}", percent_encode(ws.host.trim())),
        format!("path={}", percent_encode(ws.path.trim())),
    ];
    if ws.tls {
        params.push(format!("sni={}", percent_encode(ws.host.trim())));
    }
    let mut link = format!(
        "trojan://{}@{}:{}?{}",
        percent_encode(password),
        host,
        ws.client_port,
        params.join("&")
    );
    if !remark.trim().is_empty() {
        link.push('#');
        link.push_str(&percent_encode(remark.trim()));
    }
    Some(link)
}

fn trojan_xray_link_with_group(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
    group: Option<GroupEndpoint<'_>>,
) -> Option<String> {
    if !crate::xray_config::link_representable("trojan", &inbound.settings) {
        return None;
    }
    let cfg = crate::xray_config::parse_settings("trojan", &inbound.settings).ok()?;
    let user = inbound
        .users
        .iter()
        .find(|user| user.subscription_id == subscription_id && user.enabled)?;
    let password = user
        .credentials
        .get("password")?
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    let (host, port) = xray_link_endpoint(&cfg, host, group)?;
    let mut params = vec![("security".into(), cfg.security.as_str().to_owned())];
    if let Some(flow) = &cfg.flow {
        params.push(("flow".into(), flow.clone()));
    }
    params.extend(xray_transport_query(&cfg, &host));
    params.extend(xray_tls_query(&cfg, &host)?);
    xray_finalmask_params(&cfg, &mut params);
    let mut link = format!(
        "trojan://{}@{}:{}?{}",
        percent_encode(password),
        host,
        port,
        format_xray_query(&params)
    );
    if !remark.trim().is_empty() {
        link.push('#');
        link.push_str(&percent_encode(remark.trim()));
    }
    Some(link)
}

fn xray_link_endpoint(
    cfg: &crate::xray_config::XraySettings,
    host: &str,
    group: Option<GroupEndpoint<'_>>,
) -> Option<(String, u64)> {
    let raw_host = cfg.advertised_host().unwrap_or(host);
    let host = crate::url_util::format_host(raw_host).ok()?;
    let port = cfg
        .client_port
        .map(u64::from)
        .or_else(|| group.map(|group| u64::from(group.port)))
        .unwrap_or(u64::from(cfg.port));
    (1..=u64::from(u16::MAX))
        .contains(&port)
        .then_some((host, port))
}

fn xray_tls_query(
    cfg: &crate::xray_config::XraySettings,
    host: &str,
) -> Option<Vec<(String, String)>> {
    let mut params = Vec::new();
    match cfg.security {
        crate::xray_config::XraySecurity::None => {}
        crate::xray_config::XraySecurity::Tls => {
            if let Some(sni) = cfg.effective_sni().or(Some(host)) {
                params.push(("sni".into(), sni.to_owned()));
            }
            if !cfg.tls.alpn.is_empty() {
                params.push(("alpn".into(), cfg.tls.alpn.join(",")));
            }
            if cfg.tls.insecure {
                params.push(("allowInsecure".into(), "1".into()));
            }
            if let Some(fingerprint) = &cfg.tls.fingerprint {
                params.push(("fp".into(), fingerprint.clone()));
            }
            if let Some(pinned) = &cfg.tls.pinned_peer_cert_sha256 {
                params.push(("pcs".into(), pinned.clone()));
                params.push(("pinSHA256".into(), pinned.clone()));
            }
            if !cfg.tls.verify_peer_cert_by_name.is_empty() {
                params.push(("vcn".into(), cfg.tls.verify_peer_cert_by_name.join(",")));
            }
            if cfg.tls.fingerprint.as_deref() == Some("unsafe")
                && let Some(cipher_suites) = &cfg.tls.cipher_suites
            {
                params.push(("cs".into(), cipher_suites.clone()));
            }
            if let Some(ech) = &cfg.tls.ech_config_list {
                params.push(("ech".into(), ech.clone()));
            }
            if let Some(query) = &cfg.tls.ech_force_query {
                params.push(("echForceQuery".into(), query.clone()));
            }
        }
        crate::xray_config::XraySecurity::Reality => {
            let sni = cfg.effective_sni()?;
            let public = cfg.public_key()?;
            params.push(("sni".into(), sni.to_owned()));
            params.push(("fp".into(), cfg.reality.fingerprint.clone()));
            params.push(("pbk".into(), public));
            if let Some(short_id) = cfg.reality_short_id() {
                params.push(("sid".into(), short_id.to_owned()));
            }
            if !cfg.reality.spider_x.is_empty() {
                params.push(("spx".into(), cfg.reality.spider_x.clone()));
            }
            if let Some(verify) = &cfg.reality.mldsa65_verify {
                params.push(("pqv".into(), verify.clone()));
            }
        }
    }
    Some(params)
}

fn xray_transport_query(
    cfg: &crate::xray_config::XraySettings,
    host: &str,
) -> Vec<(String, String)> {
    let header_type = match cfg.network {
        crate::xray_config::XrayNetwork::Tcp => cfg.tcp.header_type.clone(),
        crate::xray_config::XrayNetwork::Quic => cfg.quic.header_type.clone(),
        crate::xray_config::XrayNetwork::Kcp => {
            cfg.kcp.header_type.clone().unwrap_or_else(|| "none".into())
        }
        _ => "none".into(),
    };
    let mut params = vec![
        ("type".into(), cfg.network.as_str().to_owned()),
        ("headerType".into(), header_type),
    ];
    match cfg.network {
        crate::xray_config::XrayNetwork::Tcp => {}
        crate::xray_config::XrayNetwork::Ws => {
            params.push(("path".into(), cfg.ws.path.clone()));
            let ws_host = cfg.ws.host.as_deref().or_else(|| cfg.effective_sni());
            if let Some(ws_host) = ws_host {
                params.push(("host".into(), ws_host.to_owned()));
            } else {
                params.push(("host".into(), host.to_owned()));
            }
            if let Some(period) = cfg.ws.heartbeat_period {
                params.push(("heartbeatPeriod".into(), period.to_string()));
            }
        }
        crate::xray_config::XrayNetwork::HttpUpgrade => {
            params.push(("path".into(), cfg.httpupgrade.path.clone()));
            let upgrade_host = cfg
                .httpupgrade
                .host
                .as_deref()
                .or_else(|| cfg.effective_sni());
            if let Some(upgrade_host) = upgrade_host {
                params.push(("host".into(), upgrade_host.to_owned()));
            }
        }
        crate::xray_config::XrayNetwork::Grpc => {
            params.push(("serviceName".into(), cfg.grpc.service_name.clone()));
            params.push((
                "mode".into(),
                if cfg.grpc.multi_mode { "multi" } else { "gun" }.into(),
            ));
            if let Some(authority) = &cfg.grpc.authority {
                params.push(("authority".into(), authority.clone()));
            }
        }
        crate::xray_config::XrayNetwork::Xhttp => {
            params.push(("path".into(), cfg.xhttp.path.clone()));
            if let Some(host) = &cfg.xhttp.host {
                params.push(("host".into(), host.clone()));
            }
            if let Some(mode) = &cfg.xhttp.mode {
                params.push(("mode".into(), mode.clone()));
            }
            if !cfg.xhttp.extra.is_empty()
                && let Ok(extra) = serde_json::to_string(&cfg.xhttp.extra)
            {
                params.push(("extra".into(), extra));
            }
        }
        crate::xray_config::XrayNetwork::Xdrive => {}
        crate::xray_config::XrayNetwork::Quic => {
            if let Some(key) = &cfg.quic.key {
                params.push(("key".into(), key.clone()));
            }
            if let Some(security) = &cfg.quic.security {
                params.push(("quicSecurity".into(), security.clone()));
            }
        }
        crate::xray_config::XrayNetwork::Kcp => {
            if let Some(tti) = cfg.kcp.tti {
                params.push(("tti".into(), tti.to_string()));
            }
            if let Some(mtu) = cfg.kcp.mtu {
                params.push(("mtu".into(), mtu.to_string()));
            }
        }
        crate::xray_config::XrayNetwork::H2 | crate::xray_config::XrayNetwork::H3 => {
            params.push(("path".into(), cfg.h2.path.clone()));
            if let Some(host) = &cfg.h2.host {
                params.push(("host".into(), host.clone()));
            }
        }
    }
    params
}

fn xray_finalmask_params(
    cfg: &crate::xray_config::XraySettings,
    params: &mut Vec<(String, String)>,
) {
    if let Some(finalmask) = cfg.finalmask_link() {
        params.push(("fm".into(), finalmask));
    }
    if cfg.security != crate::xray_config::XraySecurity::None
        && let Some(fragment) = cfg.legacy_fragment_link()
    {
        params.push(("fragment".into(), fragment));
    }
}

fn format_xray_query(params: &[(String, String)]) -> String {
    params
        .iter()
        .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Build a `vless://` link for one subscription on one Xray inbound.
pub fn vless_link(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
) -> Option<String> {
    vless_link_with_group(inbound, subscription_id, host, remark, None)
}

/// Group-aware variant of [`vless_link`].
pub fn vless_link_with_group(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
    group: Option<GroupEndpoint<'_>>,
) -> Option<String> {
    if inbound.protocol != "vless" || !inbound.enabled {
        return None;
    }
    if !crate::xray_config::link_representable("vless", &inbound.settings) {
        return None;
    }
    let cfg = crate::xray_config::parse_settings("vless", &inbound.settings).ok()?;
    let user = inbound
        .users
        .iter()
        .find(|user| user.subscription_id == subscription_id && user.enabled)?;
    let uuid = crate::xray_config::validate_user(&user.credentials).ok()?;
    let (host, port) = xray_link_endpoint(&cfg, host, group)?;
    let mut params = vec![
        ("encryption".into(), cfg.encryption.clone()),
        ("security".into(), cfg.security.as_str().into()),
    ];
    if let Some(flow) = &cfg.flow {
        params.push(("flow".into(), flow.clone()));
    }
    params.extend(xray_transport_query(&cfg, &host));
    params.extend(xray_tls_query(&cfg, &host)?);
    xray_finalmask_params(&cfg, &mut params);
    let mut link = format!(
        "vless://{}@{}:{}?{}",
        percent_encode(&uuid),
        host,
        port,
        format_xray_query(&params)
    );
    if !remark.trim().is_empty() {
        link.push('#');
        link.push_str(&percent_encode(remark.trim()));
    }
    Some(link)
}

/// Build a `vmess://` link for one subscription on one Xray inbound.
pub fn vmess_link(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
) -> Option<String> {
    vmess_link_with_group(inbound, subscription_id, host, remark, None)
}

/// Group-aware variant of [`vmess_link`].
pub fn vmess_link_with_group(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
    group: Option<GroupEndpoint<'_>>,
) -> Option<String> {
    if inbound.protocol != "vmess" || !inbound.enabled {
        return None;
    }
    if !crate::xray_config::link_representable("vmess", &inbound.settings) {
        return None;
    }
    let cfg = crate::xray_config::parse_settings("vmess", &inbound.settings).ok()?;
    let user = inbound
        .users
        .iter()
        .find(|user| user.subscription_id == subscription_id && user.enabled)?;
    let uuid = crate::xray_config::validate_user(&user.credentials).ok()?;
    let (host, port) = xray_link_endpoint(&cfg, host, group)?;
    let (network, host_header, path, header_type) = match cfg.network {
        crate::xray_config::XrayNetwork::Tcp => ("tcp", "", "", cfg.tcp.header_type.as_str()),
        crate::xray_config::XrayNetwork::Ws => (
            "ws",
            cfg.ws.host.as_deref().unwrap_or(""),
            cfg.ws.path.as_str(),
            "none",
        ),
        crate::xray_config::XrayNetwork::HttpUpgrade => (
            "httpupgrade",
            cfg.httpupgrade.host.as_deref().unwrap_or(""),
            cfg.httpupgrade.path.as_str(),
            "none",
        ),
        crate::xray_config::XrayNetwork::Grpc => (
            "grpc",
            cfg.grpc.authority.as_deref().unwrap_or(""),
            cfg.grpc.service_name.as_str(),
            if cfg.grpc.multi_mode { "multi" } else { "gun" },
        ),
        crate::xray_config::XrayNetwork::Xhttp => (
            "xhttp",
            cfg.xhttp.host.as_deref().unwrap_or(""),
            cfg.xhttp.path.as_str(),
            cfg.xhttp.mode.as_deref().unwrap_or("auto"),
        ),
        crate::xray_config::XrayNetwork::Xdrive => ("xdrive", "", "", "none"),
        crate::xray_config::XrayNetwork::Quic => (
            "quic",
            cfg.quic.security.as_deref().unwrap_or(""),
            cfg.quic.key.as_deref().unwrap_or(""),
            cfg.quic.header_type.as_str(),
        ),
        crate::xray_config::XrayNetwork::Kcp => (
            "kcp",
            "",
            "",
            cfg.kcp.header_type.as_deref().unwrap_or("none"),
        ),
        crate::xray_config::XrayNetwork::H2 => (
            "h2",
            cfg.h2.host.as_deref().unwrap_or(""),
            cfg.h2.path.as_str(),
            "none",
        ),
        crate::xray_config::XrayNetwork::H3 => (
            "h3",
            cfg.h2.host.as_deref().unwrap_or(""),
            cfg.h2.path.as_str(),
            "none",
        ),
    };
    let mut value = serde_json::Map::new();
    value.insert("v".into(), "2".into());
    value.insert("ps".into(), remark.trim().into());
    value.insert("add".into(), host.clone().into());
    value.insert("port".into(), port.to_string().into());
    value.insert("id".into(), uuid.into());
    value.insert("aid".into(), "0".into());
    value.insert("scy".into(), cfg.vmess_security.clone().into());
    value.insert("net".into(), network.into());
    value.insert("type".into(), header_type.into());
    value.insert("host".into(), host_header.into());
    value.insert("path".into(), path.into());
    if cfg.network == crate::xray_config::XrayNetwork::Xhttp
        && !cfg.xhttp.extra.is_empty()
        && let Ok(extra) = serde_json::to_string(&cfg.xhttp.extra)
    {
        value.insert("extra".into(), extra.into());
    }
    value.insert(
        "tls".into(),
        match cfg.security {
            crate::xray_config::XraySecurity::None => "",
            other => other.as_str(),
        }
        .into(),
    );
    if let Some(sni) = cfg.effective_sni().or_else(|| {
        (cfg.security == crate::xray_config::XraySecurity::Tls).then_some(host.as_str())
    }) {
        value.insert("sni".into(), sni.into());
    }
    if !cfg.tls.alpn.is_empty() {
        value.insert("alpn".into(), cfg.tls.alpn.join(",").into());
    }
    if cfg.tls.insecure {
        value.insert("insecure".into(), "1".into());
    }
    if let Some(fingerprint) = &cfg.tls.fingerprint {
        value.insert("fp".into(), fingerprint.clone().into());
    }
    if let Some(pinned) = &cfg.tls.pinned_peer_cert_sha256 {
        value.insert("pcs".into(), pinned.clone().into());
        value.insert("pinSHA256".into(), pinned.clone().into());
    }
    if !cfg.tls.verify_peer_cert_by_name.is_empty() {
        value.insert(
            "vcn".into(),
            cfg.tls.verify_peer_cert_by_name.join(",").into(),
        );
    }
    if cfg.tls.fingerprint.as_deref() == Some("unsafe")
        && let Some(cipher_suites) = &cfg.tls.cipher_suites
    {
        value.insert("cs".into(), cipher_suites.clone().into());
    }
    if let Some(ech) = &cfg.tls.ech_config_list {
        value.insert("ech".into(), ech.clone().into());
    }
    if let Some(query) = &cfg.tls.ech_force_query {
        value.insert("echForceQuery".into(), query.clone().into());
    }
    if cfg.security == crate::xray_config::XraySecurity::Reality {
        value.insert("fp".into(), cfg.reality.fingerprint.clone().into());
        value.insert("pbk".into(), cfg.public_key()?.into());
        if let Some(short_id) = cfg.reality_short_id() {
            value.insert("sid".into(), short_id.into());
        }
        if !cfg.reality.spider_x.is_empty() {
            value.insert("spx".into(), cfg.reality.spider_x.clone().into());
        }
        if let Some(verify) = &cfg.reality.mldsa65_verify {
            value.insert("pqv".into(), verify.clone().into());
        }
    }
    if let Some(finalmask) = cfg.finalmask_link() {
        value.insert("fm".into(), finalmask.into());
    }
    if cfg.security != crate::xray_config::XraySecurity::None
        && let Some(fragment) = cfg.legacy_fragment_link()
    {
        value.insert("fragment".into(), fragment.into());
    }
    let json = serde_json::to_vec(&Value::Object(value)).ok()?;
    Some(format!("vmess://{}", BASE64.encode(json)))
}

/// Build a `hysteria2://` link for one subscription on one inbound.
pub fn hysteria2_link(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
) -> Option<String> {
    hysteria2_link_with_group(inbound, subscription_id, host, remark, None)
}

/// Group-aware variant of [`hysteria2_link`].
pub fn hysteria2_link_with_group(
    inbound: &InboundRecord,
    subscription_id: u64,
    host: &str,
    remark: &str,
    group: Option<GroupEndpoint<'_>>,
) -> Option<String> {
    if inbound.protocol != "hysteria2" || !inbound.enabled {
        return None;
    }
    let host = crate::url_util::format_host(host).ok()?;
    let port = match group {
        Some(group) => u64::from(group.port),
        None => inbound.settings.get("port")?.as_u64()?,
    };
    if !(1..=u16::MAX as u64).contains(&port) {
        return None;
    }
    let user = inbound
        .users
        .iter()
        .find(|user| user.subscription_id == subscription_id && user.enabled)?;
    let username = user.credentials.get("username")?.as_str()?;
    let password = user.credentials.get("password")?.as_str()?;
    let auth = format!(
        "{}:{}",
        percent_encode(username.trim()),
        percent_encode(password.trim())
    );
    let mut link = format!("hysteria2://{auth}@{host}:{port}/");
    let mut params = Vec::new();
    if let Some(sni) = inbound
        .settings
        .get("sni")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        params.push(format!("sni={}", percent_encode(sni)));
    }
    if inbound
        .settings
        .get("insecure")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        params.push("insecure=1".into());
    }
    // Hysteria 2 is always TLS, but Xray-style clients such as v2rayN only
    // enable their TLS block when a `security=tls` parameter is present.
    params.push("security=tls".into());
    if inbound
        .settings
        .get("pin_sha256")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|value| !value.is_empty())
    {
        let pin = cert_pin_sha256(&inbound.settings)?;
        params.push(format!("pinSHA256={}", percent_encode(&pin)));
    } else if let Some(pin) = cert_pin_sha256(&inbound.settings) {
        params.push(format!("pinSHA256={}", percent_encode(&pin)));
    }
    if let Some(obfs) = inbound
        .settings
        .get("obfs")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        params.push(format!(
            "obfs={}",
            percent_encode(&obfs.to_ascii_lowercase())
        ));
        if let Some(password) = inbound
            .settings
            .get("obfs_password")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            params.push(format!("obfs-password={}", percent_encode(password)));
        }
    }
    if !params.is_empty() {
        link.push('?');
        link.push_str(&params.join("&"));
    }
    if !remark.trim().is_empty() {
        link.push('#');
        link.push_str(&percent_encode(remark.trim()));
    }
    Some(link)
}

/// Append a URL-encoded `#remark` fragment to a share link.
///
/// VMess links carry the remark inside their base64 JSON payload, so update
/// `ps` there instead of appending a fragment that would corrupt the base64.
pub fn add_remark(link: &str, remark: &str) -> String {
    let remark = remark.trim();
    if remark.is_empty() {
        return link.to_owned();
    }
    if let Some(encoded) = link.strip_prefix("vmess://")
        && let Ok(bytes) = BASE64.decode(encoded)
        && let Ok(mut payload) = serde_json::from_slice::<Value>(&bytes)
        && let Some(object) = payload.as_object_mut()
    {
        object.insert("ps".into(), Value::String(remark.to_owned()));
        if let Ok(encoded) = serde_json::to_vec(&payload) {
            return format!("vmess://{}", BASE64.encode(encoded));
        }
    }
    let mut out = link.to_owned();
    out.push('#');
    out.push_str(&percent_encode(remark));
    out
}

/// Encode a link list as a v2ray-style subscription payload.
///
/// Clients accept base64 of the newline-joined links. An empty list encodes to
/// an empty string so callers can decide whether to answer 404.
pub fn encode_subscription(links: &[String]) -> String {
    BASE64.encode(links.join("\n"))
}

/// Move a client address from the inbound's base /24 into a group's /24.
pub fn remap_allowed_ips(allowed: &str, base: &str, group: &str) -> String {
    crate::address::remap_allowed_ips(allowed, base, group)
}

fn uri_value(value: &Value) -> Option<String> {
    match value {
        Value::Number(number) => Some(number.to_string()),
        Value::String(text) => {
            let text = text.trim();
            (!text.is_empty()).then(|| text.to_owned())
        }
        _ => None,
    }
}

fn percent_encode(value: &str) -> String {
    crate::url_util::percent_encode(value)
}

#[cfg(test)]
mod tests;
