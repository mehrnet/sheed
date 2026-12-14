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
    let host = host.trim();
    if host.is_empty() {
        return None;
    }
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
        format_host(host),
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
        for key in ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"] {
            if let Some(value) = interface.get(key).and_then(uri_value) {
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
    let host = host.trim();
    if host.is_empty() {
        return None;
    }
    let method = inbound.settings.get("method")?.as_str()?;
    let ws = crate::control::ws_transport(&inbound.settings);
    let port = match &ws {
        Some(ws) => u64::from(ws.client_port),
        None => match group {
            Some(group) => u64::from(group.port),
            None => inbound.settings.get("port")?.as_u64()?,
        },
    };
    if !(1..=u16::MAX as u64).contains(&port) {
        return None;
    }
    let host = ws
        .as_ref()
        .map_or_else(|| host.trim(), crate::control::WsTransport::link_host);
    if host.is_empty() {
        return None;
    }
    let server_psk = inbound.settings.get("server_psk")?.as_str()?;
    let user = inbound
        .users
        .iter()
        .find(|user| user.subscription_id == subscription_id && user.enabled)?;
    let u_psk = user.credentials.get("u_psk")?.as_str()?;
    let userinfo = format!(
        "{}:{}:{}",
        percent_encode(method),
        percent_encode(server_psk),
        percent_encode(u_psk)
    );
    let mut link = format!("ss://{userinfo}@{}:{}", format_host(host), port);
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
    let method = inbound.settings.get("method")?.as_str()?;
    let server_psk = inbound.settings.get("server_psk")?.as_str()?;
    let user = inbound
        .users
        .iter()
        .find(|user| user.subscription_id == subscription_id && user.enabled)?;
    let u_psk = user.credentials.get("u_psk")?.as_str()?;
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
            "address": ws.link_host(),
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
        "outbounds": [
            outbound,
            {
                "protocol": "freedom",
                "tag": "direct"
            },
            {
                "protocol": "blackhole",
                "settings": {},
                "tag": "block"
            },
            {
                "protocol": "dns",
                "tag": "dns-out"
            }
        ],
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
        return Some(
            pin.chars()
                .filter(|ch| ch.is_ascii_hexdigit())
                .collect::<String>()
                .to_ascii_lowercase(),
        );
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
    let host = host.trim();
    if host.is_empty() {
        return None;
    }
    let port = match group {
        Some(group) => u64::from(group.port),
        None => inbound.settings.get("port")?.as_u64()?,
    };
    if !(1..=u16::MAX as u64).contains(&port) {
        return None;
    }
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
    let mut link = format!("{scheme}://{userinfo}{}:{port}", format_host(host));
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
    _host: &str,
    remark: &str,
    _group: Option<GroupEndpoint<'_>>,
) -> Option<String> {
    if inbound.protocol != "trojan" || !inbound.enabled {
        return None;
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
    let host = ws.link_host();
    if host.is_empty() {
        return None;
    }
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
        format_host(host),
        ws.client_port,
        params.join("&")
    );
    if !remark.trim().is_empty() {
        link.push('#');
        link.push_str(&percent_encode(remark.trim()));
    }
    Some(link)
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
    let host = host.trim();
    if host.is_empty() {
        return None;
    }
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
    let mut link = format!("hysteria2://{auth}@{}:{port}/", format_host(host));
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
    if let Some(pin) = cert_pin_sha256(&inbound.settings) {
        params.push(format!("pinSHA256={}", percent_encode(&pin)));
    }
    if let Some(obfs) = inbound
        .settings
        .get("obfs")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        params.push(format!("obfs={}", percent_encode(obfs)));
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
pub fn add_remark(link: &str, remark: &str) -> String {
    let mut out = link.to_owned();
    if !remark.trim().is_empty() {
        out.push('#');
        out.push_str(&percent_encode(remark.trim()));
    }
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
    let Some((allowed_ip, prefix)) = allowed.split_once('/') else {
        return allowed.to_owned();
    };
    let Ok(allowed_ip) = allowed_ip.parse::<std::net::Ipv4Addr>() else {
        return allowed.to_owned();
    };
    let Ok(base_ip) = base
        .split('/')
        .next()
        .unwrap_or(base)
        .parse::<std::net::Ipv4Addr>()
    else {
        return allowed.to_owned();
    };
    let Ok(group_ip) = group
        .split('/')
        .next()
        .unwrap_or(group)
        .parse::<std::net::Ipv4Addr>()
    else {
        return allowed.to_owned();
    };
    let base = base_ip.octets();
    let group = group_ip.octets();
    let host = allowed_ip.octets();
    if group[0] != base[0] || group[1] != base[1] {
        return allowed.to_owned();
    }
    format!(
        "{}.{}.{}.{}/{}",
        group[0], group[1], group[2], host[3], prefix
    )
}

/// Wrap IPv6 literals in brackets so the authority parses correctly.
fn format_host(host: &str) -> String {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_owned()
    }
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

/// Percent-encode everything outside the RFC 3986 unreserved set.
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
    use crate::store::InboundUserRecord;
    use serde_json::json;

    fn inbound(protocol: &str) -> InboundRecord {
        InboundRecord {
            id: "inbound-1".into(),
            name: "Germany".into(),
            protocol: protocol.into(),
            settings: json!({
                "interface": {
                    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820,
                    "mtu": 1380
                }
            }),
            enabled: true,
            generation: 1,
            nodes: vec!["node-1".into()],
            users: vec![InboundUserRecord {
                subscription_id: 7,
                credentials: json!({
                    "private_key": "client+private/key=",
                    "allowed_ips": "10.66.0.2/32",
                    "preshared_key": "psk+value=",
                    "persistent_keepalive": 25
                }),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn wireguard_link_carries_every_client_field() {
        let record = inbound("wireguard");
        let server_public = crate::panel::provision::wireguard_public_key(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .unwrap();
        let link = wireguard_link(&record, 7, "wg.example.test", "Germany").unwrap();
        assert!(link.starts_with("wireguard://client%2Bprivate%2Fkey%3D@wg.example.test:51820?"));
        assert!(link.contains(&format!("publickey={}", percent_encode(&server_public))));
        assert!(link.contains("address=10.66.0.2%2F32"));
        assert!(link.contains("mtu=1380"));
        assert!(link.contains("presharedkey=psk%2Bvalue%3D"));
        assert!(link.contains("keepalive=25"));
        assert!(link.ends_with("#Germany"));
    }

    #[test]
    fn wireguard_group_link_uses_the_group_port_and_subnet() {
        let record = inbound("wireguard");
        let link = wireguard_link_with_group(
            &record,
            7,
            "wg.example.test",
            "Germany",
            Some(GroupEndpoint {
                port: 51821,
                address: Some("10.66.1.1/24"),
            }),
        )
        .unwrap();
        assert!(link.contains("@wg.example.test:51821?"), "{link}");
        assert!(link.contains("address=10.66.1.2%2F32"), "{link}");
        assert_eq!(
            remap_allowed_ips("10.66.0.9/32", "10.66.0.1/24", "10.66.4.1/24"),
            "10.66.4.9/32"
        );
    }

    #[test]
    fn wireguard_link_brackets_ipv6_hosts() {
        let record = inbound("wireguard");
        let link = wireguard_link(&record, 7, "2001:db8::1", "v6").unwrap();
        assert!(link.contains("@[2001:db8::1]:51820?"));
    }

    #[test]
    fn wireguard_link_requires_an_enabled_matching_user() {
        let mut record = inbound("wireguard");
        assert!(wireguard_link(&record, 99, "host", "x").is_none());
        record.users[0].enabled = false;
        assert!(wireguard_link(&record, 7, "host", "x").is_none());
    }

    #[test]
    fn amneziawg_link_carries_hiddify_parameters() {
        let mut record = inbound("amneziawg");
        record.settings["interface"]["jc"] = json!(4);
        record.settings["interface"]["jmin"] = json!(40);
        record.settings["interface"]["jmax"] = json!(70);
        record.settings["interface"]["s1"] = json!(15);
        record.settings["interface"]["s2"] = json!(20);
        record.settings["interface"]["h1"] = json!("100-200");
        record.settings["interface"]["h2"] = json!(300);
        record.settings["interface"]["h3"] = json!(400);
        record.settings["interface"]["h4"] = json!(500);
        let link = wireguard_link(&record, 7, "awg.example.test", "Germany").unwrap();
        assert!(link.starts_with("awg://client%2Bprivate%2Fkey%3D@awg.example.test:51820?"));
        assert!(link.contains("&jc=4&jmin=40&jmax=70&s1=15&s2=20"));
        assert!(link.contains("&h1=100-200&h2=300&h3=400&h4=500"));
        assert!(link.contains("address=10.66.0.2%2F32"));
        assert!(link.ends_with("#Germany"));
    }

    #[test]
    fn wireguard_link_ignores_non_tunnel_protocols() {
        assert!(wireguard_link(&inbound("openvpn"), 7, "host", "x").is_none());
    }

    #[test]
    fn openvpn_uri_embeds_the_complete_profile() {
        let profile = "client\ndev tun\nremote vpn.test 1194\n<ca>\nCA\n</ca>\n";
        let link = openvpn_uri(profile, "Germany", Some("user@example"), Some("p+a ss"));
        let payload = link
            .strip_prefix("ovpn://")
            .unwrap()
            .split(['?', '#'])
            .next()
            .unwrap();
        let decoded = String::from_utf8(BASE64.decode(payload).unwrap()).unwrap();
        assert_eq!(decoded, profile.trim());
        assert!(link.contains("?user=user%40example&pass=p%2Ba%20ss#Germany"));
    }

    #[test]
    fn wireguard_link_rejects_missing_host() {
        assert!(wireguard_link(&inbound("wireguard"), 7, "   ", "x").is_none());
    }

    #[test]
    fn shadowsocks_link_carries_method_identity_and_user_key() {
        let record = InboundRecord {
            id: "ss-1".into(),
            name: "SS Germany".into(),
            protocol: "shadowsocks".into(),
            settings: json!({
                "method": "2022-blake3-aes-128-gcm",
                "port": 8388,
                "server_psk": "qQln3GlVCZi5iJUObJVNCw=="
            }),
            enabled: true,
            generation: 1,
            nodes: vec!["node-1".into()],
            users: vec![InboundUserRecord {
                subscription_id: 7,
                credentials: json!({
                    "username": "u123",
                    "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                }),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        };
        let link = shadowsocks_link(&record, 7, "ss.example.test", "SS Germany").unwrap();
        assert_eq!(
            link,
            "ss://2022-blake3-aes-128-gcm:qQln3GlVCZi5iJUObJVNCw%3D%3D:oE%2Fs2z9Q8EWORAB8B3UCxw%3D%3D@ss.example.test:8388#SS%20Germany"
        );
        let group_link = shadowsocks_link_with_group(
            &record,
            7,
            "ss.example.test",
            "SS Germany",
            Some(GroupEndpoint {
                port: 8390,
                address: None,
            }),
        )
        .unwrap();
        assert!(
            group_link.contains("@ss.example.test:8390#"),
            "{group_link}"
        );
    }

    #[test]
    fn shadowsocks_v2rayng_outbound_uses_xray_ws_tls_settings() {
        let record = InboundRecord {
            id: "ss-ws".into(),
            name: "SS WS".into(),
            protocol: "shadowsocks".into(),
            settings: json!({
                "method": "2022-blake3-aes-256-gcm",
                "port": 8088,
                "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
                "transport": "websocket",
                "ws": {
                    "host": "test.m2x.ir",
                    "path": "/api/v1/stream",
                    "client_port": 443,
                    "tls": true
                }
            }),
            enabled: true,
            generation: 1,
            nodes: vec!["node-1".into()],
            users: vec![InboundUserRecord {
                subscription_id: 7,
                credentials: json!({
                    "username": "u123",
                    "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                }),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        };
        let outbound = shadowsocks_v2rayng_outbound(&record, 7, "SS WS").unwrap();
        assert_eq!(outbound["protocol"], "shadowsocks");
        assert_eq!(outbound["tag"], "SS WS");
        assert_eq!(outbound["settings"]["address"], "test.m2x.ir");
        assert_eq!(outbound["settings"]["port"], 443);
        assert_eq!(
            outbound["settings"]["password"],
            "qQln3GlVCZi5iJUObJVNCw==:oE/s2z9Q8EWORAB8B3UCxw=="
        );
        assert_eq!(outbound["streamSettings"]["network"], "ws");
        assert_eq!(outbound["streamSettings"]["security"], "tls");
        assert_eq!(
            outbound["streamSettings"]["wsSettings"]["path"],
            "/api/v1/stream"
        );
        assert_eq!(
            outbound["streamSettings"]["tlsSettings"]["serverName"],
            "test.m2x.ir"
        );
    }

    #[test]
    fn shadowsocks_v2rayng_config_wraps_the_outbound_for_older_clients() {
        let record = InboundRecord {
            id: "ss-ws".into(),
            name: "SS WS".into(),
            protocol: "shadowsocks".into(),
            settings: json!({
                "method": "2022-blake3-aes-256-gcm",
                "port": 8088,
                "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
                "transport": "websocket",
                "ws": {
                    "host": "test.m2x.ir",
                    "path": "/api/v1/stream",
                    "client_port": 443,
                    "tls": true
                }
            }),
            enabled: true,
            generation: 1,
            nodes: vec!["node-1".into()],
            users: vec![InboundUserRecord {
                subscription_id: 7,
                credentials: json!({
                    "username": "u123",
                    "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                }),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        };
        let config = shadowsocks_v2rayng_config(&record, 7, "SS WS").unwrap();
        assert_eq!(config["remarks"], "SS WS");
        assert_eq!(config["outbounds"][0]["protocol"], "shadowsocks");
        assert_eq!(config["outbounds"][0]["tag"], "proxy");
        assert_eq!(config["outbounds"][0]["streamSettings"]["security"], "tls");
        assert!(
            config["outbounds"][0]["streamSettings"]["tlsSettings"]
                .get("allowInsecure")
                .is_none()
        );
        let inbounds = config["inbounds"].as_array().unwrap();
        assert!(
            inbounds
                .iter()
                .any(|inbound| { inbound["protocol"] == "socks" && inbound["port"] == 10808 })
        );
        assert!(
            inbounds
                .iter()
                .any(|inbound| { inbound["protocol"] == "http" && inbound["port"] == 10809 })
        );
        assert_eq!(config["outbounds"][0]["mux"]["enabled"], false);
        assert_eq!(config["dns"]["queryStrategy"], "UseIPv4");
        let rules = config["routing"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|rule| rule["port"] == "53"));
        assert!(rules.iter().all(|rule| {
            let text = rule.to_string();
            !text.contains("geosite:ir")
                && !text.contains("geoip:ir")
                && !text.contains("domain:ir")
        }));
        assert!(rules.iter().any(|rule| {
            rule["domain"]
                .as_array()
                .is_some_and(|domains| domains.iter().any(|domain| domain == "regexp:\\.ir$"))
        }));
        assert!(rules.iter().all(|rule| {
            let text = rule.to_string();
            !text.contains("geosite:") && !text.contains("geoip:")
        }));
        assert!(rules.iter().any(|rule| {
            rule["ip"]
                .as_array()
                .is_some_and(|ips| ips.iter().any(|ip| ip == "192.168.0.0/16"))
        }));
    }

    #[test]
    fn shadowsocks_websocket_link_adds_v2ray_plugin_options() {
        let record = InboundRecord {
            id: "ss-ws".into(),
            name: "SS WS".into(),
            protocol: "shadowsocks".into(),
            settings: json!({
                "method": "2022-blake3-aes-256-gcm",
                "port": 8088,
                "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
                "transport": "websocket",
                "ws": {
                    "host": "test.m2x.ir",
                    "path": "/api/v1/stream",
                    "client_port": 443,
                    "tls": true
                }
            }),
            enabled: true,
            generation: 1,
            nodes: vec!["node-1".into()],
            users: vec![InboundUserRecord {
                subscription_id: 7,
                credentials: json!({
                    "username": "u123",
                    "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                }),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        };
        let link = shadowsocks_link(&record, 7, "origin.example.test", "SS WS").unwrap();
        assert!(link.contains("@test.m2x.ir:443?"), "{link}");
        assert!(
            link.contains(
                "plugin=v2ray-plugin%3Btls%3Bhost%3Dtest.m2x.ir%3Bpath%3D%2Fapi%2Fv1%2Fstream"
            ),
            "{link}"
        );
        assert!(link.ends_with("#SS%20WS"), "{link}");
    }

    #[test]
    fn shadowsocks_websocket_link_can_use_a_client_host_override() {
        let mut record = InboundRecord {
            id: "ss-ws".into(),
            name: "SS WS".into(),
            protocol: "shadowsocks".into(),
            settings: json!({
                "method": "2022-blake3-aes-256-gcm",
                "port": 8088,
                "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
                "transport": "websocket",
                "ws": {
                    "host": "test.m2x.ir",
                    "path": "/api/v1/stream",
                    "client_host": "185.143.233.64",
                    "client_port": 443,
                    "tls": true
                }
            }),
            enabled: true,
            generation: 1,
            nodes: vec!["node-1".into()],
            users: vec![InboundUserRecord {
                subscription_id: 7,
                credentials: json!({
                    "username": "u123",
                    "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                }),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        };
        let link = shadowsocks_link(&record, 7, "origin.example.test", "SS WS").unwrap();
        assert!(link.contains("@185.143.233.64:443?"), "{link}");
        record.settings["ws"]["tls"] = json!(false);
        record.settings["ws"]["client_port"] = json!(8088);
        let link = shadowsocks_link(&record, 7, "origin.example.test", "SS WS").unwrap();
        assert!(link.contains("@185.143.233.64:8088?"), "{link}");
        assert!(link.contains("plugin=v2ray-plugin%3Bhost%3D"), "{link}");
        assert!(link.contains("%3Bmux%3D0"), "{link}");
    }

    #[test]
    fn shadowsocks_link_requires_an_enabled_matching_user() {
        let mut record = InboundRecord {
            id: "ss-1".into(),
            name: "SS".into(),
            protocol: "shadowsocks".into(),
            settings: json!({
                "method": "2022-blake3-aes-128-gcm",
                "port": 8388,
                "server_psk": "qQln3GlVCZi5iJUObJVNCw=="
            }),
            enabled: true,
            generation: 1,
            nodes: vec![],
            users: vec![InboundUserRecord {
                subscription_id: 7,
                credentials: json!({
                    "username": "u123",
                    "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                }),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        };
        assert!(shadowsocks_link(&record, 99, "host", "x").is_none());
        record.users[0].enabled = false;
        assert!(shadowsocks_link(&record, 7, "host", "x").is_none());
    }

    #[test]
    fn hysteria2_link_carries_userpass_and_sni() {
        let record = InboundRecord {
            id: "hy2-1".into(),
            name: "HY2".into(),
            protocol: "hysteria2".into(),
            settings: json!({
                "port": 443,
                "sni": "hy.example.test",
                "obfs": "salamander",
                "obfs_password": "obfs-pass"
            }),
            enabled: true,
            generation: 1,
            nodes: vec![],
            users: vec![InboundUserRecord {
                subscription_id: 7,
                credentials: json!({ "username": "u1", "password": "p1" }),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        };
        let link = hysteria2_link(&record, 7, "hy.example.test", "HY2").unwrap();
        assert!(
            link.starts_with("hysteria2://u1:p1@hy.example.test:443/?"),
            "{link}"
        );
        assert!(link.contains("sni=hy.example.test"), "{link}");
        assert!(link.contains("security=tls"), "{link}");
        assert!(link.contains("obfs=salamander"), "{link}");
        assert!(link.contains("obfs-password=obfs-pass"), "{link}");
        assert!(link.ends_with("#HY2"), "{link}");
    }

    #[test]
    fn proxy_links_use_the_group_port_and_optional_auth() {
        let mut record = InboundRecord {
            id: "proxy-1".into(),
            name: "Proxy".into(),
            protocol: "mixed".into(),
            settings: json!({ "port": 1080, "auth": "none" }),
            enabled: true,
            generation: 1,
            nodes: vec![],
            users: vec![InboundUserRecord {
                subscription_id: 7,
                credentials: json!({ "username": "alice", "password": "secret" }),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        };
        let group = GroupEndpoint {
            port: 2080,
            address: None,
        };
        assert_eq!(
            socks_link_with_group(&record, 7, "host.example", "Proxy", Some(group)).as_deref(),
            Some("socks5://host.example:2080#Proxy")
        );
        assert_eq!(
            http_link_with_group(&record, 7, "host.example", "Proxy", Some(group)).as_deref(),
            Some("http://host.example:2080#Proxy")
        );

        record.settings = json!({ "port": 1080, "auth": "userpass" });
        assert_eq!(
            socks_link_with_group(&record, 7, "host.example", "Proxy", Some(group)).as_deref(),
            Some("socks5://alice:secret@host.example:2080#Proxy")
        );
        assert_eq!(
            http_link_with_group(&record, 7, "host.example", "Proxy", Some(group)).as_deref(),
            Some("http://alice:secret@host.example:2080#Proxy")
        );
        assert!(socks_link_with_group(&record, 8, "host.example", "Proxy", Some(group)).is_none());
    }

    #[test]
    fn hysteria2_link_pins_the_server_certificate() {
        let record = InboundRecord {
            id: "hy2-pin".into(),
            name: "HY2 PIN".into(),
            protocol: "hysteria2".into(),
            settings: json!({
                "port": 9443,
                "cert_pem": "-----BEGIN CERTIFICATE-----\nMIIBezCCASGgAwIBAgIUMxXKpacp3UOLaFfRwL3iehJvUUgwCgYIKoZIzj0EAwIw\nEzERMA8GA1UEAwwIcGluLXRlc3QwHhcNMjYxMTI2MjA1MjQ0WhcNMjYxMTI4MjA1\nMjQ0WjATMREwDwYDVQQDDAhwaW4tdGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEH\nA0IABP1IcMTOSpG38MrOYGquSxJXHV5oxSZGf+5BQ7/7Rzbkw2LshKfZDwvSrej3\n1vygAUBkqYSYepuh4k0jltg3MDujUzBRMB0GA1UdDgQWBBTsQUrlUSpLvkBBZD9K\n2BHk8yFO5jAfBgNVHSMEGDAWgBTsQUrlUSpLvkBBZD9K2BHk8yFO5jAPBgNVHRMB\nAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIAfnAiRzzlY9p0kosjsokejQL+V5\nVJrPvcszu4CudHqkAiEAi5L6jozhLZMtsYJWV8tOCFcrNqBWBbRZmB2KXLmDVSE=\n-----END CERTIFICATE-----\n",
                "key_pem": "KEY",
                "insecure": true
            }),
            enabled: true,
            generation: 1,
            nodes: vec![],
            users: vec![InboundUserRecord {
                subscription_id: 7,
                credentials: json!({ "username": "u1", "password": "p1" }),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        };
        let link = hysteria2_link(&record, 7, "host.example", "HY2").unwrap();
        assert!(
            link.contains(
                "pinSHA256=7f0b3fd7479ae04bd252588f8bb46e5f8d225880aae296b74f2e225f59005ed5"
            ),
            "{link}"
        );
        assert!(link.contains("insecure=1"), "{link}");
        assert!(link.contains("security=tls"), "{link}");
    }

    #[test]
    fn subscription_encodes_links_one_per_line() {
        let links = vec!["wireguard://a".to_owned(), "wireguard://b".to_owned()];
        let encoded = encode_subscription(&links);
        let decoded = BASE64.decode(encoded).unwrap();
        assert_eq!(
            String::from_utf8(decoded).unwrap(),
            "wireguard://a\nwireguard://b"
        );
    }

    #[test]
    fn trojan_websocket_link_uses_the_cdn_host_and_path() {
        let record = InboundRecord {
            id: "trojan-ws".into(),
            name: "Trojan WS".into(),
            protocol: "trojan".into(),
            settings: json!({
                "port": 8443,
                "transport": "websocket",
                "ws": {
                    "host": "trojan.example.test",
                    "path": "/cdn/trojan",
                    "client_host": "edge.example.test",
                    "client_port": 443,
                    "tls": true
                }
            }),
            enabled: true,
            generation: 1,
            nodes: vec!["node-1".into()],
            users: vec![InboundUserRecord {
                subscription_id: 7,
                credentials: json!({"username": "t7", "password": "p@ss word"}),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        };
        let link =
            trojan_link_with_group(&record, 7, "origin.example.test", "Trojan", None).unwrap();
        assert!(
            link.starts_with("trojan://p%40ss%20word@edge.example.test:443?"),
            "{link}"
        );
        assert!(link.contains("type=ws"), "{link}");
        assert!(link.contains("security=tls"), "{link}");
        assert!(link.contains("host=trojan.example.test"), "{link}");
        assert!(link.contains("path=%2Fcdn%2Ftrojan"), "{link}");
        assert!(link.ends_with("#Trojan"), "{link}");
    }
}
