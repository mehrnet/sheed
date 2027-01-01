use super::super::validate::{
    validate_amneziawg_fields, validate_config_token, validate_embedded_pem,
    validate_wireguard_cidrs, validate_wireguard_key,
};
use super::*;

pub(super) fn validate_inbound(
    protocol: &str,
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    let xray_engine = crate::xray_config::uses_xray_engine(protocol, settings);
    if xray_engine {
        match protocol {
            "vless" | "vmess" => {}
            "trojan" => trojan::validate_trojan(settings, users)?,
            "shadowsocks" => validate_shadowsocks(settings, users)?,
            "socks" | "http" | "mixed" => validate_proxy(settings, users)?,
            _ => {
                return Err(ActionError::bad_request(format!(
                    "`protocol` {protocol} cannot use the Xray engine"
                )));
            }
        }
        validate_xray(protocol, settings, users)?;
    } else {
        match protocol {
            "wireguard" | "amneziawg" => validate_wireguard(settings, users),
            "openvpn" => validate_openvpn(settings, users),
            "shadowsocks" => validate_shadowsocks(settings, users),
            "hysteria2" => validate_hysteria2(settings, users),
            "trojan" => trojan::validate_trojan(settings, users),
            "socks" | "http" | "mixed" => validate_proxy(settings, users),
            "l2tp" => validate_l2tp(settings, users),
            "l2tp-ipsec" => validate_l2tp_ipsec(settings, users),
            "ikev2" => validate_ikev2(settings, users),
            "vless" | "vmess" => validate_xray(protocol, settings, users),
            _ => Err(ActionError::bad_request(
                "`protocol` must be wireguard, amneziawg, shadowsocks, hysteria2, trojan, socks, http, mixed, openvpn, l2tp, l2tp-ipsec, ikev2, vless, or vmess",
            )),
        }?;
    }
    crate::panel::xray::validate_settings(settings).map_err(ActionError::bad_request)
}

pub(super) fn validate_xray(
    protocol: &str,
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    let parsed = crate::xray_config::parse_settings(protocol, settings)
        .map_err(|error| ActionError::bad_request(format!("{protocol} settings: {error}")))?;
    if let Some(cert_pem) = parsed.tls.cert_pem.as_deref() {
        validate_embedded_pem(cert_pem, "CERTIFICATE", "Xray tls.cert_pem")?;
    }
    if let Some(key_pem) = parsed.tls.key_pem.as_deref() {
        validate_embedded_pem(key_pem, "PRIVATE KEY", "Xray tls.key_pem")?;
    }
    if matches!(protocol, "vless" | "vmess") {
        let mut uuids = std::collections::BTreeSet::new();
        for user in users {
            let uuid = crate::xray_config::validate_user(&user.credentials).map_err(|error| {
                ActionError::bad_request(format!(
                    "{protocol} user {}: {error}",
                    user.subscription_id
                ))
            })?;
            if !uuids.insert(uuid.to_ascii_lowercase()) {
                return Err(ActionError::bad_request(format!(
                    "{protocol} repeats UUID {uuid}"
                )));
            }
        }
    }
    Ok(())
}
pub(super) fn validate_wireguard(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    let interface = settings
        .get("interface")
        .and_then(Value::as_object)
        .ok_or_else(|| ActionError::bad_request("WireGuard settings need an `interface` object"))?;
    let private_key = interface
        .get("private_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ActionError::bad_request("WireGuard settings need interface.private_key"))?;
    if private_key.chars().any(char::is_control) {
        return Err(ActionError::bad_request(
            "WireGuard interface.private_key must not contain control characters",
        ));
    }
    validate_wireguard_key(private_key, "WireGuard interface.private_key")?;
    let address = interface
        .get("address")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ActionError::bad_request("WireGuard settings need interface.address"))?;
    if address.chars().any(char::is_control) {
        return Err(ActionError::bad_request(
            "WireGuard interface.address must not contain control characters",
        ));
    }
    validate_wireguard_cidrs(address, "WireGuard interface.address", false)?;
    if let Some(port) = interface.get("listen_port") {
        port.as_u64()
            .filter(|port| (1..=u64::from(u16::MAX)).contains(port))
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "WireGuard interface.listen_port must be between 1 and {}",
                    u16::MAX
                ))
            })?;
    }
    if let Some(mtu) = interface.get("mtu") {
        mtu.as_u64()
            .filter(|mtu| (1..=u64::from(u16::MAX)).contains(mtu))
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "WireGuard interface.mtu must be between 1 and {}",
                    u16::MAX
                ))
            })?;
    }
    for field in ["post_up", "post_down", "dns"] {
        if let Some(value) = interface.get(field)
            && value
                .as_str()
                .is_none_or(|value| value.chars().any(char::is_control))
        {
            return Err(ActionError::bad_request(format!(
                "WireGuard interface.{field} must not contain control characters"
            )));
        }
    }
    validate_amneziawg_fields(interface, "WireGuard interface")?;
    for user in users {
        for field in ["public_key", "allowed_ips", "preshared_key"] {
            let Some(value) = user.credentials.get(field) else {
                continue;
            };
            if value.is_null() && field == "preshared_key" {
                continue;
            }
            let value = value.as_str().ok_or_else(|| {
                ActionError::bad_request(format!(
                    "WireGuard user {} credentials.{field} must be a string",
                    user.subscription_id
                ))
            })?;
            if value.chars().any(char::is_control)
                || (field != "preshared_key" && value.trim().is_empty())
            {
                return Err(ActionError::bad_request(format!(
                    "WireGuard user {} credentials.{field} is invalid",
                    user.subscription_id
                )));
            }
        }
        let public_key = user
            .credentials
            .get("public_key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "WireGuard user {} needs credentials.public_key",
                    user.subscription_id
                ))
            })?;
        validate_wireguard_key(
            public_key,
            &format!("WireGuard user {} public_key", user.subscription_id),
        )?;
        if let Some(private_key) = user
            .credentials
            .get("private_key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            validate_wireguard_key(
                private_key,
                &format!("WireGuard user {} private_key", user.subscription_id),
            )?;
        }
        if let Some(preshared) = user
            .credentials
            .get("preshared_key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            validate_wireguard_key(
                preshared,
                &format!("WireGuard user {} preshared_key", user.subscription_id),
            )?;
        }
        let allowed_ips = user
            .credentials
            .get("allowed_ips")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "WireGuard user {} needs credentials.allowed_ips",
                    user.subscription_id
                ))
            })?;
        validate_wireguard_cidrs(
            allowed_ips,
            &format!("WireGuard user {} allowed_ips", user.subscription_id),
            true,
        )?;
    }
    Ok(())
}
pub(super) fn validate_openvpn(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    validate_port(settings, "OpenVPN")?;
    if settings
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .is_none()
    {
        return Err(ActionError::bad_request("OpenVPN settings need `server`"));
    }
    validate_optional_text_fields(
        settings,
        &[
            "server",
            "proto",
            "dev",
            "client_dev",
            "cipher",
            "auth",
            "ccd_netmask",
            "verify_x509_name",
            "keepalive",
            "dh",
            "tls_crypt",
        ],
        "OpenVPN",
    )?;
    let server = settings["server"]
        .as_str()
        .map(str::trim)
        .unwrap_or_default();
    let mut server_parts = server.split_whitespace();
    let valid_server = server_parts
        .next()
        .and_then(|value| value.parse::<std::net::Ipv4Addr>().ok())
        .is_some()
        && server_parts
            .next()
            .and_then(|value| value.parse::<std::net::Ipv4Addr>().ok())
            .is_some()
        && server_parts.next().is_none();
    if !valid_server {
        return Err(ActionError::bad_request(
            "OpenVPN `server` must be an IPv4 network and netmask",
        ));
    }
    if let Some(value) = settings.get("auth_mode") {
        let mode = value
            .as_str()
            .ok_or_else(|| ActionError::bad_request("OpenVPN `auth_mode` must be a string"))?;
        if !matches!(mode, "user_pass" | "cert" | "both" | "none") {
            return Err(ActionError::bad_request(
                "OpenVPN `auth_mode` must be user_pass, cert, both, or none",
            ));
        }
    }
    for field in ["client_cert", "redirect_gateway"] {
        if let Some(value) = settings.get(field)
            && !value.is_boolean()
        {
            return Err(ActionError::bad_request(format!(
                "OpenVPN `{field}` must be a boolean"
            )));
        }
    }
    validate_string_list(settings.get("dns"), "OpenVPN `dns`", false)?;
    validate_string_list(settings.get("extra"), "OpenVPN `extra`", false)?;
    for field in ["proto", "dev", "client_dev", "cipher", "auth"] {
        validate_config_token(settings, field, "OpenVPN")?;
    }
    // Material can be a path on the node (`ca`) or PEM issued by the panel
    // (`ca_pem`); at least one is required for each.
    for field in ["ca", "cert", "key"] {
        validate_optional_text_fields(settings, &[field], "OpenVPN")?;
        let path = settings
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|value| !value.is_empty());
        let pem_field = format!("{field}_pem");
        let pem_value = match settings.get(&pem_field) {
            Some(value) => Some(value.as_str().ok_or_else(|| {
                ActionError::bad_request(format!("OpenVPN `{pem_field}` must be a string"))
            })?),
            None => None,
        };
        let pem = pem_value.is_some_and(|value| !value.trim().is_empty());
        if !path && !pem {
            return Err(ActionError::bad_request(format!(
                "OpenVPN settings need `{field}` or `{field}_pem`"
            )));
        }
        if let Some(pem) = pem_value.filter(|value| !value.trim().is_empty()) {
            let marker = if field == "key" {
                "PRIVATE KEY"
            } else {
                "CERTIFICATE"
            };
            validate_embedded_pem(pem, marker, &format!("OpenVPN `{pem_field}`"))?;
        }
    }
    if let Some(value) = settings.get("tls_crypt_key") {
        let key = value
            .as_str()
            .ok_or_else(|| ActionError::bad_request("OpenVPN `tls_crypt_key` must be a string"))?;
        if !key.trim().is_empty() {
            validate_embedded_pem(key, "OpenVPN Static key V1", "OpenVPN `tls_crypt_key`")?;
        }
    }
    let has_tls_crypt_key = settings
        .get("tls_crypt_key")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty());
    if settings
        .get("tls_crypt")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty())
        && !has_tls_crypt_key
    {
        return Err(ActionError::bad_request(
            "OpenVPN `tls_crypt` paths are node-local; provide `tls_crypt_key` so client profiles can match the server",
        ));
    }
    if settings
        .get("ca_pem")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty())
    {
        for field in ["cert_pem", "key_pem"] {
            if settings
                .get(field)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                return Err(ActionError::bad_request(format!(
                    "OpenVPN with `ca_pem` needs embedded `{field}` so client profiles match the server"
                )));
            }
        }
    }
    let mode = crate::panel::openvpn::AuthMode::from_settings(settings);
    if mode.needs_client_cert()
        && !settings
            .get("client_cert")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return Err(ActionError::bad_request(
            "OpenVPN auth_mode `cert`/`both` needs `client_cert: true`",
        ));
    }
    if mode == crate::panel::openvpn::AuthMode::None {
        return Ok(());
    }
    let mut usernames = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "OpenVPN user {} needs a username",
                    user.subscription_id
                ))
            })?;
        validate_username_field(username, "OpenVPN")?;
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "OpenVPN repeats username {username}"
            )));
        }
        if user
            .credentials
            .get("ip")
            .and_then(Value::as_str)
            .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "OpenVPN user {username} needs a valid IPv4 `ip`"
            )));
        }
        if mode.needs_user_pass() {
            let has_hash = user
                .credentials
                .get("password_sha256")
                .and_then(Value::as_str)
                .is_some_and(|hash| {
                    hash.len() == 64 && hash.chars().all(|ch| ch.is_ascii_hexdigit())
                });
            let has_password = user
                .credentials
                .get("password")
                .and_then(Value::as_str)
                .is_some_and(|password| {
                    validate_password_text(password, "OpenVPN", username).is_ok()
                });
            if !has_hash && !has_password {
                return Err(ActionError::bad_request(format!(
                    "OpenVPN user {username} needs password or password_sha256"
                )));
            }
        }
        if mode.needs_client_cert() {
            let cert = user
                .credentials
                .get("client_cert_pem")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty());
            let key = user
                .credentials
                .get("client_key_pem")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty());
            let (Some(cert), Some(key)) = (cert, key) else {
                return Err(ActionError::bad_request(format!(
                    "OpenVPN user {username} needs a client certificate"
                )));
            };
            validate_embedded_pem(
                cert,
                "CERTIFICATE",
                &format!("OpenVPN user {username} `client_cert_pem`"),
            )?;
            validate_embedded_pem(
                key,
                "PRIVATE KEY",
                &format!("OpenVPN user {username} `client_key_pem`"),
            )?;
        }
    }
    Ok(())
}
pub(super) fn validate_l2tp(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    validate_port(settings, "L2TP")?;
    for field in ["gateway", "pool"] {
        if settings
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "L2TP settings need `{field}`"
            )));
        }
    }
    if settings
        .get("gateway")
        .and_then(Value::as_str)
        .and_then(|gateway| gateway.parse::<std::net::Ipv4Addr>().ok())
        .is_none()
    {
        return Err(ActionError::bad_request(
            "L2TP settings need a valid IPv4 `gateway`",
        ));
    }
    validate_optional_text_fields(settings, &["pool", "bind", "ifname"], "L2TP")?;
    validate_dns_list(settings, "L2TP", true)?;
    validate_string_list(settings.get("extra"), "L2TP `extra`", false)?;
    let mut usernames = std::collections::BTreeSet::new();
    let mut ips = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "L2TP user {} needs a username",
                    user.subscription_id
                ))
            })?;
        validate_username_field(username, "L2TP")?;
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "L2TP repeats username {username}"
            )));
        }
        validate_password_field(user.credentials.get("password"), "L2TP", username)?;
        let ip = user
            .credentials
            .get("ip")
            .and_then(Value::as_str)
            .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
            .ok_or_else(|| {
                ActionError::bad_request(format!("L2TP user {username} needs a valid IPv4 `ip`"))
            })?;
        if !ips.insert(ip) {
            return Err(ActionError::bad_request(format!(
                "L2TP repeats IP address {ip}"
            )));
        }
    }
    Ok(())
}
pub(super) fn validate_l2tp_ipsec(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    validate_l2tp(settings, users)?;
    let ipsec = settings
        .get("ipsec")
        .ok_or_else(|| ActionError::bad_request("L2TP/IPsec settings need an `ipsec` object"))?;
    if !ipsec.is_object() {
        return Err(ActionError::bad_request(
            "L2TP/IPsec settings need an `ipsec` object",
        ));
    }
    for field in ["server_id", "psk"] {
        if ipsec
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "L2TP/IPsec settings need ipsec.{field}"
            )));
        }
    }
    validate_optional_text_fields(ipsec, &["server_id", "psk"], "L2TP/IPsec `ipsec`")?;
    validate_string_list(ipsec.get("proposals"), "L2TP/IPsec `ipsec.proposals`", true)?;
    validate_string_list(
        ipsec.get("esp_proposals"),
        "L2TP/IPsec `ipsec.esp_proposals`",
        true,
    )?;
    Ok(())
}
pub(super) fn validate_ikev2(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    for field in ["server_id", "pool", "cert", "key", "ca"] {
        if settings
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "IKEv2 settings need `{field}`"
            )));
        }
    }
    validate_optional_text_fields(
        settings,
        &["server_id", "pool", "cert", "key", "ca", "local_addrs"],
        "IKEv2",
    )?;
    validate_dns_list(settings, "IKEv2", false)?;
    validate_string_list(settings.get("proposals"), "IKEv2 `proposals`", true)?;
    validate_string_list(settings.get("esp_proposals"), "IKEv2 `esp_proposals`", true)?;
    let mut usernames = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "IKEv2 user {} needs a username",
                    user.subscription_id
                ))
            })?;
        validate_username_field(username, "IKEv2")?;
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "IKEv2 repeats username {username}"
            )));
        }
        validate_password_field(user.credentials.get("password"), "IKEv2", username)?;
    }
    Ok(())
}
pub(super) fn validate_shadowsocks(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    let method = settings
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| ActionError::bad_request("Shadowsocks settings need `method`"))?;
    let key_len = crate::panel::provision::shadowsocks_key_len(method).ok_or_else(|| {
        ActionError::bad_request(
            "Shadowsocks `method` must be 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm",
        )
    })?;
    let port = validate_port(settings, "Shadowsocks")?;
    if let Some(transport) = settings.get("transport") {
        let transport = transport
            .as_str()
            .ok_or_else(|| ActionError::bad_request("Shadowsocks `transport` must be a string"))?;
        if matches!(transport, "websocket" | "ws" | "v2ray-plugin") {
            let ws = settings
                .get("ws")
                .ok_or_else(|| ActionError::bad_request("Shadowsocks WS settings need `ws`"))?;
            let ws: crate::control::WsTransport =
                serde_json::from_value(ws.clone()).map_err(|error| {
                    ActionError::bad_request(format!("invalid Shadowsocks `ws` settings: {error}"))
                })?;
            ws.validate()
                .map_err(|error| ActionError::bad_request(error.to_string()))?;
            if ws.upstream_port == Some(port) {
                return Err(ActionError::bad_request(
                    "Shadowsocks `ws.upstream_port` must differ from `port`",
                ));
            }
        } else if transport != "tcp" {
            return Err(ActionError::bad_request(
                "Shadowsocks `transport` must be tcp or websocket",
            ));
        }
    }
    let server_psk = settings
        .get("server_psk")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ActionError::bad_request("Shadowsocks settings need `server_psk`"))?;
    if !crate::panel::provision::shadowsocks_key_valid(server_psk, key_len) {
        return Err(ActionError::bad_request(format!(
            "Shadowsocks `server_psk` must be base64 of {key_len} bytes"
        )));
    }
    if let Some(mtu) = settings.get("mtu") {
        let mtu = mtu
            .as_u64()
            .ok_or_else(|| ActionError::bad_request("Shadowsocks `mtu` must be an integer"))?;
        if !(576..=9000).contains(&mtu) {
            return Err(ActionError::bad_request(
                "Shadowsocks `mtu` must be between 576 and 9000",
            ));
        }
    }
    if let Some(listen) = settings.get("listen") {
        let listen = listen
            .as_str()
            .ok_or_else(|| ActionError::bad_request("Shadowsocks `listen` must be a string"))?;
        if listen.chars().any(char::is_whitespace) {
            return Err(ActionError::bad_request(
                "Shadowsocks `listen` must not contain whitespace",
            ));
        }
    }
    let mut usernames = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "Shadowsocks user {} needs credentials.username",
                    user.subscription_id
                ))
            })?;
        validate_username_field(username, "Shadowsocks")?;
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "duplicate Shadowsocks username {username}"
            )));
        }
        let u_psk = user
            .credentials
            .get("u_psk")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "Shadowsocks user {username} needs credentials.u_psk"
                ))
            })?;
        if !crate::panel::provision::shadowsocks_key_valid(u_psk, key_len) {
            return Err(ActionError::bad_request(format!(
                "Shadowsocks user {username} u_psk must be base64 of {key_len} bytes"
            )));
        }
    }
    Ok(())
}
pub(super) fn validate_proxy(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    validate_port(settings, "SOCKS/HTTP")?;
    if let Some(listen) = settings.get("listen") {
        let listen = listen
            .as_str()
            .ok_or_else(|| ActionError::bad_request("proxy `listen` must be a string"))?;
        if listen.chars().any(char::is_whitespace) {
            return Err(ActionError::bad_request(
                "proxy `listen` must not contain whitespace",
            ));
        }
    }
    let auth = settings
        .get("auth")
        .and_then(Value::as_str)
        .unwrap_or("none");
    if !matches!(auth, "none" | "userpass") {
        return Err(ActionError::bad_request(
            "proxy `auth` must be `none` or `userpass`",
        ));
    }
    if auth == "userpass" {
        let mut usernames = std::collections::BTreeSet::new();
        for user in users {
            let username = user
                .credentials
                .get("username")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    ActionError::bad_request(format!(
                        "proxy user {} needs credentials.username",
                        user.subscription_id
                    ))
                })?;
            validate_username_field(username, "proxy")?;
            if !usernames.insert(username.to_owned()) {
                return Err(ActionError::bad_request(format!(
                    "duplicate proxy username {username}"
                )));
            }
            let password = user
                .credentials
                .get("password")
                .and_then(Value::as_str)
                .map(str::trim)
                .ok_or_else(|| {
                    ActionError::bad_request(format!(
                        "proxy user {username} needs credentials.password"
                    ))
                })?;
            validate_password_text(password, "proxy", username)?;
        }
    }
    Ok(())
}
pub(super) fn validate_hysteria2(
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    validate_port(settings, "Hysteria 2")?;
    let present = |field: &str| {
        settings
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|value| !value.is_empty())
    };
    let pem_fields = present("cert_pem") || present("key_pem");
    let path_fields = present("cert") || present("key");
    if pem_fields && !(present("cert_pem") && present("key_pem")) {
        return Err(ActionError::bad_request(
            "Hysteria 2 `cert_pem` and `key_pem` must be set together",
        ));
    }
    if path_fields && !(present("cert") && present("key")) {
        return Err(ActionError::bad_request(
            "Hysteria 2 `cert` and `key` must be set together",
        ));
    }
    if !pem_fields && !path_fields {
        return Err(ActionError::bad_request(
            "Hysteria 2 settings need cert_pem/key_pem or cert/key",
        ));
    }
    for (field, marker) in [("cert_pem", "CERTIFICATE"), ("key_pem", "PRIVATE KEY")] {
        if let Some(value) = settings.get(field) {
            let text = value.as_str().ok_or_else(|| {
                ActionError::bad_request(format!("Hysteria 2 `{field}` must be a string"))
            })?;
            if !text.trim().is_empty() && (text.contains("-----BEGIN") || text.contains("-----END"))
            {
                validate_embedded_pem(text, marker, &format!("Hysteria 2 `{field}`"))?;
            }
        }
    }
    validate_optional_text_fields(
        settings,
        &["cert", "key", "sni", "obfs_password", "up", "down"],
        "Hysteria 2",
    )?;
    if let Some(insecure) = settings.get("insecure")
        && !insecure.is_boolean()
    {
        return Err(ActionError::bad_request(
            "Hysteria 2 `insecure` must be a boolean",
        ));
    }
    if let Some(pin) = settings.get("pin_sha256") {
        let pin = pin
            .as_str()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| ActionError::bad_request("Hysteria 2 `pin_sha256` must be a string"))?;
        if pin.len() != 64 || !pin.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Err(ActionError::bad_request(
                "Hysteria 2 `pin_sha256` must be 64 hexadecimal characters",
            ));
        }
    }
    if let Some(obfs) = settings.get("obfs") {
        let obfs = obfs
            .as_str()
            .ok_or_else(|| ActionError::bad_request("Hysteria 2 `obfs` must be a string"))?;
        if !obfs.eq_ignore_ascii_case("salamander") {
            return Err(ActionError::bad_request(
                "Hysteria 2 `obfs` must be `salamander`",
            ));
        }
        if settings
            .get("obfs_password")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_none_or(|value| value.is_empty())
        {
            return Err(ActionError::bad_request(
                "Hysteria 2 salamander needs `obfs_password`",
            ));
        }
    } else if settings
        .get("obfs_password")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty())
    {
        return Err(ActionError::bad_request(
            "Hysteria 2 `obfs_password` requires `obfs`",
        ));
    }
    let mut usernames = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "Hysteria 2 user {} needs credentials.username",
                    user.subscription_id
                ))
            })?;
        validate_username_field(username, "Hysteria 2")?;
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "duplicate Hysteria 2 username {username}"
            )));
        }
        let password = user
            .credentials
            .get("password")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "Hysteria 2 user {username} needs credentials.password"
                ))
            })?;
        validate_password_text(password, "Hysteria 2", username)?;
    }
    Ok(())
}

#[cfg(test)]
mod validation_tests {
    use super::*;
    use serde_json::json;

    fn settings(extra: Value) -> Value {
        let mut base = json!({
            "port": 1194,
            "server": "10.8.0.0 255.255.255.0",
            "ca": "certs/ca.crt",
            "cert": "certs/server.crt",
            "key": "certs/server.key"
        });
        if let (Some(base), Some(extra)) = (base.as_object_mut(), extra.as_object()) {
            for (key, value) in extra {
                base.insert(key.clone(), value.clone());
            }
        }
        base
    }

    #[test]
    fn openvpn_requires_matching_embedded_and_tls_crypt_material() {
        assert!(validate_openvpn(&settings(json!({})), &[]).is_ok());
        let path_only = settings(json!({ "tls_crypt": "certs/ta.key" }));
        let error = validate_openvpn(&path_only, &[]).unwrap_err();
        assert!(error.message.contains("tls_crypt"), "{}", error.message);
        let with_key = settings(json!({
            "tls_crypt": "certs/ta.key",
            "tls_crypt_key": crate::panel::openvpn::generate_tls_crypt_key()
        }));
        assert!(validate_openvpn(&with_key, &[]).is_ok());
        let custom_ca = settings(json!({
            "ca_pem": "-----BEGIN CERTIFICATE-----\nQ0E=\n-----END CERTIFICATE-----"
        }));
        let error = validate_openvpn(&custom_ca, &[]).unwrap_err();
        assert!(error.message.contains("cert_pem"), "{}", error.message);
    }

    #[test]
    fn hysteria2_requires_tls_pairs_valid_pin_and_obfs_password() {
        let value = |extra: Value| {
            let mut base = json!({ "port": 443, "cert": "certs/cert.pem", "key": "certs/key.pem" });
            if let (Some(base), Some(extra)) = (base.as_object_mut(), extra.as_object()) {
                for (key, value) in extra {
                    base.insert(key.clone(), value.clone());
                }
            }
            base
        };
        assert!(validate_hysteria2(&value(json!({})), &[]).is_ok());
        assert!(validate_hysteria2(&value(json!({ "cert": "" })), &[]).is_err());
        assert!(validate_hysteria2(&value(json!({ "pin_sha256": "abcd" })), &[]).is_err());
        assert!(validate_hysteria2(&value(json!({ "pin_sha256": "A".repeat(64) })), &[]).is_ok());
        assert!(validate_hysteria2(&value(json!({ "obfs": "salamander" })), &[]).is_err());
        assert!(
            validate_hysteria2(
                &value(json!({ "obfs": "salamander", "obfs_password": "secret" })),
                &[]
            )
            .is_ok()
        );
    }
}
