//! Subscription share-link and OpenVPN profile builders.

use serde_json::Value;

use crate::panel::api::{ApiFailure, ApiState};

/// Render an OpenVPN client profile with the panel CA and the client
/// certificate embedded.
pub(crate) async fn openvpn_profile(
    state: &ApiState,
    access: &crate::store::SubscriptionAccess,
    inbound_filter: Option<&str>,
    node_filter: Option<&str>,
) -> Result<String, ApiFailure> {
    let inbounds = state
        .store
        .list_inbounds()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading inbounds: {error}")))?;
    let nodes = state
        .store
        .list_nodes()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading nodes: {error}")))?;
    for inbound in inbounds.iter().filter(|inbound| {
        inbound.protocol == "openvpn" && inbound.enabled && access.inbound_ids.contains(&inbound.id)
    }) {
        if inbound_filter.is_some_and(|filter| filter != inbound.id.as_str()) {
            continue;
        }
        let settings = &inbound.settings;
        let Some(port) = settings.get("port").and_then(Value::as_u64) else {
            continue;
        };
        let Some(ca_pem) = settings
            .get("ca_pem")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
        else {
            continue;
        };
        let tls_crypt = settings
            .get("tls_crypt_key")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty());
        let mode = crate::panel::openvpn::AuthMode::from_settings(settings);
        let (username, password, cert, key) = if mode == crate::panel::openvpn::AuthMode::None {
            (None, None, None, None)
        } else {
            let Some(user) = inbound
                .users
                .iter()
                .find(|user| user.subscription_id == access.subscription_id && user.enabled)
            else {
                continue;
            };
            let username = user.credentials.get("username").and_then(Value::as_str);
            let password = if mode.needs_user_pass() {
                user.credentials.get("password").and_then(Value::as_str)
            } else {
                None
            };
            let cert = user
                .credentials
                .get("client_cert_pem")
                .and_then(Value::as_str);
            let key = user
                .credentials
                .get("client_key_pem")
                .and_then(Value::as_str);
            if mode.needs_user_pass() && (username.is_none() || password.is_none()) {
                continue;
            }
            if mode.needs_client_cert() && (cert.is_none() || key.is_none()) {
                continue;
            }
            (username, password, cert, key)
        };
        let Some((node_id, address)) = inbound.nodes.iter().find_map(|node_id| {
            if node_filter.is_some_and(|filter| filter != node_id.as_str()) {
                return None;
            }
            nodes
                .iter()
                .find(|node| !node.revoked && node.id.to_string() == *node_id)
                .and_then(|node| {
                    node.address
                        .clone()
                        .filter(|address| !address.trim().is_empty())
                        .map(|address| (node.id, address))
                })
        }) else {
            continue;
        };
        let outbound = route_outbound(access, &inbound.id);
        if !route_outbound_allowed(access, outbound) {
            continue;
        }
        let groups = state
            .store
            .listener_groups_for_node(node_id)
            .await
            .map_err(|error| ApiFailure::internal(format!("reading listener groups: {error}")))?;
        let port = groups
            .iter()
            .find(|group| {
                group.inbound_id == inbound.id && Some(group.outbound_id.as_str()) == outbound
            })
            .map(|group| u64::from(group.port))
            .unwrap_or(port);
        let proto = settings
            .get("proto")
            .and_then(Value::as_str)
            .unwrap_or("udp");
        // The client does not need to match the server's device name, and
        // `tun` is the portable choice across desktop and mobile clients.
        let dev = settings
            .get("client_dev")
            .and_then(Value::as_str)
            .unwrap_or("tun");
        let mut profile = String::new();
        profile.push_str(&format!(
            "# sheed subscription {}\n",
            access.subscription_id
        ));
        if let Some(username) = username {
            profile.push_str(&format!("# username: {username}\n"));
        }
        if let Some(password) = password {
            profile.push_str(&format!("# password: {password}\n"));
        }
        profile.push_str("client\n");
        profile.push_str(&format!("dev {dev}\n"));
        profile.push_str(&format!("proto {proto}\n"));
        profile.push_str(&format!("remote {address} {port}\n"));
        profile.push_str("resolv-retry infinite\n");
        profile.push_str("nobind\n");
        profile.push_str("persist-key\n");
        profile.push_str("persist-tun\n");
        if proto.eq_ignore_ascii_case("udp") {
            profile.push_str("explicit-exit-notify\n");
        }
        profile.push_str("remote-cert-tls server\n");
        profile.push_str(&format!(
            "verify-x509-name \"{}\" name\n",
            inbound.name.replace('"', "")
        ));
        // Match the server so negotiation cannot fall back to a different
        // cipher or digest.
        if let Some(cipher) = settings.get("cipher").and_then(Value::as_str) {
            profile.push_str(&format!("data-ciphers {cipher}\n"));
        }
        if let Some(auth) = settings.get("auth").and_then(Value::as_str) {
            profile.push_str(&format!("auth {auth}\n"));
        }
        if mode.needs_user_pass() {
            profile.push_str("auth-user-pass\n");
        }
        if cert.is_none() || key.is_none() {
            // OpenVPN Connect otherwise asks for a client certificate even
            // when the server is configured with `verify-client-cert none`.
            profile.push_str("setenv CLIENT_CERT 0\n");
        }
        profile.push_str(&format!("<ca>\n{}\n</ca>\n", ca_pem.trim()));
        if let (Some(cert), Some(key)) = (cert, key) {
            profile.push_str(&format!("<cert>\n{}\n</cert>\n", cert.trim()));
            profile.push_str(&format!("<key>\n{}\n</key>\n", key.trim()));
        }
        if let Some(tls_crypt) = tls_crypt {
            profile.push_str(&format!(
                "<tls-crypt>\n{}\n</tls-crypt>\n",
                tls_crypt.trim()
            ));
        }
        return Ok(profile);
    }
    Err(ApiFailure::not_found(
        "this subscription has no provisioned OpenVPN inbound",
    ))
}

/// Collect share links for every subscription inbound on every public node.
///
/// Only protocols with a share-link generator contribute. A node without an
/// advertised address is private (control/testing only) and is skipped.
pub(crate) async fn subscription_links(
    state: &ApiState,
    access: &crate::store::SubscriptionAccess,
    inbound_filter: Option<&str>,
    node_filter: Option<&str>,
) -> Result<Vec<String>, ApiFailure> {
    let inbounds = state
        .store
        .list_inbounds()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading inbounds: {error}")))?;
    let nodes = state
        .store
        .list_nodes()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading nodes: {error}")))?;
    let outbounds = state
        .store
        .list_outbounds()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading outbounds: {error}")))?;
    let plan = crate::panel::subscription_names::plan_name(access);
    let mut links = Vec::new();
    for inbound in inbounds
        .iter()
        .filter(|inbound| inbound.enabled && access.inbound_ids.contains(&inbound.id))
    {
        if inbound_filter.is_some_and(|filter| filter != inbound.id.as_str()) {
            continue;
        }
        for node_id in &inbound.nodes {
            if node_filter.is_some_and(|filter| filter != node_id.as_str()) {
                continue;
            }
            let Some(node) = nodes
                .iter()
                .find(|node| !node.revoked && node.id.to_string() == *node_id)
            else {
                continue;
            };
            let Some(address) = node
                .address
                .clone()
                .filter(|address| !address.trim().is_empty())
            else {
                continue;
            };
            let outbound = route_outbound(access, &inbound.id);
            if !route_outbound_allowed(access, outbound) {
                continue;
            }
            let flags = crate::panel::subscription_names::country_flags(
                crate::panel::subscription_names::outbound_country(&outbounds, outbound),
                node.country.as_deref(),
            );
            let remark = crate::panel::subscription_names::base_name(
                &flags,
                plan.as_deref(),
                &crate::panel::subscription_names::city_name(node),
            );
            let groups = state
                .store
                .listener_groups_for_node(node.id)
                .await
                .map_err(|error| {
                    ApiFailure::internal(format!("reading listener groups: {error}"))
                })?;
            let endpoint = groups
                .iter()
                .find(|group| {
                    group.inbound_id == inbound.id && Some(group.outbound_id.as_str()) == outbound
                })
                .map(|group| crate::panel::links::GroupEndpoint {
                    port: group.port,
                    address: (!group.address.trim().is_empty()).then_some(group.address.as_str()),
                });
            if let Some(link) = crate::panel::links::wireguard_link_with_group(
                inbound,
                access.subscription_id,
                &address,
                "",
                endpoint,
            ) {
                links.push((remark.clone(), link));
            }
            if let Some(link) = crate::panel::links::shadowsocks_link_with_group(
                inbound,
                access.subscription_id,
                &address,
                "",
                endpoint,
            ) {
                links.push((remark.clone(), link));
            }
            if let Some(link) = crate::panel::links::hysteria2_link_with_group(
                inbound,
                access.subscription_id,
                &address,
                "",
                endpoint,
            ) {
                links.push((remark.clone(), link));
            }
            if let Some(link) = crate::panel::links::trojan_link_with_group(
                inbound,
                access.subscription_id,
                &address,
                "",
                endpoint,
            ) {
                links.push((remark.clone(), link));
            }
            if let Some(link) = crate::panel::links::socks_link_with_group(
                inbound,
                access.subscription_id,
                &address,
                "",
                endpoint,
            ) {
                links.push((remark.clone(), link));
            }
            if let Some(link) = crate::panel::links::http_link_with_group(
                inbound,
                access.subscription_id,
                &address,
                "",
                endpoint,
            ) {
                links.push((remark.clone(), link));
            }
            if inbound.protocol == "openvpn"
                && let Ok(profile) =
                    openvpn_profile(state, access, Some(&inbound.id), Some(node_id.as_str())).await
            {
                let mode = crate::panel::openvpn::AuthMode::from_settings(&inbound.settings);
                let user = inbound
                    .users
                    .iter()
                    .find(|user| user.subscription_id == access.subscription_id && user.enabled);
                let username = user
                    .and_then(|user| user.credentials.get("username"))
                    .and_then(Value::as_str);
                let password = if mode.needs_user_pass() {
                    user.and_then(|user| user.credentials.get("password"))
                        .and_then(Value::as_str)
                } else {
                    None
                };
                links.push((
                    remark.clone(),
                    crate::panel::links::openvpn_uri(&profile, "", username, password),
                ));
            }
        }
    }
    let names = crate::panel::subscription_names::number_names(
        links.iter().map(|(name, _)| name.clone()).collect(),
    );
    Ok(links
        .into_iter()
        .zip(names)
        .map(|((_, link), name)| crate::panel::links::add_remark(&link, &name))
        .collect())
}

/// Effective outbound for a subscription on one inbound.
pub(crate) fn route_outbound<'a>(
    access: &'a crate::store::SubscriptionAccess,
    inbound_id: &str,
) -> Option<&'a str> {
    access
        .routes
        .iter()
        .find(|route| route.inbound_id.as_deref() == Some(inbound_id))
        .or_else(|| {
            access
                .routes
                .iter()
                .find(|route| route.inbound_id.is_none())
        })
        .map(|route| route.outbound_id.as_str())
}

/// Whether the effective outbound may be rendered.
///
/// Access-only subscriptions without a configured route retain the legacy
/// direct profile behavior. A configured route must still point at an outbound
/// the Access Group allows and that is enabled.
pub(crate) fn route_outbound_allowed(
    access: &crate::store::SubscriptionAccess,
    outbound: Option<&str>,
) -> bool {
    outbound.is_none_or(|outbound| access.outbound_ids.iter().any(|id| id == outbound))
}
