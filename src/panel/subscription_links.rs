//! Subscription share-link and OpenVPN profile builders.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::panel::api::ApiFailure;
use crate::store::{
    InboundRecord, ListenerGroupRecord, NodeSummary, OutboundRecord, SubscriptionAccess,
};

/// Immutable catalog snapshot shared by every renderer for one request.
pub(crate) struct SubscriptionCatalog {
    pub(crate) inbounds: Vec<InboundRecord>,
    pub(crate) nodes: Vec<NodeSummary>,
    pub(crate) outbounds: Vec<OutboundRecord>,
    pub(crate) listener_groups: BTreeMap<String, Vec<ListenerGroupRecord>>,
}

impl SubscriptionCatalog {
    pub(crate) fn groups_for_node(&self, node_id: &str) -> &[ListenerGroupRecord] {
        self.listener_groups
            .get(node_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Whether grouping is active for this inbound on the node. A missing
    /// matching group must then skip rendering rather than fall back to the
    /// template port; nodes with no groups yet keep legacy template fallback.
    pub(crate) fn has_listener_groups(&self, node_id: &str, inbound_id: &str) -> bool {
        self.groups_for_node(node_id)
            .iter()
            .any(|group| group.inbound_id == inbound_id)
    }

    /// One shared eligibility predicate for metadata and every public renderer.
    /// A node is renderable for an inbound route only when it is active, has an
    /// enabled core for both the inbound and outbound protocols, supports the
    /// protocol's egress semantics, and (once listener grouping is active) has
    /// the matching listener group.
    pub(crate) fn renderable_node<'a>(
        &'a self,
        inbound: &InboundRecord,
        outbound_id: &str,
        node_id: &str,
    ) -> Option<&'a NodeSummary> {
        let node = self.nodes.iter().find(|node| {
            !node.revoked
                && node.id.to_string() == node_id
                && node.supports_inbound(&inbound.protocol, &inbound.settings)
        })?;
        let outbound = self.outbounds.iter().find(|item| item.id == outbound_id)?;
        if !node.supports_outbound_protocol(&outbound.protocol)
            || !crate::panel::links::grouped_egress_supported(
                &inbound.protocol,
                Some(outbound.protocol.as_str()),
            )
        {
            return None;
        }
        if crate::panel::links::grouped_listener_protocol(&inbound.protocol, &inbound.settings)
            && self.has_listener_groups(node_id, &inbound.id)
            && !self
                .groups_for_node(node_id)
                .iter()
                .any(|group| group.inbound_id == inbound.id && group.outbound_id == outbound_id)
        {
            return None;
        }
        Some(node)
    }

    pub(crate) fn first_renderable_node<'a>(
        &'a self,
        inbound: &InboundRecord,
        outbound_id: &str,
        access: &SubscriptionAccess,
        node_filter: Option<&str>,
    ) -> Option<&'a NodeSummary> {
        inbound.nodes.iter().find_map(|node_id| {
            if node_filter.is_some_and(|filter| filter != node_id.as_str()) {
                return None;
            }
            if !access.assigned_to_node(node_id) {
                return None;
            }
            let node = self.renderable_node(inbound, outbound_id, node_id)?;
            node.address
                .as_deref()
                .map(str::trim)
                .filter(|address| !address.is_empty())?;
            Some(node)
        })
    }
}

/// Load the catalog from an already pinned read snapshot.
pub(crate) async fn load_catalog_from(
    snapshot: &mut crate::store::ReadSnapshot<'_>,
) -> Result<SubscriptionCatalog, ApiFailure> {
    let inbounds = snapshot.list_inbounds().await.map_err(|error| {
        tracing::error!(%error, "subscription catalog inbounds read failed");
        ApiFailure::internal("subscription service unavailable")
    })?;
    let nodes = snapshot.list_nodes().await.map_err(|error| {
        tracing::error!(%error, "subscription catalog nodes read failed");
        ApiFailure::internal("subscription service unavailable")
    })?;
    let outbounds = snapshot.list_outbounds().await.map_err(|error| {
        tracing::error!(%error, "subscription catalog outbounds read failed");
        ApiFailure::internal("subscription service unavailable")
    })?;
    let groups = snapshot.list_listener_groups().await.map_err(|error| {
        tracing::error!(%error, "subscription catalog listener groups read failed");
        ApiFailure::internal("subscription service unavailable")
    })?;
    let mut listener_groups: BTreeMap<String, Vec<ListenerGroupRecord>> = BTreeMap::new();
    for group in groups {
        listener_groups
            .entry(group.node_id.clone())
            .or_default()
            .push(group);
    }
    Ok(SubscriptionCatalog {
        inbounds,
        nodes,
        outbounds,
        listener_groups,
    })
}

/// Render an OpenVPN client profile with the panel CA and the client
/// certificate embedded.
pub(crate) fn openvpn_profile(
    catalog: &SubscriptionCatalog,
    access: &crate::store::SubscriptionAccess,
    inbound_filter: Option<&str>,
    node_filter: Option<&str>,
) -> Result<String, ApiFailure> {
    let embedded_safe = |value: &str| {
        !value.contains("</")
            && value
                .chars()
                .all(|ch| !ch.is_control() || matches!(ch, '\n' | '\r' | '\t'))
    };
    let line_safe = |value: &str| !value.chars().any(char::is_control);
    'inbounds: for inbound in catalog.inbounds.iter().filter(|inbound| {
        inbound.protocol == "openvpn" && access.allows_enabled_inbound(&inbound.id)
    }) {
        if inbound_filter.is_some_and(|filter| filter != inbound.id.as_str()) {
            continue;
        }
        let Some(render_outbound) = access.open_outbound(&inbound.id) else {
            continue;
        };
        let settings = &inbound.settings;
        for field in ["proto", "dev", "client_dev", "cipher", "auth"] {
            if let Some(value) = settings.get(field) {
                let Some(text) = value.as_str() else {
                    continue 'inbounds;
                };
                if !line_safe(text) {
                    continue 'inbounds;
                }
            }
        }
        let Some(port) = settings.get("port").and_then(Value::as_u64) else {
            continue;
        };
        let Some(ca_pem) = settings
            .get("ca_pem")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .filter(|value| embedded_safe(value))
        else {
            continue;
        };
        if settings
            .get("tls_crypt")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty())
            && settings
                .get("tls_crypt_key")
                .and_then(Value::as_str)
                .map(str::trim)
                .is_none_or(str::is_empty)
        {
            // Path-only tls-crypt material cannot be embedded in client
            // profiles, so a profile would omit tls-crypt while the server
            // requires it. Skip instead of publishing a mismatched profile.
            continue;
        }
        let tls_crypt = match settings.get("tls_crypt_key") {
            Some(value) => {
                let Some(text) = value.as_str().filter(|value| !value.trim().is_empty()) else {
                    continue;
                };
                if !embedded_safe(text) {
                    continue;
                }
                Some(text)
            }
            None => None,
        };
        if let (Some(cert_pem), Some(ca_pem)) = (
            settings.get("cert_pem").and_then(Value::as_str),
            settings.get("ca_pem").and_then(Value::as_str),
        ) && crate::panel::openvpn::certificate_matches_ca(cert_pem, ca_pem) == Some(false)
        {
            continue;
        }
        let mode = crate::panel::openvpn::AuthMode::from_settings(settings);
        let (username, password, cert, key) = if mode == crate::panel::openvpn::AuthMode::None {
            (None, None, None, None)
        } else {
            if !access.has_enabled_user(&inbound.id) {
                continue;
            }
            let Some(user) = inbound
                .users
                .iter()
                .find(|user| user.subscription_id == access.subscription_id && user.enabled)
            else {
                continue;
            };
            let username = user
                .credentials
                .get("username")
                .and_then(Value::as_str)
                .filter(|value| line_safe(value));
            let password = if mode.needs_user_pass() {
                user.credentials
                    .get("password")
                    .and_then(Value::as_str)
                    .filter(|value| line_safe(value))
            } else {
                None
            };
            let cert = match user.credentials.get("client_cert_pem") {
                Some(value) => {
                    let Some(text) = value
                        .as_str()
                        .filter(|value| !value.trim().is_empty())
                        .filter(|value| embedded_safe(value))
                    else {
                        continue;
                    };
                    Some(text)
                }
                None => None,
            };
            let key = match user.credentials.get("client_key_pem") {
                Some(value) => {
                    let Some(text) = value
                        .as_str()
                        .filter(|value| !value.trim().is_empty())
                        .filter(|value| embedded_safe(value))
                    else {
                        continue;
                    };
                    Some(text)
                }
                None => None,
            };
            if mode.needs_user_pass() && (username.is_none() || password.is_none()) {
                continue;
            }
            if mode.needs_client_cert() && (cert.is_none() || key.is_none()) {
                continue;
            }
            (username, password, cert, key)
        };
        let outbound = render_outbound;
        let Some(node) = catalog.first_renderable_node(inbound, outbound, access, node_filter)
        else {
            continue;
        };
        let node_id = node.id;
        let Some(address) =
            crate::url_util::format_host(node.address.as_deref().unwrap_or_default()).ok()
        else {
            continue;
        };
        let matching = catalog
            .groups_for_node(&node_id.to_string())
            .iter()
            .find(|group| group.inbound_id == inbound.id && group.outbound_id == outbound);
        let port = matching.map(|group| u64::from(group.port)).unwrap_or(port);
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
        let x509_source = settings
            .get("verify_x509_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(&inbound.name);
        let x509_name: String = x509_source
            .chars()
            .filter(|ch| !ch.is_control() && *ch != '"')
            .collect();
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
        profile.push_str(&format!("verify-x509-name \"{x509_name}\" name\n"));
        // Match the server so negotiation cannot fall back to a different
        // cipher or digest.
        if let Some(cipher) = settings.get("cipher").and_then(Value::as_str) {
            profile.push_str(&format!("data-ciphers {cipher}\n"));
        }
        let auth = settings
            .get("auth")
            .and_then(Value::as_str)
            .unwrap_or("SHA256");
        profile.push_str(&format!("auth {auth}\n"));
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
pub(crate) fn subscription_links(
    catalog: &SubscriptionCatalog,
    access: &crate::store::SubscriptionAccess,
    inbound_filter: Option<&str>,
    node_filter: Option<&str>,
) -> Result<Vec<String>, ApiFailure> {
    let plan = crate::panel::subscription_names::plan_name(access);
    let mut links = Vec::new();
    for inbound in catalog
        .inbounds
        .iter()
        .filter(|inbound| access.allows_enabled_inbound(&inbound.id))
    {
        if inbound_filter.is_some_and(|filter| filter != inbound.id.as_str()) {
            continue;
        }
        let Some(outbound) = access.open_outbound(&inbound.id) else {
            continue;
        };
        for node_id in &inbound.nodes {
            if node_filter.is_some_and(|filter| filter != node_id.as_str()) {
                continue;
            }
            if !access.assigned_to_node(node_id) {
                continue;
            }
            let Some(node) = catalog.renderable_node(inbound, outbound, node_id) else {
                continue;
            };
            let Some(address) = node
                .address
                .clone()
                .filter(|address| !address.trim().is_empty())
            else {
                continue;
            };
            let flags = crate::panel::subscription_names::country_flags(
                crate::panel::subscription_names::outbound_country(
                    &catalog.outbounds,
                    Some(outbound),
                ),
                node.country.as_deref(),
            );
            let remark = crate::panel::subscription_names::base_name(
                &flags,
                plan.as_deref(),
                &crate::panel::subscription_names::city_name(node),
            );
            let endpoint = catalog
                .groups_for_node(&node.id.to_string())
                .iter()
                .find(|group| group.inbound_id == inbound.id && group.outbound_id == outbound)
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
            if let Some(link) = crate::panel::links::vless_link_with_group(
                inbound,
                access.subscription_id,
                &address,
                "",
                endpoint,
            ) {
                links.push((remark.clone(), link));
            }
            if let Some(link) = crate::panel::links::vmess_link_with_group(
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
                    openvpn_profile(catalog, access, Some(&inbound.id), Some(node_id.as_str()))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::Id;
    use crate::store::{
        EntitlementUser, InboundUserRecord, ListenerGroupRecord, NodeSummary, OutboundRecord,
        SubscriptionEntitlement, SubscriptionRoute,
    };
    use serde_json::{Value, json};

    fn node_id() -> Id {
        Id::from_parts(1, 0)
    }

    fn capabilities(cores: &[(&str, bool)]) -> Value {
        json!({
            "protocol_version": 1,
            "os": "linux",
            "arch": "x86_64",
            "kernel_release": "test",
            "features": [],
            "cores": cores
                .iter()
                .map(|(core, available)| json!({
                    "core": core,
                    "available": available,
                    "version": null
                }))
                .collect::<Vec<_>>()
        })
    }

    fn node(capabilities: Option<Value>) -> NodeSummary {
        NodeSummary {
            id: node_id(),
            revoked: false,
            created_at: 0,
            last_seen_at: None,
            cert_fingerprint: "00".repeat(32),
            address: Some("vpn.example.test".into()),
            display_name: None,
            country: None,
            country_name: None,
            capabilities,
            software_version: None,
            software_version_at: None,
        }
    }

    fn direct_outbound() -> OutboundRecord {
        OutboundRecord {
            id: "direct".into(),
            name: "Direct".into(),
            protocol: "direct".into(),
            settings: json!({}),
            enabled: true,
            generation: 1,
            nodes: vec![node_id().to_string()],
            created_at: 0,
            updated_at: 0,
        }
    }

    fn wireguard_inbound() -> InboundRecord {
        InboundRecord {
            id: "wg".into(),
            name: "WG".into(),
            protocol: "wireguard".into(),
            settings: json!({
                "port": 51820,
                "interface": {
                    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            }),
            enabled: true,
            generation: 1,
            nodes: vec![node_id().to_string()],
            users: vec![InboundUserRecord {
                subscription_id: 7,
                credentials: json!({
                    "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "allowed_ips": "10.66.0.2/32"
                }),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        }
    }

    fn access(inbound: &InboundRecord) -> SubscriptionEntitlement {
        SubscriptionEntitlement {
            subscription_id: 7,
            fwmark: 1000,
            access_group_id: Some("group".into()),
            access_group_name: Some("Group".into()),
            access_group_description: "test".into(),
            access_enabled: true,
            inbound_ids: vec![inbound.id.clone()],
            outbound_ids: vec!["direct".into()],
            routes: vec![SubscriptionRoute {
                inbound_id: None,
                outbound_id: "direct".into(),
                fwmark: 1000,
            }],
            enabled_inbound_ids: vec![inbound.id.clone()],
            users_by_inbound: BTreeMap::from([(
                inbound.id.clone(),
                vec![EntitlementUser {
                    subscription_id: 7,
                    enabled: true,
                    inbound_enabled: true,
                }],
            )]),
            open_routes: BTreeMap::from([(inbound.id.clone(), "direct".into())]),
            assigned_node_ids: [node_id().to_string()].into_iter().collect(),
        }
    }

    fn catalog(node: NodeSummary, groups: Vec<ListenerGroupRecord>) -> SubscriptionCatalog {
        SubscriptionCatalog {
            inbounds: vec![wireguard_inbound()],
            nodes: vec![node],
            outbounds: vec![direct_outbound()],
            listener_groups: BTreeMap::from([(node_id().to_string(), groups)]),
        }
    }

    #[test]
    fn capability_report_filters_unsupported_nodes() {
        let inbound = wireguard_inbound();
        let access = access(&inbound);
        let unsupported = catalog(
            node(Some(capabilities(&[
                ("wireguard", false),
                ("openvpn", true),
            ]))),
            Vec::new(),
        );
        assert!(
            subscription_links(&unsupported, &access, None, None)
                .unwrap()
                .is_empty()
        );
        assert!(
            unsupported
                .first_renderable_node(&inbound, "direct", &access, None)
                .is_none()
        );

        let supported = catalog(node(Some(capabilities(&[("wireguard", true)]))), Vec::new());
        assert!(
            !subscription_links(&supported, &access, None, None)
                .unwrap()
                .is_empty()
        );
        // Nodes that have never reported capabilities keep legacy rendering.
        let legacy = catalog(node(None), Vec::new());
        assert!(
            !subscription_links(&legacy, &access, None, None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn first_renderable_node_skips_nodes_without_outbound_support() {
        let mut inbound = wireguard_inbound();
        let second_id = Id::from_parts(2, 0);
        inbound.nodes = vec![Id::from_parts(1, 0).to_string(), second_id.to_string()];
        let mut first = node(Some(capabilities(&[("wireguard", true)])));
        first.id = Id::from_parts(1, 0);
        let mut second = first.clone();
        second.id = second_id;
        second.address = Some("second.example.test".into());
        let catalog = SubscriptionCatalog {
            inbounds: vec![inbound.clone()],
            nodes: vec![first, second],
            outbounds: vec![OutboundRecord {
                id: "ovpn".into(),
                name: "OVPN".into(),
                protocol: "openvpn".into(),
                settings: json!({}),
                enabled: true,
                generation: 1,
                nodes: vec![Id::from_parts(1, 0).to_string(), second_id.to_string()],
                created_at: 0,
                updated_at: 0,
            }],
            listener_groups: BTreeMap::new(),
        };
        let mut access = access(&inbound);
        access.open_routes = BTreeMap::from([(inbound.id.clone(), "ovpn".into())]);
        access.assigned_node_ids = [Id::from_parts(1, 0).to_string(), second_id.to_string()]
            .into_iter()
            .collect();
        assert!(
            catalog
                .first_renderable_node(&inbound, "ovpn", &access, None)
                .is_none(),
            "inbound-capable node without outbound capability must not be selected"
        );
        // Add the outbound core capability and the second node becomes usable.
        let mut second_with_outbound = catalog.nodes[1].clone();
        second_with_outbound.capabilities =
            Some(capabilities(&[("wireguard", true), ("openvpn", true)]));
        let mut catalog = catalog;
        catalog.nodes[1] = second_with_outbound;
        assert_eq!(
            catalog
                .first_renderable_node(&inbound, "ovpn", &access, None)
                .map(|node| node.id),
            Some(second_id)
        );
    }

    #[test]
    fn missing_group_route_skips_instead_of_template_fallback() {
        let inbound = wireguard_inbound();
        let access = access(&inbound);
        let matching = catalog(
            node(None),
            vec![ListenerGroupRecord {
                node_id: node_id().to_string(),
                inbound_id: "wg".into(),
                outbound_id: "direct".into(),
                port: 51999,
                address: "10.66.5.1/24".into(),
            }],
        );
        let links = subscription_links(&matching, &access, None, None).unwrap();
        assert_eq!(links.len(), 1);
        assert!(links[0].contains(":51999"), "{links:?}");
        assert!(links[0].contains("10.66.5.2%2F32"), "{links:?}");

        let wrong_outbound = catalog(
            node(None),
            vec![ListenerGroupRecord {
                node_id: node_id().to_string(),
                inbound_id: "wg".into(),
                outbound_id: "other".into(),
                port: 51998,
                address: "10.66.5.1/24".into(),
            }],
        );
        assert!(
            subscription_links(&wrong_outbound, &access, None, None)
                .unwrap()
                .is_empty()
        );
        // No listener groups at all means legacy ungrouped rendering remains.
        let ungrouped = catalog(node(None), Vec::new());
        let links = subscription_links(&ungrouped, &access, None, None).unwrap();
        assert_eq!(links.len(), 1);
        assert!(links[0].contains(":51820"), "{links:?}");
    }

    #[test]
    fn openvpn_profile_rejects_untrusted_certificate_and_path_only_tls_crypt() {
        let dir = tempfile::tempdir().unwrap();
        let ca = crate::panel::openvpn::OpenVpnCa::load_or_generate(dir.path()).unwrap();
        let server = ca.issue_server("vpn.example.test").unwrap();
        let other_dir = tempfile::tempdir().unwrap();
        let other = crate::panel::openvpn::OpenVpnCa::load_or_generate(other_dir.path()).unwrap();
        let other_server = other.issue_server("vpn.example.test").unwrap();

        let inbound = InboundRecord {
            id: "ovpn".into(),
            name: "OVPN".into(),
            protocol: "openvpn".into(),
            settings: json!({
                "port": 1194,
                "proto": "udp",
                "auth_mode": "none",
                "ca_pem": ca.cert_pem(),
                "cert_pem": server.cert_pem,
                "key_pem": server.key_pem,
                "tls_crypt_key": crate::panel::openvpn::generate_tls_crypt_key()
            }),
            enabled: true,
            generation: 1,
            nodes: vec![node_id().to_string()],
            users: vec![],
            created_at: 0,
            updated_at: 0,
        };
        let mut catalog = SubscriptionCatalog {
            inbounds: vec![inbound.clone()],
            nodes: vec![node(None)],
            outbounds: vec![direct_outbound()],
            listener_groups: BTreeMap::new(),
        };
        let mut access = access(&inbound);
        access.users_by_inbound = BTreeMap::new();
        let profile = openvpn_profile(&catalog, &access, None, None).unwrap();
        assert!(profile.contains("remote vpn.example.test 1194"));
        assert!(profile.contains("<tls-crypt>"));
        assert!(profile.contains("<ca>"));

        let mut mismatched = inbound.clone();
        mismatched.settings["cert_pem"] = json!(other_server.cert_pem);
        mismatched.settings["key_pem"] = json!(other_server.key_pem);
        catalog.inbounds = vec![mismatched];
        assert!(openvpn_profile(&catalog, &access, None, None).is_err());

        let mut path_only = inbound;
        path_only
            .settings
            .as_object_mut()
            .unwrap()
            .remove("tls_crypt_key");
        path_only.settings["tls_crypt"] = json!("/etc/openvpn/ta.key");
        catalog.inbounds = vec![path_only];
        assert!(openvpn_profile(&catalog, &access, None, None).is_err());
    }
    #[test]
    fn hysteria2_non_direct_routes_do_not_render_dead_links() {
        let inbound = InboundRecord {
            id: "hy2".into(),
            name: "HY2".into(),
            protocol: "hysteria2".into(),
            settings: json!({
                "port": 443,
                "sni": "hy.example.test"
            }),
            enabled: true,
            generation: 1,
            nodes: vec![node_id().to_string()],
            users: vec![InboundUserRecord {
                subscription_id: 7,
                credentials: json!({ "username": "u1", "password": "p1" }),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        };
        let mut wg_outbound = direct_outbound();
        wg_outbound.id = "wg".into();
        wg_outbound.protocol = "wireguard".into();
        let inbound_access = |outbound_id: &str| SubscriptionEntitlement {
            subscription_id: 7,
            fwmark: 1000,
            access_group_id: Some("group".into()),
            access_group_name: Some("Group".into()),
            access_group_description: "test".into(),
            access_enabled: true,
            inbound_ids: vec![inbound.id.clone()],
            outbound_ids: vec!["direct".into(), "wg".into()],
            routes: vec![SubscriptionRoute {
                inbound_id: None,
                outbound_id: outbound_id.into(),
                fwmark: 1000,
            }],
            enabled_inbound_ids: vec![inbound.id.clone()],
            users_by_inbound: BTreeMap::from([(
                inbound.id.clone(),
                vec![EntitlementUser {
                    subscription_id: 7,
                    enabled: true,
                    inbound_enabled: true,
                }],
            )]),
            open_routes: BTreeMap::from([(inbound.id.clone(), outbound_id.to_owned())]),
            assigned_node_ids: [node_id().to_string()].into_iter().collect(),
        };
        let catalog = SubscriptionCatalog {
            inbounds: vec![inbound.clone()],
            nodes: vec![node(None)],
            outbounds: vec![direct_outbound(), wg_outbound],
            listener_groups: BTreeMap::from([(node_id().to_string(), Vec::new())]),
        };
        let non_direct = subscription_links(&catalog, &inbound_access("wg"), None, None).unwrap();
        assert!(
            non_direct.is_empty(),
            "non-direct Hysteria2 must not fall back to a dead link: {non_direct:?}"
        );
        let direct = subscription_links(&catalog, &inbound_access("direct"), None, None).unwrap();
        assert_eq!(direct.len(), 1, "{direct:?}");
        assert!(direct[0].starts_with("hysteria2://"), "{direct:?}");
    }
}
