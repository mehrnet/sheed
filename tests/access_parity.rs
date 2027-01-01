//! Cross-layer subscription eligibility parity tests.
//!
//! One fixture creates every supported inbound, an enabled Access Group, an
//! assigned node, and an active quota. Each mutation is checked against the
//! same layers: the authoritative store entitlement, public subscription output
//! and single-format endpoints, panel node policy, rendered node protocol
//! configs, and the kernel policy planner.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::StatusCode;
use common::*;
use serde_json::{Value, json};
use sheed::billing::{Quota, Subscription};
use sheed::control::{Hello, MasterConfig, Message, NodePolicy, PROTOCOL_VERSION};
use sheed::id::Id;
use sheed::node::config::{Config, DataPlaneKind, NodeInstance};
use sheed::node::data_plane::Projection;
use sheed::node::kernel::{DISABLED_MARK, RouteTarget, proxy_mark};
use sheed::node::planner::kernel_desired;
use sheed::panel::MasterService;
use sheed::panel::api::router;
use sheed::store::{
    AccessGroupInput, InboundInput, InboundUserInput, OutboundInput, PgStore,
    ProvisioningTemplateInput,
};
use tempfile::tempdir;
use tower::ServiceExt;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_sub(120)
}

fn cred_marker(value: &Value, field: &str) -> Vec<String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .map(|text| vec![text.to_owned()])
        .unwrap_or_default()
}

fn generate(protocol: &str, settings: &Value) -> Value {
    sheed::panel::provision::generate(protocol, settings, &[], None)
        .unwrap_or_else(|| panic!("credentials for {protocol}"))
}

struct Fixture {
    store: PgStore,
    app: Router,
    node_id: Id,
    token: String,
    base: String,
    group_id: String,
    template_id: String,
    allowed_outbound: String,
    denied_outbound: String,
    inbound_ids: BTreeMap<&'static str, String>,
    inbound_inputs: BTreeMap<String, InboundInput>,
    markers_by_key: BTreeMap<&'static str, Vec<String>>,
    expected_profile_keys: Vec<&'static str>,
    expected_group_keys: Vec<&'static str>,
}

impl Fixture {
    async fn new(pool: sqlx::PgPool) -> Self {
        let now = now();
        let store = PgStore::from_pool(pool.clone());
        let app = router(state(pool));
        let node_id = sheed::id::parse(NODE_ID).expect("node id");
        store
            .upsert_node(node_id, "node-token", [7u8; 32], now)
            .await
            .unwrap();
        store
            .set_node_address(node_id, Some("parity.test"))
            .await
            .unwrap();
        store
            .set_node_location(node_id, Some("Parity Node"), Some("DE"), Some("Germany"))
            .await
            .unwrap();
        store
            .insert_subscription(&Subscription::new(1), 1, now)
            .await
            .unwrap();

        let mut fixture = Self {
            store,
            app,
            node_id,
            token: String::new(),
            base: String::new(),
            group_id: String::new(),
            template_id: String::new(),
            allowed_outbound: String::new(),
            denied_outbound: String::new(),
            inbound_ids: BTreeMap::new(),
            inbound_inputs: BTreeMap::new(),
            markers_by_key: BTreeMap::new(),
            expected_profile_keys: Vec::new(),
            expected_group_keys: Vec::new(),
        };
        fixture.add_protocol_inbounds(now).await;
        fixture.add_outbounds(now).await;
        fixture.add_group_and_template(now).await;
        fixture
    }

    async fn add_inbound(
        &mut self,
        key: &'static str,
        name: &str,
        protocol: &str,
        settings: Value,
        credentials: Value,
        markers: Vec<String>,
        now: u64,
    ) {
        let mut input = InboundInput {
            id: None,
            name: name.to_owned(),
            protocol: protocol.to_owned(),
            settings,
            enabled: true,
            nodes: vec![NODE_ID.to_owned()],
            users: vec![InboundUserInput {
                subscription_id: 1,
                credentials,
                enabled: true,
            }],
        };
        let record = self.store.upsert_inbound(input.clone(), now).await.unwrap();
        input.id = Some(record.id.clone());
        self.inbound_inputs.insert(record.id.clone(), input);
        self.inbound_ids.insert(key, record.id);
        self.markers_by_key.insert(key, markers);
    }

    async fn add_protocol_inbounds(&mut self, now: u64) {
        let wireguard_settings = json!({
            "interface": {
                "private_key": SERVER_KEY,
                "address": "10.66.0.1/24",
                "listen_port": 51820
            }
        });
        let wireguard_credentials = generate("wireguard", &wireguard_settings);
        self.add_inbound(
            "wireguard",
            "wg-parity",
            "wireguard",
            wireguard_settings,
            wireguard_credentials.clone(),
            cred_marker(&wireguard_credentials, "public_key"),
            now,
        )
        .await;

        let amneziawg_settings = json!({
            "interface": {
                "private_key": SERVER_KEY,
                "address": "10.77.0.1/24",
                "listen_port": 51821
            }
        });
        let amneziawg_credentials = generate("wireguard", &amneziawg_settings);
        self.add_inbound(
            "amneziawg",
            "awg-parity",
            "amneziawg",
            amneziawg_settings,
            amneziawg_credentials.clone(),
            cred_marker(&amneziawg_credentials, "public_key"),
            now,
        )
        .await;

        let openvpn_settings = json!({
            "port": 1194,
            "proto": "udp",
            "dev": "tun0",
            "server": "10.8.0.0 255.255.255.0",
            "ca_pem": "-----BEGIN CERTIFICATE-----\nQ0E=\n-----END CERTIFICATE-----",
            "cert_pem": "-----BEGIN CERTIFICATE-----\nQ0VSVA==\n-----END CERTIFICATE-----",
            "key_pem": "-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----",
            "tls_crypt_key": "-----BEGIN OpenVPN Static key V1-----\n00112233445566778899aabbccddeeff\n-----END OpenVPN Static key V1-----",
            "cipher": "AES-256-GCM",
            "auth": "SHA256"
        });
        let openvpn_credentials = json!({
            "username": "ovpn-user",
            "password": "ovpn-secret",
            "ip": "10.8.0.2"
        });
        self.add_inbound(
            "openvpn",
            "ovpn-parity",
            "openvpn",
            openvpn_settings,
            openvpn_credentials.clone(),
            cred_marker(&openvpn_credentials, "username"),
            now,
        )
        .await;

        let shadowsocks_settings = json!({
            "method": "2022-blake3-aes-128-gcm",
            "port": 8388,
            "server_psk": "MDEyMzQ1Njc4OWFiY2RlZg=="
        });
        let shadowsocks_credentials = generate("shadowsocks", &shadowsocks_settings);
        self.add_inbound(
            "shadowsocks",
            "ss-parity",
            "shadowsocks",
            shadowsocks_settings,
            shadowsocks_credentials.clone(),
            cred_marker(&shadowsocks_credentials, "username"),
            now,
        )
        .await;

        let shadowsocks_ws_settings = json!({
            "method": "2022-blake3-aes-128-gcm",
            "port": 8389,
            "server_psk": "MDEyMzQ1Njc4OWFiY2RlZg==",
            "transport": "websocket",
            "ws": {
                "host": "ws.parity.test",
                "path": "/ws",
                "client_host": "cdn.parity.test",
                "client_port": 443,
                "tls": true
            },
            "subscription_xray_template": {
                "inbounds": [{
                    "tag": "socks",
                    "listen": "127.0.0.1",
                    "port": 10808,
                    "protocol": "socks",
                    "settings": {"auth": "noauth", "udp": true}
                }],
                "outbounds": [{"tag": "proxy"}]
            }
        });
        let shadowsocks_ws_credentials = generate("shadowsocks", &shadowsocks_ws_settings);
        self.add_inbound(
            "shadowsocks_ws",
            "ss-ws-parity",
            "shadowsocks",
            shadowsocks_ws_settings,
            shadowsocks_ws_credentials.clone(),
            cred_marker(&shadowsocks_ws_credentials, "username"),
            now,
        )
        .await;

        let trojan_settings = json!({
            "port": 8443,
            "transport": "websocket",
            "ws": {
                "host": "trojan.parity.test",
                "path": "/trojan",
                "client_host": "cdn.parity.test",
                "client_port": 443,
                "tls": true
            }
        });
        let trojan_credentials = generate("trojan", &trojan_settings);
        self.add_inbound(
            "trojan",
            "trojan-parity",
            "trojan",
            trojan_settings,
            trojan_credentials.clone(),
            cred_marker(&trojan_credentials, "password"),
            now,
        )
        .await;

        let hysteria2_settings = json!({
            "port": 9443,
            "cert_pem": "CERT",
            "key_pem": "KEY",
            "sni": "hy.parity.test"
        });
        let hysteria2_credentials = generate("hysteria2", &hysteria2_settings);
        self.add_inbound(
            "hysteria2",
            "hy2-parity",
            "hysteria2",
            hysteria2_settings,
            hysteria2_credentials,
            Vec::new(),
            now,
        )
        .await;

        let mixed_settings = json!({
            "port": 1080,
            "listen": "127.0.0.1",
            "auth": "userpass",
            "udp": true
        });
        let mixed_credentials = generate("mixed", &mixed_settings);
        self.add_inbound(
            "mixed",
            "mixed-parity",
            "mixed",
            mixed_settings,
            mixed_credentials,
            Vec::new(),
            now,
        )
        .await;

        let l2tp_settings = json!({
            "port": 1701,
            "gateway": "10.10.0.1",
            "pool": "10.10.0.2-254",
            "dns": ["1.1.1.1"]
        });
        let l2tp_credentials = json!({
            "username": "l2tp-user",
            "password": "l2tp-secret",
            "ip": "10.10.0.2"
        });
        self.add_inbound(
            "l2tp",
            "l2tp-parity",
            "l2tp",
            l2tp_settings,
            l2tp_credentials.clone(),
            cred_marker(&l2tp_credentials, "username"),
            now,
        )
        .await;

        let ikev2_settings = json!({
            "server_id": "vpn.parity.test",
            "pool": "10.20.0.0/24",
            "cert": "certs/ikev2/server.crt",
            "key": "certs/ikev2/server.key",
            "ca": "certs/ikev2/ca.crt"
        });
        let ikev2_credentials = json!({
            "username": "ikev2-user",
            "password": "ikev2-secret"
        });
        self.add_inbound(
            "ikev2",
            "ikev2-parity",
            "ikev2",
            ikev2_settings,
            ikev2_credentials.clone(),
            cred_marker(&ikev2_credentials, "username"),
            now,
        )
        .await;

        self.expected_profile_keys = vec![
            "wireguard",
            "amneziawg",
            "openvpn",
            "shadowsocks",
            "shadowsocks_ws",
            "trojan",
            "hysteria2",
            "mixed",
        ];
        self.expected_group_keys = vec![
            "wireguard",
            "openvpn",
            "shadowsocks",
            "shadowsocks_ws",
            "hysteria2",
            "trojan",
            "mixed",
        ];
    }

    async fn add_outbounds(&mut self, now: u64) {
        let allowed = self
            .store
            .upsert_outbound(
                OutboundInput {
                    id: None,
                    name: "parity-allowed".into(),
                    protocol: "direct".into(),
                    settings: json!({
                        "display_name": "Germany · Parity",
                        "country": "DE",
                        "country_name": "Germany"
                    }),
                    enabled: true,
                    nodes: vec![NODE_ID.to_owned()],
                },
                now,
            )
            .await
            .unwrap();
        let denied = self
            .store
            .upsert_outbound(
                OutboundInput {
                    id: None,
                    name: "parity-denied".into(),
                    protocol: "direct".into(),
                    settings: json!({
                        "display_name": "Denied",
                        "country": "NL",
                        "country_name": "Netherlands"
                    }),
                    enabled: true,
                    nodes: vec![NODE_ID.to_owned()],
                },
                now,
            )
            .await
            .unwrap();
        self.allowed_outbound = allowed.id;
        self.denied_outbound = denied.id;
    }

    async fn add_group_and_template(&mut self, now: u64) {
        let group = self
            .store
            .upsert_access_group(
                AccessGroupInput {
                    access_group_id: None,
                    name: "Parity access".into(),
                    description: String::new(),
                    enabled: true,
                    inbound_ids: self.inbound_ids.values().cloned().collect(),
                    outbound_ids: vec![self.allowed_outbound.clone()],
                },
                now,
            )
            .await
            .unwrap();
        self.group_id = group.access_group_id.clone();
        let template = self
            .store
            .upsert_provisioning_template(
                ProvisioningTemplateInput {
                    template_id: None,
                    access_group_id: group.access_group_id,
                    name: "Parity template".into(),
                    description: String::new(),
                    enabled: true,
                    quota_bytes: Some(10 * 1_073_741_824),
                    validity_seconds: Some(720 * 3600),
                    burnable: true,
                },
                now,
            )
            .await
            .unwrap();
        self.template_id = template.template_id.clone();
        self.token = format!("{}{}", sheed::id::new(), sheed::id::new());
        self.store
            .apply_provisioning_template(1, &self.template_id, &self.token, now)
            .await
            .unwrap();
        self.store
            .set_subscription_route(1, None, &self.allowed_outbound, now)
            .await
            .unwrap();
        self.base = format!("/sub/{}", self.token);
    }

    fn all_markers(&self) -> Vec<&str> {
        self.markers_by_key
            .values()
            .flatten()
            .map(String::as_str)
            .collect()
    }

    async fn set_group_enabled(&self, enabled: bool, now: u64) {
        self.store
            .upsert_access_group(
                AccessGroupInput {
                    access_group_id: Some(self.group_id.clone()),
                    name: "Parity access".into(),
                    description: String::new(),
                    enabled,
                    inbound_ids: self.inbound_ids.values().cloned().collect(),
                    outbound_ids: vec![self.allowed_outbound.clone()],
                },
                now,
            )
            .await
            .unwrap();
    }

    async fn set_user_enabled(&self, key: &'static str, enabled: bool, now: u64) {
        let inbound_id = self.inbound_ids.get(key).unwrap();
        let mut input = self.inbound_inputs.get(inbound_id).unwrap().clone();
        input.users[0].enabled = enabled;
        self.store.upsert_inbound(input, now).await.unwrap();
    }

    async fn fetch(&self, suffix: &str) -> (StatusCode, String) {
        let response = self
            .app
            .clone()
            .oneshot(
                request("GET", &format!("{}{}", self.base, suffix))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        (status, body_text(response).await)
    }

    async fn json_profiles(&self) -> Vec<Value> {
        let (status, text) = self.fetch("?format=json").await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let view: Value = serde_json::from_str(&text).expect("subscription json");
        view["profiles"].as_array().cloned().unwrap_or_default()
    }

    fn profile_options(profiles: &[Value]) -> Vec<(String, String)> {
        let mut options = Vec::new();
        for profile in profiles {
            let endpoints = profile["endpoints"].as_array().cloned().unwrap_or_default();
            for endpoint in endpoints {
                for option in endpoint["options"].as_array().cloned().unwrap_or_default() {
                    if let (Some(protocol), Some(url)) =
                        (option["protocol"].as_str(), option["url"].as_str())
                    {
                        options.push((protocol.to_owned(), url.to_owned()));
                    }
                }
            }
        }
        options
    }

    async fn assert_public_visible(&self) {
        let profiles = self.json_profiles().await;
        assert!(!profiles.is_empty(), "profiles visible");
        let options = Self::profile_options(&profiles);
        for key in &self.expected_profile_keys {
            let inbound_id = &self.inbound_ids[key];
            let needle = format!("inbound={inbound_id}");
            assert!(
                options.iter().any(|(_, url)| url.contains(&needle)),
                "profile option for {key} missing: {options:?}"
            );
        }
        for format in [
            "wireguard",
            "openvpn",
            "base64",
            "link",
            "xray",
            "hybrid",
            "custom-outbound",
        ] {
            let (status, text) = self.fetch(&format!("?format={format}")).await;
            assert_eq!(status, StatusCode::OK, "format {format}: {text}");
        }
    }

    async fn assert_public_hidden(&self) {
        let profiles = self.json_profiles().await;
        assert!(profiles.is_empty(), "profiles hidden: {profiles:?}");
        for format in [
            "wireguard",
            "openvpn",
            "base64",
            "link",
            "xray",
            "hybrid",
            "custom-outbound",
        ] {
            let (status, text) = self.fetch(&format!("?format={format}")).await;
            assert_eq!(
                status,
                StatusCode::NOT_FOUND,
                "format {format} must fail closed: {text}"
            );
        }
    }

    async fn policy(&self) -> Option<NodePolicy> {
        let mut service = MasterService::with_store(
            self.store.clone(),
            key(),
            MasterConfig {
                require_node_auth: false,
                ..MasterConfig::default()
            },
        );
        let conn = service.connect();
        let now = now();
        let out = service
            .handle(
                conn,
                Message::Hello(Hello {
                    protocol_version: PROTOCOL_VERSION,
                    node_id: self.node_id,
                    epoch: 1,
                    software_version: "test".into(),
                    auth_token: "node-token".into(),
                }),
                now,
            )
            .await
            .expect("hello handled");
        out.into_iter().find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(*policy),
            _ => None,
        })
    }

    fn assert_policy_visible(&self, policy: &NodePolicy) {
        assert_eq!(
            policy
                .routes
                .iter()
                .filter(|route| route.subscription_id == 1)
                .count(),
            self.inbound_ids.len()
        );
        for route in policy
            .routes
            .iter()
            .filter(|route| route.subscription_id == 1)
        {
            assert!(!route.blackhole, "route must be open: {route:?}");
        }
        assert_eq!(policy.groups.len(), self.expected_group_keys.len());
        for key in &self.expected_group_keys {
            let inbound_id = &self.inbound_ids[key];
            assert!(
                policy
                    .groups
                    .iter()
                    .any(|group| &group.inbound_id == inbound_id),
                "listener group for {key} missing"
            );
        }
        for key in self.inbound_ids.keys() {
            let inbound_id = &self.inbound_ids[key];
            let inbound = policy
                .inbounds
                .iter()
                .find(|inbound| &inbound.id == inbound_id)
                .unwrap_or_else(|| panic!("policy inbound for {key}"));
            assert!(inbound.enabled, "policy inbound for {key} disabled");
            assert_eq!(inbound.users.len(), 1, "policy user for {key}");
            assert!(inbound.users[0].enabled, "policy user for {key} disabled");
        }
        let desired = kernel_desired(policy).unwrap();
        for route in policy
            .routes
            .iter()
            .filter(|route| route.subscription_id == 1)
        {
            let grouped = route
                .inbound_id
                .as_deref()
                .and_then(|inbound_id| {
                    policy.groups.iter().find(|group| {
                        group.fwmark != 0
                            && group.inbound_id == inbound_id
                            && group.outbound_id == route.outbound_id
                    })
                })
                .map(|group| group.fwmark);
            let mark = grouped.unwrap_or(route.fwmark);
            assert!(
                desired
                    .routes
                    .iter()
                    .any(|planned| planned.fwmark == mark
                        && planned.target != RouteTarget::Blackhole),
                "kernel route {} must be open",
                route.fwmark
            );
        }
        let mixed_id = &self.inbound_ids["mixed"];
        let mixed_route = policy
            .routes
            .iter()
            .find(|route| {
                route.subscription_id == 1 && route.inbound_id.as_deref() == Some(mixed_id.as_str())
            })
            .expect("mixed route");
        let proxy = proxy_mark(mixed_route.fwmark).expect("proxy mark");
        assert!(
            desired
                .routes
                .iter()
                .any(|route| route.fwmark == proxy && route.target != RouteTarget::Blackhole)
        );
    }

    fn assert_policy_hidden(&self, policy: &NodePolicy) {
        assert!(
            policy.routes.iter().all(|route| route.blackhole),
            "every route must be blackholed: {:?}",
            policy.routes
        );
        assert!(policy.groups.is_empty(), "no listener groups may remain");
        let desired = kernel_desired(policy).unwrap();
        assert!(
            desired
                .routes
                .iter()
                .all(|route| route.target == RouteTarget::Blackhole),
            "kernel routes must be blackholed: {:?}",
            desired.routes
        );
        assert!(
            desired
                .sources
                .iter()
                .all(|source| source.fwmark == DISABLED_MARK
                    || desired
                        .routes
                        .iter()
                        .any(|route| route.fwmark == source.fwmark
                            && route.target == RouteTarget::Blackhole)),
            "sources must fail closed: {:?}",
            desired.sources
        );
    }

    fn assert_node_configs_visible(&self, policy: &NodePolicy) {
        let (files, all_text) = policy_config_files(policy);
        for marker in self.all_markers() {
            assert!(
                all_text.contains(marker),
                "node configs missing user marker {marker}"
            );
        }
        assert!(
            files.keys().any(|path| path.contains("sheedwg")),
            "WireGuard group config missing: {:?}",
            files.keys()
        );
        assert!(
            files
                .keys()
                .any(|path| path.contains("openvpn-") && path.ends_with(".conf")),
            "OpenVPN group config missing: {:?}",
            files.keys()
        );
        assert!(
            files
                .keys()
                .any(|path| path.contains("hysteria2-") && path.ends_with(".yaml")),
            "Hysteria2 group config missing: {:?}",
            files.keys()
        );
        assert!(
            files
                .keys()
                .any(|path| path.contains("trojan-") && path.ends_with(".json")),
            "Trojan group config missing: {:?}",
            files.keys()
        );
    }

    fn assert_node_configs_hidden(&self, policy: &NodePolicy) {
        let (files, all_text) = policy_config_files(policy);
        for marker in self.all_markers() {
            assert!(
                !all_text.contains(marker),
                "node config leaked user marker {marker}"
            );
        }
        for path in files.keys() {
            assert!(
                !path.contains("sheedwg"),
                "WireGuard group config leaked: {path}"
            );
            assert!(
                !(path.contains("openvpn-") && path.ends_with(".conf")),
                "OpenVPN group config leaked: {path}"
            );
            assert!(
                !(path.contains("hysteria2-") && path.ends_with(".yaml")),
                "Hysteria2 group config leaked: {path}"
            );
            assert!(
                !(path.contains("trojan-") && path.ends_with(".json")),
                "Trojan group config leaked: {path}"
            );
            assert!(
                !(path.contains("shadowsocks-") && path.ends_with(".json")),
                "Shadowsocks group config leaked: {path}"
            );
        }
    }

    async fn assert_wireguard_inbound_hidden(&self, wireguard_id: &str) {
        let profiles = self.json_profiles().await;
        assert!(
            Fixture::profile_options(&profiles)
                .iter()
                .all(|(_, url)| !url.contains(&format!("inbound={wireguard_id}")))
        );
        let (status, _) = self
            .fetch(&format!("?format=wireguard&inbound={wireguard_id}"))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    fn assert_markers_hidden(&self, policy: &NodePolicy, markers: &[String]) {
        let (files, _) = policy_config_files(policy);
        for marker in markers {
            assert!(
                files.values().all(|text| !text.contains(marker)),
                "{marker}"
            );
        }
    }

    async fn assert_all_visible(&self) {
        let entitlement = self.store.subscription_entitlement(1).await.unwrap();
        assert_eq!(entitlement.open_routes.len(), self.inbound_ids.len());
        for key in &self.expected_profile_keys {
            let inbound_id = &self.inbound_ids[key];
            assert!(
                entitlement.has_enabled_user(inbound_id),
                "entitlement user for {key} missing"
            );
        }
        self.assert_public_visible().await;
        let policy = self.policy().await.expect("node policy");
        self.assert_policy_visible(&policy);
        self.assert_node_configs_visible(&policy);
    }

    async fn assert_all_hidden(&self) {
        self.assert_public_hidden().await;
        if let Some(policy) = self.policy().await {
            self.assert_policy_hidden(&policy);
            self.assert_node_configs_hidden(&policy);
        }
    }
}

fn render_policy(policy: &NodePolicy, root: &Path) {
    for (name, kinds) in [
        (
            "multi",
            vec![
                DataPlaneKind::Wireguard,
                DataPlaneKind::Amneziawg,
                DataPlaneKind::Openvpn,
                DataPlaneKind::Shadowsocks,
                DataPlaneKind::Hysteria2,
                DataPlaneKind::Trojan,
                DataPlaneKind::Xray,
                DataPlaneKind::Proxy,
            ],
        ),
        ("l2tp", vec![DataPlaneKind::L2tp]),
        ("ikev2", vec![DataPlaneKind::Ikev2]),
    ] {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        let mut config = Config::default();
        config.data_plane.kinds = kinds.clone();
        config.data_plane.apply = false;
        let instance = NodeInstance {
            root: dir.clone(),
            config_path: dir.join("sheed-node.toml"),
            config,
        };
        let mut projection = Projection::new(&instance, policy.node_id)
            .unwrap()
            .expect("projection");
        let supported = |protocol: &str| {
            kinds.iter().any(|kind| match kind {
                DataPlaneKind::None => false,
                DataPlaneKind::Wireguard => protocol == "wireguard",
                DataPlaneKind::Amneziawg => protocol == "amneziawg",
                DataPlaneKind::Openvpn => protocol == "openvpn",
                DataPlaneKind::L2tp => matches!(protocol, "l2tp" | "l2tp-ipsec"),
                DataPlaneKind::Ikev2 => protocol == "ikev2",
                DataPlaneKind::Shadowsocks => protocol == "shadowsocks",
                DataPlaneKind::Hysteria2 => protocol == "hysteria2",
                DataPlaneKind::Trojan => protocol == "trojan",
                DataPlaneKind::Xray => matches!(protocol, "vless" | "vmess"),
                DataPlaneKind::Proxy => matches!(protocol, "socks" | "http" | "mixed"),
            })
        };
        let inbound_ids: std::collections::BTreeSet<String> = policy
            .inbounds
            .iter()
            .filter(|inbound| supported(&inbound.protocol))
            .map(|inbound| inbound.id.clone())
            .collect();
        let mut compatible = policy.clone();
        compatible
            .inbounds
            .retain(|inbound| inbound_ids.contains(&inbound.id));
        compatible
            .groups
            .retain(|group| inbound_ids.contains(&group.inbound_id));
        compatible.routes.retain(|route| {
            route
                .inbound_id
                .as_ref()
                .is_none_or(|id| inbound_ids.contains(id))
        });
        projection.apply_policy(&compatible).unwrap();
    }
}

fn read_all_files(root: &Path) -> BTreeMap<String, String> {
    fn visit(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                visit(root, &path, out);
            } else if let Ok(text) = fs::read_to_string(&path) {
                let relative = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .into_owned();
                out.insert(relative, text);
            }
        }
    }
    let mut files = BTreeMap::new();
    visit(root, root, &mut files);
    files
}

fn policy_config_files(policy: &NodePolicy) -> (BTreeMap<String, String>, String) {
    let dir = tempdir().unwrap();
    render_policy(policy, dir.path());
    let files = read_all_files(dir.path());
    let text = files
        .iter()
        .flat_map(|(path, text)| [path.as_str(), text.as_str()])
        .collect::<Vec<_>>()
        .join("\n");
    (files, text)
}

#[sqlx::test(migrations = "./migrations")]
async fn eligibility_rows_agree_across_public_policy_node_and_kernel(pool: sqlx::PgPool) {
    let fixture = Fixture::new(pool).await;
    let base_now = now();
    fixture.assert_all_visible().await;

    // Access Group disabled -> enabled.
    fixture.set_group_enabled(false, base_now + 1).await;
    fixture.assert_all_hidden().await;
    fixture.set_group_enabled(true, base_now + 2).await;
    fixture.assert_all_visible().await;

    // Outbound disabled -> enabled.
    fixture
        .store
        .set_outbound_enabled(&fixture.allowed_outbound, false, base_now + 3)
        .await
        .unwrap();
    fixture.assert_all_hidden().await;
    fixture
        .store
        .set_outbound_enabled(&fixture.allowed_outbound, true, base_now + 4)
        .await
        .unwrap();
    fixture.assert_all_visible().await;

    // Route pointed at a disallowed outbound -> restored to the allowed one.
    fixture
        .store
        .set_subscription_route(1, None, &fixture.denied_outbound, base_now + 5)
        .await
        .unwrap();
    fixture.assert_all_hidden().await;
    fixture
        .store
        .set_subscription_route(1, None, &fixture.allowed_outbound, base_now + 6)
        .await
        .unwrap();
    fixture.assert_all_visible().await;

    // Inbound disabled -> enabled.
    let wireguard_id = fixture.inbound_ids["wireguard"].clone();
    fixture
        .store
        .set_inbound_enabled(&wireguard_id, false, base_now + 7)
        .await
        .unwrap();
    fixture.assert_wireguard_inbound_hidden(&wireguard_id).await;
    let policy = fixture.policy().await.expect("policy");
    assert!(
        !policy
            .inbounds
            .iter()
            .find(|inbound| inbound.id == wireguard_id)
            .unwrap()
            .enabled
    );
    fixture.assert_markers_hidden(&policy, &fixture.markers_by_key["wireguard"]);
    fixture
        .store
        .set_inbound_enabled(&wireguard_id, true, base_now + 8)
        .await
        .unwrap();
    fixture.assert_all_visible().await;

    // Inbound user disabled -> enabled.
    fixture
        .set_user_enabled("wireguard", false, base_now + 9)
        .await;
    fixture.assert_wireguard_inbound_hidden(&wireguard_id).await;
    let policy = fixture.policy().await.expect("policy");
    let inbound = policy
        .inbounds
        .iter()
        .find(|inbound| inbound.id == wireguard_id)
        .unwrap();
    assert!(inbound.users.is_empty() || !inbound.users[0].enabled);
    fixture.assert_markers_hidden(&policy, &fixture.markers_by_key["wireguard"]);
    let desired = kernel_desired(&policy).unwrap();
    assert!(desired.sources.iter().any(|source| {
        source.address.to_string() == "10.66.0.2" && source.fwmark == DISABLED_MARK
    }));
    fixture
        .set_user_enabled("wireguard", true, base_now + 10)
        .await;
    fixture.assert_all_visible().await;

    // Node revoked -> restored.
    fixture
        .store
        .set_node_revoked(fixture.node_id, true)
        .await
        .unwrap();
    fixture.assert_all_hidden().await;
    fixture
        .store
        .set_node_revoked(fixture.node_id, false)
        .await
        .unwrap();
    fixture.assert_all_visible().await;

    // Subscription unassigned -> reassigned.
    fixture
        .store
        .remove_assignment(fixture.node_id, 1)
        .await
        .unwrap();
    fixture.assert_all_hidden().await;
    fixture
        .store
        .save_assignment(fixture.node_id, 1)
        .await
        .unwrap();
    fixture.assert_all_visible().await;

    // Exhausted -> topped up.
    let persisted = fixture.store.load_subscription(1).await.unwrap().unwrap();
    let quota_id = persisted.subscription.quotas()[0].id();
    fixture
        .store
        .burn_quota(1, quota_id, base_now + 11)
        .await
        .unwrap();
    fixture.assert_all_hidden().await;
    fixture
        .store
        .activate(
            1,
            Quota {
                bytes: Some(1_073_741_824),
                expires_at: Some(base_now + 720 * 3600),
                schedule: None,
                priority: 0,
                burnable: true,
            },
            base_now + 12,
        )
        .await
        .unwrap();
    fixture.assert_all_visible().await;

    // Token rotation invalidates only the old public URL.
    let new_token = format!("{}{}", sheed::id::new(), sheed::id::new());
    fixture
        .store
        .rotate_subscription_token(1, &new_token, base_now + 13)
        .await
        .unwrap();
    let (old_status, _) = fixture.fetch("?format=json").await;
    assert_eq!(old_status, StatusCode::NOT_FOUND);
    let new_base = format!("/sub/{new_token}");
    let response = fixture
        .app
        .clone()
        .oneshot(
            request("GET", &format!("{new_base}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}
