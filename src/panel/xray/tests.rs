use super::*;

#[test]
fn validates_template_settings() {
    assert!(validate_settings(&json!({})).is_ok());
    assert!(
        validate_settings(&json!({ "subscription_xray_template": { "outbounds": [] } })).is_ok()
    );
    assert!(
        validate_settings(&json!({
            "subscription_xray_template": "{\"outbounds\":[]}"
        }))
        .is_ok()
    );
    assert!(
        validate_settings(&json!({
            "subscription_xray_template": "not json"
        }))
        .is_err()
    );
    assert!(
        validate_settings(&json!({
            "subscription_xray_template": []
        }))
        .is_err()
    );
    assert!(
        validate_settings(&json!({
            "subscription_xray_inject_outbound": "yes"
        }))
        .is_err()
    );
}

#[test]
fn substitutes_exact_and_embedded_placeholders() {
    let variables = BTreeMap::from([
        ("address".to_owned(), json!("vpn.example")),
        ("port".to_owned(), json!(443)),
        ("remark".to_owned(), json!("Germany")),
    ]);
    let template = json!({
        "address": "{{address}}",
        "port": "{{port}}",
        "remark": "node {{remark}}",
        "keep": "{{unknown}}"
    });
    let rendered = substitute(template, &variables);
    assert_eq!(rendered["address"], "vpn.example");
    assert_eq!(rendered["port"], 443);
    assert_eq!(rendered["remark"], "node Germany");
    assert_eq!(rendered["keep"], "{{unknown}}");
}

#[test]
fn custom_templates_replace_the_proxy_placeholder() {
    let inbound = InboundRecord {
        id: "inbound".into(),
        name: "Custom".into(),
        protocol: "shadowsocks".into(),
        settings: json!({
            "subscription_xray_template": {
                "inbounds": [],
                "outbounds": [
                    { "tag": "proxy" },
                    { "tag": "direct", "protocol": "freedom" }
                ]
            }
        }),
        enabled: true,
        generation: 1,
        nodes: vec!["node".into()],
        users: vec![],
        created_at: 0,
        updated_at: 0,
    };
    let variables = BTreeMap::from([("remark".to_owned(), json!("Custom"))]);
    let generated = json!({ "tag": "proxy", "protocol": "shadowsocks" });
    let config = render_template(
        &inbound,
        inbound.settings["subscription_xray_template"].clone(),
        &variables,
        Some(vec![generated]),
        "Custom",
    )
    .unwrap();
    assert_eq!(config["remarks"], "Custom");
    assert_eq!(config["outbounds"][0]["protocol"], "shadowsocks");
    assert_eq!(config["outbounds"][1]["tag"], "direct");
}

#[test]
fn templates_can_disable_outbound_injection() {
    let inbound = InboundRecord {
        id: "inbound".into(),
        name: "Custom".into(),
        protocol: "custom".into(),
        settings: json!({
            "subscription_xray_inject_outbound": false,
            "subscription_xray_template": {
                "outbounds": [{
                    "tag": "proxy",
                    "protocol": "shadowsocks",
                    "settings": { "servers": [{ "address": "{{address}}" }] }
                }]
            }
        }),
        enabled: true,
        generation: 1,
        nodes: vec![],
        users: vec![],
        created_at: 0,
        updated_at: 0,
    };
    let variables = BTreeMap::from([("address".to_owned(), json!("vpn.example"))]);
    let generated = json!({ "tag": "proxy", "protocol": "shadowsocks" });
    let config = render_template(
        &inbound,
        inbound.settings["subscription_xray_template"].clone(),
        &variables,
        Some(vec![generated]),
        "Custom",
    )
    .unwrap();
    assert_eq!(
        config["outbounds"][0]["settings"]["servers"][0]["address"],
        "vpn.example"
    );
}

#[test]
fn grouped_shadowsocks_ws_outbound_uses_the_public_client_endpoint() {
    use crate::panel::subscription_links::SubscriptionCatalog;
    use crate::store::{
        InboundRecord, InboundUserRecord, ListenerGroupRecord, NodeSummary, OutboundRecord,
        SubscriptionEntitlement, SubscriptionRoute,
    };
    use std::collections::BTreeMap;

    let node_id = crate::id::Id::from_parts(1, 0);
    let inbound = InboundRecord {
        id: "ss-ws".into(),
        name: "SS WS".into(),
        protocol: "shadowsocks".into(),
        settings: json!({
            "method": "2022-blake3-aes-256-gcm",
            "port": 8088,
            "server_psk": "c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3M=",
            "transport": "websocket",
            "ws": {
                "host": "test.m2x.ir",
                "path": "/api/v1/stream",
                "client_host": "edge.example.test",
                "client_port": 443,
                "tls": true
            }
        }),
        enabled: true,
        generation: 1,
        nodes: vec![node_id.to_string()],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({
                "username": "ss-user",
                "u_psk": "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M="
            }),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    };
    let catalog = SubscriptionCatalog {
        inbounds: vec![inbound.clone()],
        nodes: vec![NodeSummary {
            id: node_id,
            revoked: false,
            created_at: 0,
            last_seen_at: None,
            cert_fingerprint: "00".repeat(32),
            address: Some("origin.example.test".into()),
            display_name: None,
            country: None,
            country_name: None,
            capabilities: None,
            software_version: None,
            software_version_at: None,
        }],
        outbounds: vec![OutboundRecord {
            id: "direct".into(),
            name: "Direct".into(),
            protocol: "direct".into(),
            settings: json!({}),
            enabled: true,
            generation: 1,
            nodes: vec![node_id.to_string()],
            created_at: 0,
            updated_at: 0,
        }],
        listener_groups: BTreeMap::from([(
            node_id.to_string(),
            vec![ListenerGroupRecord {
                node_id: node_id.to_string(),
                inbound_id: "ss-ws".into(),
                outbound_id: "direct".into(),
                port: 8389,
                address: String::new(),
            }],
        )]),
    };
    let access = SubscriptionEntitlement {
        subscription_id: 7,
        fwmark: 1000,
        access_group_id: Some("group".into()),
        access_group_name: Some("Group".into()),
        access_group_description: String::new(),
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
            vec![crate::store::EntitlementUser {
                subscription_id: 7,
                enabled: true,
                inbound_enabled: true,
            }],
        )]),
        open_routes: BTreeMap::from([(inbound.id.clone(), "direct".into())]),
        assigned_node_ids: [node_id.to_string()].into_iter().collect(),
    };
    let configs = subscription_xray_configs(&catalog, &access, None, None).unwrap();
    assert_eq!(configs.len(), 1, "{configs:?}");
    let server = &configs[0]["outbounds"][0]["settings"]["servers"][0];
    assert_eq!(server["address"], "edge.example.test");
    assert_eq!(server["port"], 443);
    assert_ne!(server["port"], 8389);
}
