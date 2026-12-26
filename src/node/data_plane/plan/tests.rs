use super::*;
use crate::control::InboundUser;
use serde_json::json;

fn inbound_set() -> InboundSet {
    InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 3,
        generation: 9,
        inbounds: vec![InboundSpec {
            id: "wg-1".into(),
            name: "WG".into(),
            protocol: "wireguard".into(),
            enabled: true,
            settings: "{}".into(),
            users: vec![InboundUser {
                subscription_id: 42,
                enabled: true,
                credentials: json!({"allowed_ips": "10.0.0.2/32"}).to_string(),
            }],
        }],
    }
}

#[test]
fn desired_state_plan_is_deterministic_and_serializable() {
    let assignments = BTreeMap::from([
        (
            2,
            Assignment {
                rate_bps: 100,
                enabled: true,
            },
        ),
        (
            1,
            Assignment {
                rate_bps: 0,
                enabled: false,
            },
        ),
    ]);
    let set = inbound_set();
    let plan = plan_desired_state("node-1", 5, 1_000, Some(&set), &assignments).unwrap();
    assert_eq!(plan.state.node_id, "node-1");
    assert_eq!(plan.state.generation, 5);
    assert_eq!(plan.state.updated_at, 1_000);
    assert_eq!(plan.state.inbound_generation, 9);
    assert!(plan.state.inbounds_received);
    assert_eq!(plan.state.assignments.len(), 2);
    assert_eq!(plan.state.assignments[0].subscription_id, 1);
    assert!(!plan.state.assignments[0].enabled);
    assert_eq!(plan.state.inbounds[0].users[0].subscription_id, 42);
    let decoded: DesiredState = serde_json::from_slice(&plan.json).unwrap();
    assert_eq!(decoded, plan.state);
}

#[test]
fn desired_state_plan_without_inbounds_has_no_received_flag() {
    let plan = plan_desired_state("node-1", 1, 50, None, &BTreeMap::new()).unwrap();
    assert!(!plan.state.inbounds_received);
    assert_eq!(plan.state.inbound_generation, 0);
    assert!(plan.state.inbounds.is_empty());
}

#[test]
fn policy_update_plan_copies_all_policy_sections() {
    let set = inbound_set();
    let policy = NodePolicy {
        node_id: set.node_id,
        epoch: set.epoch,
        generation: set.generation,
        inbounds: set.inbounds.clone(),
        outbounds: vec![OutboundSpec {
            id: "direct".into(),
            name: "Direct".into(),
            protocol: "direct".into(),
            enabled: true,
            settings: "{}".into(),
        }],
        routes: vec![PolicyRoute {
            subscription_id: 42,
            fwmark: 1,
            inbound_id: None,
            outbound_id: "direct".into(),
            blackhole: false,
        }],
        groups: Vec::new(),
    };
    let plan = plan_policy_update(&policy);
    assert_eq!(plan.inbounds.generation, 9);
    assert_eq!(plan.routes, policy.routes);
    assert_eq!(plan.outbounds, policy.outbounds);
    assert!(plan.groups.is_empty());
}

fn tunnel_outbound(id: &str, protocol: &str, device: &str) -> OutboundSpec {
    OutboundSpec {
        id: id.into(),
        name: id.into(),
        protocol: protocol.into(),
        enabled: true,
        settings: json!({
            "device": device,
            "private_key": "cV3ISTw2V5pbEWmVEA9jXjVy/fhwPnCO8aCNlDs2d04=",
            "address": "10.0.0.2/32",
            "peers": [{
                "public_key": "s+rNM0M7MbUlI1EDLJs+ei56p3ONXezfDdbGJoCFPAY=",
                "endpoint": "198.51.100.1:51820",
                "allowed_ips": "0.0.0.0/0"
            }]
        })
        .to_string(),
    }
}

#[test]
fn tunnel_outbound_plan_sorts_keys_and_renders_configs() {
    let dir = Path::new("/state/outbounds");
    let mut disabled = tunnel_outbound("disabled", "wireguard", "wg9");
    disabled.enabled = false;
    let outbounds = vec![
        disabled,
        OutboundSpec {
            id: "direct".into(),
            name: "direct".into(),
            protocol: "direct".into(),
            enabled: true,
            settings: "{}".into(),
        },
        tunnel_outbound("z-wg", "wireguard", "wg0"),
        tunnel_outbound("a-awg", "amneziawg", "awg0"),
    ];
    let plan = plan_tunnel_outbounds(&outbounds, dir).unwrap();
    assert_eq!(
        plan.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["a-awg", "z-wg"]
    );
    assert_eq!(plan["z-wg"].path, dir.join("wg0.conf"));
    assert!(
        plan["z-wg"]
            .config
            .contains("PrivateKey = cV3ISTw2V5pbEWmVEA9jXjVy/fhwPnCO8aCNlDs2d04=")
    );
    assert!(
        plan["z-wg"]
            .config
            .contains("Endpoint = 198.51.100.1:51820")
    );
    assert_eq!(plan["a-awg"].protocol, "amneziawg");
}

#[test]
fn tunnel_outbound_plan_rejects_invalid_settings() {
    let outbounds = vec![OutboundSpec {
        id: "broken".into(),
        name: "broken".into(),
        protocol: "wireguard".into(),
        enabled: true,
        settings: json!({"device": "wg0"}).to_string(),
    }];
    let error = plan_tunnel_outbounds(&outbounds, Path::new("/tmp")).unwrap_err();
    assert!(error.to_string().contains("private_key"), "{error:#}");
}

#[test]
fn openvpn_outbound_plan_builds_auth_and_validates_paths() {
    let dir = Path::new("/state/outbounds");
    let outbounds = vec![
        OutboundSpec {
            id: "ovpn".into(),
            name: "OVPN".into(),
            protocol: "openvpn".into(),
            enabled: true,
            settings: json!({
                "device": "ovpn0",
                "config": "client\nremote example 1194\n",
                "username": "alice",
                "password": "secret"
            })
            .to_string(),
        },
        OutboundSpec {
            id: "missing-device".into(),
            name: "missing".into(),
            protocol: "openvpn".into(),
            enabled: true,
            settings: json!({"config": "client"}).to_string(),
        },
    ];
    let plan = plan_openvpn_outbounds(&outbounds, dir).unwrap();
    assert_eq!(plan.len(), 1);
    let entry = &plan["ovpn"];
    assert_eq!(entry.path, dir.join("ovpn0.ovpn"));
    assert_eq!(
        entry.auth,
        Some((dir.join("ovpn0.auth"), "alice\nsecret\n".into()))
    );
    assert!(entry.config.contains("remote example"));

    let bad = vec![OutboundSpec {
        id: "bad".into(),
        name: "bad".into(),
        protocol: "openvpn".into(),
        enabled: true,
        settings: json!({
            "device": "ovpn0\nbad",
            "config": "client"
        })
        .to_string(),
    }];
    assert!(plan_openvpn_outbounds(&bad, dir).is_err());
    let traversal = vec![OutboundSpec {
        id: "traversal".into(),
        name: "traversal".into(),
        protocol: "openvpn".into(),
        enabled: true,
        settings: json!({
            "device": "../outside",
            "config": "client"
        })
        .to_string(),
    }];
    assert!(plan_openvpn_outbounds(&traversal, dir).is_err());
}

#[test]
fn shadowsocks_listener_address_and_stats_ports_are_deterministic() {
    assert_eq!(shadowsocks_listen_address("", 8388), ":8388");
    assert_eq!(shadowsocks_listen_address("0.0.0.0", 8388), "0.0.0.0:8388");
    assert_eq!(shadowsocks_listen_address("::", 8388), "[::]:8388");
    assert_eq!(stats_address("127.0.0.1:9999", 0), "127.0.0.1:9999");
    assert_eq!(stats_address("127.0.0.1:9999", 2), "127.0.0.1:10001");
    assert_eq!(stats_address("invalid", 3), "invalid");
}

#[test]
fn route_lookup_prefers_inbound_override_and_reports_changed_users() {
    let routes = vec![
        PolicyRoute {
            subscription_id: 42,
            fwmark: 1,
            inbound_id: None,
            outbound_id: "default".into(),
            blackhole: false,
        },
        PolicyRoute {
            subscription_id: 42,
            fwmark: 2,
            inbound_id: Some("in-1".into()),
            outbound_id: "override".into(),
            blackhole: false,
        },
    ];
    assert_eq!(
        route_for_user(&routes, "in-1", 42).unwrap().outbound_id,
        "override"
    );
    assert_eq!(
        route_for_user(&routes, "in-2", 42).unwrap().outbound_id,
        "default"
    );
    let previous = BTreeMap::from([
        ("a".to_owned(), "old".to_owned()),
        ("b".to_owned(), "same".to_owned()),
    ]);
    let current = BTreeMap::from([
        ("a".to_owned(), "new".to_owned()),
        ("b".to_owned(), "same".to_owned()),
        ("c".to_owned(), "added".to_owned()),
    ]);
    assert_eq!(changed_users(&previous, &current), vec!["a".to_owned()]);
}

#[test]
fn unsafe_inbound_ids_never_become_path_components() {
    let safe = crate::node::data_plane::safe_state_stem("inbound-1");
    assert_eq!(safe, "inbound-1");
    for hostile in ["../escape", "a/b", "a\\b", "a b", "a?b", ""] {
        let stem = crate::node::data_plane::safe_state_stem(hostile);
        assert!(stem.starts_with("legacy-"), "{hostile}: {stem}");
        assert!(!stem.contains(['/', '\\', ' ']));
    }
}
