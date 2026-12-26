use super::*;

#[test]
fn hysteria2_groups_render_one_server_per_outbound() {
    let dir = tempdir().unwrap();
    let mut projection = hysteria2_projection(dir.path(), crate::id::Id::from(7u128));
    let policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01HY2000000000000000000000".into(),
            name: "hy2".into(),
            protocol: "hysteria2".into(),
            enabled: true,
            settings: json!({
                "port": 443,
                "cert_pem": "CERT",
                "key_pem": "KEY"
            })
            .to_string(),
            users: vec![
                crate::control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "u1",
                        "password": "p1"
                    })
                    .to_string(),
                },
                crate::control::InboundUser {
                    subscription_id: 2,
                    enabled: true,
                    credentials: json!({
                        "username": "u2",
                        "password": "p2"
                    })
                    .to_string(),
                },
            ],
        }],
        outbounds: vec![
            crate::control::OutboundSpec {
                id: "eu".into(),
                name: "EU".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            },
            crate::control::OutboundSpec {
                id: "us".into(),
                name: "US".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            },
        ],
        routes: vec![
            PolicyRoute {
                subscription_id: 1,
                fwmark: 1_000,
                inbound_id: None,
                outbound_id: "eu".into(),
                blackhole: false,
            },
            PolicyRoute {
                subscription_id: 2,
                fwmark: 2_000,
                inbound_id: None,
                outbound_id: "us".into(),
                blackhole: false,
            },
        ],
        groups: vec![
            crate::control::ListenerGroup {
                inbound_id: "01HY2000000000000000000000".into(),
                outbound_id: "eu".into(),
                port: 443,
                address: String::new(),

                fwmark: 0,
            },
            crate::control::ListenerGroup {
                inbound_id: "01HY2000000000000000000000".into(),
                outbound_id: "us".into(),
                port: 444,
                address: String::new(),

                fwmark: 0,
            },
        ],
    };
    projection.apply_policy(&policy).unwrap();

    let eu = fs::read_to_string(dir.path().join("state/hysteria2-443.yaml")).unwrap();
    assert!(eu.contains("listen: \":443\""), "{eu}");
    assert!(eu.contains("type: http"), "{eu}");
    assert!(eu.contains("/auth/"), "{eu}");
    assert!(eu.contains("listen: \"127.0.0.1:9999\""), "{eu}");
    assert!(eu.contains("secret: \"stats-secret\""), "{eu}");
    let eu_map = fs::read_to_string(dir.path().join("state/hysteria2-443.map.json")).unwrap();
    assert!(eu_map.contains("\"u1\":1"), "{eu_map}");
    assert!(!eu_map.contains("u2"), "{eu_map}");

    let us = fs::read_to_string(dir.path().join("state/hysteria2-444.yaml")).unwrap();
    assert!(us.contains("listen: \":444\""), "{us}");
    assert!(us.contains("type: http"), "{us}");
    assert!(us.contains("listen: \"127.0.0.1:10000\""), "{us}");
    let us_map = fs::read_to_string(dir.path().join("state/hysteria2-444.map.json")).unwrap();
    assert!(us_map.contains("\"u2\":2"), "{us_map}");
    assert!(!us_map.contains("u1"), "{us_map}");
}

#[test]
fn hysteria2_renders_each_inbound_on_its_own_listener() {
    let dir = tempdir().unwrap();
    let mut projection = hysteria2_projection(dir.path(), crate::id::Id::from(7u128));
    let policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![
            InboundSpec {
                id: "01HY2A00000000000000000000".into(),
                name: "hy2-a".into(),
                protocol: "hysteria2".into(),
                enabled: true,
                settings: json!({
                    "port": 9443,
                    "cert_pem": "CERT-A",
                    "key_pem": "KEY-A"
                })
                .to_string(),
                users: vec![crate::control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({"username": "a", "password": "pa"}).to_string(),
                }],
            },
            InboundSpec {
                id: "01HY2B00000000000000000000".into(),
                name: "hy2-b".into(),
                protocol: "hysteria2".into(),
                enabled: true,
                settings: json!({
                    "port": 9444,
                    "cert_pem": "CERT-B",
                    "key_pem": "KEY-B"
                })
                .to_string(),
                users: vec![crate::control::InboundUser {
                    subscription_id: 2,
                    enabled: true,
                    credentials: json!({"username": "b", "password": "pb"}).to_string(),
                }],
            },
        ],
        outbounds: vec![crate::control::OutboundSpec {
            id: "direct".into(),
            name: "Direct".into(),
            protocol: "direct".into(),
            enabled: true,
            settings: "{}".into(),
        }],
        routes: vec![
            PolicyRoute {
                subscription_id: 1,
                fwmark: 1_000,
                inbound_id: None,
                outbound_id: "direct".into(),
                blackhole: false,
            },
            PolicyRoute {
                subscription_id: 2,
                fwmark: 2_000,
                inbound_id: None,
                outbound_id: "direct".into(),
                blackhole: false,
            },
        ],
        groups: vec![
            crate::control::ListenerGroup {
                inbound_id: "01HY2A00000000000000000000".into(),
                outbound_id: "direct".into(),
                port: 9443,
                address: String::new(),
                fwmark: 0,
            },
            crate::control::ListenerGroup {
                inbound_id: "01HY2B00000000000000000000".into(),
                outbound_id: "direct".into(),
                port: 9444,
                address: String::new(),
                fwmark: 0,
            },
        ],
    };
    projection.apply_policy(&policy).unwrap();

    let a = fs::read_to_string(dir.path().join("state/hysteria2-9443.yaml")).unwrap();
    assert!(a.contains("listen: \":9443\""), "{a}");
    assert!(a.contains("type: http"), "{a}");
    assert!(!a.contains("\"a\""), "{a}");
    assert!(!a.contains("\"b\""), "{a}");
    assert!(a.contains("127.0.0.1:9999"), "{a}");
    let a_map = fs::read_to_string(dir.path().join("state/hysteria2-9443.map.json")).unwrap();
    assert!(a_map.contains("\"a\":1"), "{a_map}");
    assert!(!a_map.contains("\"b\""), "{a_map}");
    assert_eq!(
        fs::read_to_string(dir.path().join("state/hysteria2-9443.cert.pem")).unwrap(),
        "CERT-A"
    );

    let b = fs::read_to_string(dir.path().join("state/hysteria2-9444.yaml")).unwrap();
    assert!(b.contains("listen: \":9444\""), "{b}");
    assert!(b.contains("type: http"), "{b}");
    assert!(!b.contains("\"a\""), "{b}");
    assert!(!b.contains("\"b\""), "{b}");
    assert!(b.contains("127.0.0.1:10000"), "{b}");
    let b_map = fs::read_to_string(dir.path().join("state/hysteria2-9444.map.json")).unwrap();
    assert!(b_map.contains("\"b\":2"), "{b_map}");
    assert!(!b_map.contains("\"a\""), "{b_map}");
    assert_eq!(
        fs::read_to_string(dir.path().join("state/hysteria2-9444.cert.pem")).unwrap(),
        "CERT-B"
    );
}

#[test]
fn hysteria2_user_changes_update_auth_without_rewriting_the_config() {
    let dir = tempdir().unwrap();
    let mut projection = hysteria2_projection(dir.path(), crate::id::Id::from(7u128));
    let user = |subscription_id, username: &str, password: &str| crate::control::InboundUser {
        subscription_id,
        enabled: true,
        credentials: json!({ "username": username, "password": password }).to_string(),
    };
    let mut policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "hy2-test".into(),
            name: "hy2-test".into(),
            protocol: "hysteria2".into(),
            enabled: true,
            settings: json!({
                "port": 443,
                "cert_pem": "CERT",
                "key_pem": "KEY"
            })
            .to_string(),
            users: vec![user(1, "u1", "p1"), user(2, "u2", "p2")],
        }],
        outbounds: vec![crate::control::OutboundSpec {
            id: "direct".into(),
            name: "Direct".into(),
            protocol: "direct".into(),
            enabled: true,
            settings: "{}".into(),
        }],
        routes: vec![
            PolicyRoute {
                subscription_id: 1,
                fwmark: 1_000,
                inbound_id: Some("hy2-test".into()),
                outbound_id: "direct".into(),
                blackhole: false,
            },
            PolicyRoute {
                subscription_id: 2,
                fwmark: 2_000,
                inbound_id: Some("hy2-test".into()),
                outbound_id: "direct".into(),
                blackhole: false,
            },
        ],
        groups: vec![crate::control::ListenerGroup {
            inbound_id: "hy2-test".into(),
            outbound_id: "direct".into(),
            port: 443,
            address: String::new(),
            fwmark: 0,
        }],
    };
    projection.apply_policy(&policy).unwrap();
    let config_path = dir.path().join("state/hysteria2-443.yaml");
    let config = fs::read_to_string(&config_path).unwrap();
    assert!(config.contains("type: http"), "{config}");
    assert!(
        !config.contains("u1:p1") && !config.contains("u2:p2"),
        "{config}"
    );
    let token = projection.hysteria2_auth.token("hy2-test\u{0}direct");
    assert_eq!(
        projection.hysteria2_auth.authenticate(&token, "u1:p1"),
        Some("u1".into())
    );
    assert_eq!(
        projection.hysteria2_auth.authenticate(&token, "u2:p2"),
        Some("u2".into())
    );

    policy.inbounds[0]
        .users
        .retain(|user| user.subscription_id == 1);
    projection.apply_policy(&policy).unwrap();
    assert_eq!(config, fs::read_to_string(&config_path).unwrap());
    let map = fs::read_to_string(dir.path().join("state/hysteria2-443.map.json")).unwrap();
    assert!(map.contains("\"u1\":1"), "{map}");
    assert!(!map.contains("u2"), "{map}");
    assert_eq!(
        projection.hysteria2_auth.authenticate(&token, "u1:p1"),
        Some("u1".into())
    );
    assert_eq!(
        projection.hysteria2_auth.authenticate(&token, "u2:p2"),
        None
    );
}

#[test]
fn policy_hysteria2_without_groups_does_not_start_a_legacy_server() {
    let dir = tempdir().unwrap();
    let mut projection = hysteria2_projection(dir.path(), crate::id::Id::from(7u128));
    let set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "hy2-policy".into(),
            name: "hy2".into(),
            protocol: "hysteria2".into(),
            enabled: true,
            settings: json!({
                "port": 443,
                "cert_pem": "CERT",
                "key_pem": "KEY"
            })
            .to_string(),
            users: vec![protocol_user(
                1,
                json!({
                    "username": "u1",
                    "password": "p1"
                }),
            )],
        }],
    };
    projection
        .apply_policy(&blackhole_policy(set, &[1]))
        .unwrap();
    assert!(projection.hysteria2_groups.is_empty());
    let token = projection.hysteria2_auth.token("hy2-policy\u{0}");
    assert_eq!(
        projection.hysteria2_auth.authenticate(&token, "u1:p1"),
        None
    );
}

#[test]
fn disabled_hysteria2_inbound_stops_listeners() {
    let dir = tempdir().unwrap();
    let mut projection = hysteria2_projection(dir.path(), crate::id::Id::from(7u128));
    let inbound = InboundSpec {
        id: "hy2-disabled".into(),
        name: "hy2".into(),
        protocol: "hysteria2".into(),
        enabled: true,
        settings: json!({
            "port": 443,
            "cert_pem": "CERT",
            "key_pem": "KEY"
        })
        .to_string(),
        users: vec![crate::control::InboundUser {
            subscription_id: 1,
            enabled: true,
            credentials: json!({"username": "u1", "password": "p1"}).to_string(),
        }],
    };
    let mut policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![inbound],
        outbounds: vec![crate::control::OutboundSpec {
            id: "direct".into(),
            name: "Direct".into(),
            protocol: "direct".into(),
            enabled: true,
            settings: "{}".into(),
        }],
        routes: vec![PolicyRoute {
            subscription_id: 1,
            fwmark: 1_000,
            inbound_id: Some("hy2-disabled".into()),
            outbound_id: "direct".into(),
            blackhole: false,
        }],
        groups: vec![crate::control::ListenerGroup {
            inbound_id: "hy2-disabled".into(),
            outbound_id: "direct".into(),
            port: 443,
            address: String::new(),
            fwmark: 0,
        }],
    };
    projection.apply_policy(&policy).unwrap();
    assert!(dir.path().join("state/hysteria2-443.yaml").exists());
    policy.inbounds[0].enabled = false;
    projection.apply_policy(&policy).unwrap();
    assert!(!dir.path().join("state/hysteria2-443.yaml").exists());
    assert!(projection.hysteria2_groups.is_empty());
}

#[test]
fn hysteria2_non_direct_group_fails_closed() {
    let dir = tempdir().unwrap();
    let mut projection = hysteria2_projection(dir.path(), crate::id::Id::from(7u128));
    let policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01HY2000000000000000000000".into(),
            name: "hy2".into(),
            protocol: "hysteria2".into(),
            enabled: true,
            settings: json!({
                "port": 443,
                "cert_pem": "CERT",
                "key_pem": "KEY"
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "u1",
                    "password": "p1"
                })
                .to_string(),
            }],
        }],
        outbounds: vec![crate::control::OutboundSpec {
            id: "wg-exit".into(),
            name: "WG exit".into(),
            protocol: "wireguard".into(),
            enabled: true,
            settings: json!({
                "device": "wg0",
                "private_key": "uuKBsUS35DUq8UjvUr3wfI95WuMUOiOw1JojLMG94+I=",
                "address": "10.99.0.1/24",
                "peers": [{
                    "public_key": "jyQ/ZmS3QfKwCNHdEa6HZzzqZmtX0Io52qkfsGF7fEU=",
                    "endpoint": "198.51.100.1:51820",
                    "allowed_ips": "0.0.0.0/0"
                }]
            })
            .to_string(),
        }],
        routes: vec![PolicyRoute {
            subscription_id: 1,
            fwmark: 1_000,
            inbound_id: None,
            outbound_id: "wg-exit".into(),
            blackhole: false,
        }],
        groups: vec![crate::control::ListenerGroup {
            inbound_id: "01HY2000000000000000000000".into(),
            outbound_id: "wg-exit".into(),
            port: 443,
            address: String::new(),
            fwmark: 0,
        }],
    };
    projection.apply_policy(&policy).unwrap();
    assert!(
        !dir.path().join("state/hysteria2-443.yaml").exists(),
        "non-direct Hysteria 2 group must not render"
    );
    assert!(projection.hysteria2_groups.is_empty());
}
