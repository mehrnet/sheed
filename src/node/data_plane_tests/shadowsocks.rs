use super::*;

#[test]
fn shadowsocks_inbound_writes_config_and_user_store() {
    let dir = tempdir().unwrap();
    let mut projection = shadowsocks_projection(dir.path(), crate::id::Id::from(7u128));
    let set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01SS0000000000000000000000".into(),
            name: "ss-main".into(),
            protocol: "shadowsocks".into(),
            enabled: true,
            settings: json!({
                "method": "2022-blake3-aes-128-gcm",
                "port": 8388,
                "listen": "0.0.0.0",
                "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
                "mtu": 1400
            })
            .to_string(),
            users: vec![
                crate::control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                    })
                    .to_string(),
                },
                crate::control::InboundUser {
                    subscription_id: 2,
                    enabled: false,
                    credentials: json!({
                        "username": "bob",
                        "u_psk": "hWXLOSW/r/LtNKynrA3S8Q=="
                    })
                    .to_string(),
                },
            ],
        }],
    };
    projection.apply_inbounds(&set).unwrap();

    let config: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(dir.path().join("state/shadowsocks.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(config["servers"][0]["name"], "01SS0000000000000000000000");
    assert_eq!(config["servers"][0]["protocol"], "2022-blake3-aes-128-gcm");
    assert_eq!(config["servers"][0]["mtu"], 1400);
    assert_eq!(config["servers"][0]["psk"], "qQln3GlVCZi5iJUObJVNCw==");
    assert_eq!(
        config["servers"][0]["tcpListeners"][0]["address"],
        "0.0.0.0:8388"
    );
    assert_eq!(
        config["servers"][0]["udpListeners"][0]["address"],
        "0.0.0.0:8388"
    );
    assert_eq!(config["api"]["enabled"], true);
    assert_eq!(config["api"]["secretPath"], "local-secret");

    let store: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(
            dir.path()
                .join("state/shadowsocks-users/01SS0000000000000000000000.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(store["alice"], "oE/s2z9Q8EWORAB8B3UCxw==");
    assert!(store.get("bob").is_none());

    let map: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(
            dir.path()
                .join("state/shadowsocks-users/01SS0000000000000000000000.map.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(map["alice"], 1);
    assert!(map.get("bob").is_none());
}

#[test]
fn removing_the_shadowsocks_inbound_removes_the_config() {
    let dir = tempdir().unwrap();
    let mut projection = shadowsocks_projection(dir.path(), crate::id::Id::from(7u128));
    let set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01SS0000000000000000000000".into(),
            name: "ss-main".into(),
            protocol: "shadowsocks".into(),
            enabled: true,
            settings: json!({
                "method": "2022-blake3-aes-128-gcm",
                "port": 8388,
                "server_psk": "qQln3GlVCZi5iJUObJVNCw=="
            })
            .to_string(),
            users: vec![],
        }],
    };
    projection.apply_inbounds(&set).unwrap();
    assert!(dir.path().join("state/shadowsocks.json").exists());

    let mut empty = set.clone();
    empty.generation = 2;
    empty.inbounds.clear();
    projection.apply_inbounds(&empty).unwrap();
    assert!(!dir.path().join("state/shadowsocks.json").exists());
}

#[test]
fn shadowsocks_groups_render_one_process_per_outbound() {
    let dir = tempdir().unwrap();
    let mut projection = shadowsocks_projection(dir.path(), crate::id::Id::from(7u128));
    let policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01SS0000000000000000000000".into(),
            name: "ss".into(),
            protocol: "shadowsocks".into(),
            enabled: true,
            settings: json!({
                "method": "2022-blake3-aes-128-gcm",
                "port": 8388,
                "server_psk": "qQln3GlVCZi5iJUObJVNCw=="
            })
            .to_string(),
            users: vec![
                crate::control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                    })
                    .to_string(),
                },
                crate::control::InboundUser {
                    subscription_id: 2,
                    enabled: true,
                    credentials: json!({
                        "username": "bob",
                        "u_psk": "hWXLOSW/r/LtNKynrA3S8Q=="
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
                inbound_id: "01SS0000000000000000000000".into(),
                outbound_id: "eu".into(),
                port: 8388,
                address: String::new(),
                fwmark: 10_000_000 + 8388,
            },
            crate::control::ListenerGroup {
                inbound_id: "01SS0000000000000000000000".into(),
                outbound_id: "us".into(),
                port: 8389,
                address: String::new(),
                fwmark: 10_000_000 + 8389,
            },
        ],
    };
    projection.apply_policy(&policy).unwrap();

    let eu: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(dir.path().join("state/shadowsocks-8388.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(eu["servers"][0]["tcpListeners"][0]["address"], ":8388");
    assert_eq!(eu["clients"][0]["dialerFwmark"], 10_000_000 + 8388);
    assert_eq!(eu["clients"][0]["enableTCP"], true);
    assert_eq!(eu["clients"][0]["enableUDP"], true);
    assert_eq!(eu["clients"][0]["mtu"], 1500);
    assert_eq!(eu["api"]["listeners"][0]["address"], "127.0.0.1:6100");
    let store: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(
            dir.path()
                .join("state/shadowsocks-users/01SS0000000000000000000000-8388.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(store["alice"], "oE/s2z9Q8EWORAB8B3UCxw==");
    assert!(store.get("bob").is_none());
    let map: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(
            dir.path()
                .join("state/shadowsocks-users/01SS0000000000000000000000-8388.map.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(map["alice"], 1);

    let us: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(dir.path().join("state/shadowsocks-8389.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(us["servers"][0]["tcpListeners"][0]["address"], ":8389");
    assert_eq!(us["clients"][0]["dialerFwmark"], 10_000_000 + 8389);
    assert_eq!(us["clients"][0]["enableTCP"], true);
    assert_eq!(us["clients"][0]["enableUDP"], true);
    assert_eq!(us["clients"][0]["mtu"], 1500);
    assert_eq!(us["api"]["listeners"][0]["address"], "127.0.0.1:6101");
    let store: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(
            dir.path()
                .join("state/shadowsocks-users/01SS0000000000000000000000-8389.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(store["bob"], "hWXLOSW/r/LtNKynrA3S8Q==");
    assert!(store.get("alice").is_none());
}

#[test]
fn shadowsocks_websocket_groups_render_a_loopback_listener() {
    let dir = tempdir().unwrap();
    let mut projection = shadowsocks_projection(dir.path(), crate::id::Id::from(7u128));
    let policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01SSWS00000000000000000000".into(),
            name: "ss-ws".into(),
            protocol: "shadowsocks".into(),
            enabled: true,
            settings: json!({
                "method": "2022-blake3-aes-128-gcm",
                "port": 8088,
                "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
                "transport": "websocket",
                "ws": {
                    "host": "test.m2x.ir",
                    "path": "/api/v1/stream",
                    "upstream_port": 18088,
                    "client_port": 443,
                    "tls": true
                }
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                })
                .to_string(),
            }],
        }],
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
            inbound_id: None,
            outbound_id: "direct".into(),
            blackhole: false,
        }],
        groups: vec![crate::control::ListenerGroup {
            inbound_id: "01SSWS00000000000000000000".into(),
            outbound_id: "direct".into(),
            port: 8088,
            address: String::new(),
            fwmark: 10_000_000 + 8088,
        }],
    };
    projection.apply_policy(&policy).unwrap();

    let config_path = dir.path().join("state/shadowsocks-ws-8088.json");
    let config: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
    assert_eq!(
        config["servers"][0]["tcpListeners"][0]["address"],
        "127.0.0.1:18088"
    );
    assert_eq!(config["clients"][0]["dialerFwmark"], 10_000_000 + 8088);
    assert_eq!(config["api"]["listeners"][0]["address"], "127.0.0.1:6100");
    let entry = projection
        .shadowsocks_ws_groups
        .get("01SSWS00000000000000000000\u{0}direct\u{0}8088")
        .unwrap();
    assert_eq!(entry.public_port, 8088);
    assert_eq!(entry.upstream_port, 18088);

    let mut empty = policy.clone();
    empty.generation = 2;
    empty.inbounds.clear();
    empty.groups.clear();
    projection.apply_policy(&empty).unwrap();
    assert!(!config_path.exists());
}

#[test]
fn shadowsocks_rejects_missing_user_credentials() {
    let dir = tempdir().unwrap();
    let set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01SS0000000000000000000000".into(),
            name: "ss-main".into(),
            protocol: "shadowsocks".into(),
            enabled: true,
            settings: json!({
                "method": "2022-blake3-aes-128-gcm",
                "port": 8388,
                "server_psk": "qQln3GlVCZi5iJUObJVNCw=="
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({ "username": "alice" }).to_string(),
            }],
        }],
    };
    let error = render_shadowsocks(
        &set,
        &dir.path().join("state/shadowsocks-users"),
        "127.0.0.1:6100",
        "",
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("u_psk"), "{error:#}");
}

#[test]
fn policy_shadowsocks_without_groups_does_not_start_a_legacy_server() {
    let dir = tempdir().unwrap();
    let mut projection = shadowsocks_projection(dir.path(), crate::id::Id::from(7u128));
    let set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01SS0000000000000000000001".into(),
            name: "ss".into(),
            protocol: "shadowsocks".into(),
            enabled: true,
            settings: json!({
                "method": "2022-blake3-aes-128-gcm",
                "port": 8388,
                "server_psk": "qQln3GlVCZi5iJUObJVNCw=="
            })
            .to_string(),
            users: vec![protocol_user(
                1,
                json!({
                    "username": "alice",
                    "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                }),
            )],
        }],
    };
    projection
        .apply_policy(&blackhole_policy(set, &[1]))
        .unwrap();
    assert!(!dir.path().join("state/shadowsocks.json").exists());
    assert!(projection.shadowsocks_process.is_none());
}

#[test]
fn shadowsocks_aux_ports_skip_public_and_reserved_ports() {
    let dir = tempdir().unwrap();
    let mut projection = shadowsocks_projection(dir.path(), crate::id::Id::from(7u128));
    projection.shadowsocks_api = "127.0.0.1:6100".into();
    projection.hysteria2_stats = "127.0.0.1:6100".into();
    let policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01SSWS00000000000000000000".into(),
            name: "ss-ws".into(),
            protocol: "shadowsocks".into(),
            enabled: true,
            settings: json!({
                "method": "2022-blake3-aes-128-gcm",
                "port": 8388,
                "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
                "transport": "websocket",
                "ws": {
                    "host": "test.m2x.ir",
                    "path": "/api/v1/stream",
                    "client_port": 443,
                    "tls": true
                }
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                })
                .to_string(),
            }],
        }],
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
            inbound_id: None,
            outbound_id: "direct".into(),
            blackhole: false,
        }],
        groups: vec![crate::control::ListenerGroup {
            inbound_id: "01SSWS00000000000000000000".into(),
            outbound_id: "direct".into(),
            port: 6100,
            address: String::new(),
            fwmark: 10_000_000 + 6100,
        }],
    };
    projection.apply_policy(&policy).unwrap();
    let config: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(dir.path().join("state/shadowsocks-ws-6100.json")).unwrap(),
    )
    .unwrap();
    // Port 6100 is both a public listener and inside the reserved
    // Hysteria 2 stats range (6100..=6355), so the allocator moves past it.
    assert_eq!(config["api"]["listeners"][0]["address"], "127.0.0.1:6356");
    assert_eq!(
        config["servers"][0]["tcpListeners"][0]["address"],
        "127.0.0.1:16100"
    );
}

#[test]
fn shadowsocks_ws_explicit_upstream_collision_is_rejected() {
    let dir = tempdir().unwrap();
    let mut projection = shadowsocks_projection(dir.path(), crate::id::Id::from(7u128));
    let ws_inbound = |id: &str, upstream: Option<u16>| {
        let mut ws = json!({
            "host": "test.m2x.ir",
            "path": "/api/v1/stream",
            "client_port": 443,
            "tls": true
        });
        if let Some(port) = upstream {
            ws["upstream_port"] = json!(port);
        }
        InboundSpec {
            id: id.into(),
            name: id.into(),
            protocol: "shadowsocks".into(),
            enabled: true,
            settings: json!({
                "method": "2022-blake3-aes-128-gcm",
                "port": 8088,
                "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
                "transport": "websocket",
                "ws": ws
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                })
                .to_string(),
            }],
        }
    };
    let policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![
            ws_inbound("01SSWS00000000000000000001", Some(8090)),
            ws_inbound("01SSWS00000000000000000002", None),
        ],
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
            inbound_id: None,
            outbound_id: "direct".into(),
            blackhole: false,
        }],
        groups: vec![
            crate::control::ListenerGroup {
                inbound_id: "01SSWS00000000000000000001".into(),
                outbound_id: "direct".into(),
                port: 8088,
                address: String::new(),
                fwmark: 10_000_000 + 8088,
            },
            crate::control::ListenerGroup {
                inbound_id: "01SSWS00000000000000000002".into(),
                outbound_id: "direct".into(),
                port: 8090,
                address: String::new(),
                fwmark: 10_000_000 + 8090,
            },
        ],
    };
    let error = projection.apply_policy(&policy).unwrap_err();
    assert!(format!("{error:#}").contains("collides"), "{error:#}");
}
