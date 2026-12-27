use super::*;

#[test]
fn renders_mtu_and_post_up() {
    let inbound = InboundSpec {
        id: "01INBOUND000000000000000000".into(),
        name: "lab".into(),
        protocol: "amneziawg".into(),
        enabled: true,
        settings: json!({
            "interface": {
                "private_key": "uuKBsUS35DUq8UjvUr3wfI95WuMUOiOw1JojLMG94+I=",
                "address": "10.66.0.1/24",
                "mtu": 1280,
                "post_up": "nft insert rule ip filter FORWARD iifname \"amneziawg\" accept"
            }
        })
        .to_string(),
        users: vec![],
    };
    let rendered = render_wireguard_config("node", &inbound, true).unwrap();
    assert!(rendered.contains("MTU = 1280"));
    assert!(rendered.contains("PostUp = nft insert rule ip filter FORWARD"));
}

#[test]
fn control_only_nodes_do_not_create_a_projection() {
    let dir = tempdir().unwrap();
    let projection = Projection::with_paths(
        crate::id::new(),
        vec![DataPlaneKind::None],
        test_paths(dir.path()),
        test_commands(),
        false,
    )
    .unwrap();
    assert!(projection.is_none());
}

#[test]
fn inbound_set_writes_state_and_wireguard_config() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), crate::id::Id::from(7u128));
    projection.apply_inbounds(&inbound_set(9)).unwrap();

    let state = read_last_good(&dir.path().join("state/desired-state.json"))
        .unwrap()
        .unwrap();
    assert_eq!(state.inbound_generation, 9);
    assert_eq!(state.inbounds.len(), 1);
    assert_eq!(state.inbounds[0].users.len(), 2);

    let config = fs::read_to_string(dir.path().join("state/wireguard.conf")).unwrap();
    assert!(config.contains("PrivateKey = uuKBsUS35DUq8UjvUr3wfI95WuMUOiOw1JojLMG94+I="));
    assert!(config.contains("PublicKey = jyQ/ZmS3QfKwCNHdEa6HZzzqZmtX0Io52qkfsGF7fEU="));
    assert!(!config.contains("PublicKey = aJITDNOz/rUQk9WC7pe81dygt8U7YKFe04irSWpCA4s="));
}

#[test]
fn failed_apply_does_not_advance_last_good_or_generation() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), crate::id::Id::from(7u128));
    projection.apply_inbounds(&inbound_set(1)).unwrap();
    let generation = projection.generation();
    assert_eq!(
        projection.last_good().map(|state| state.inbound_generation),
        Some(1)
    );

    let mut broken = inbound_set(2);
    broken.inbounds[0].settings =
        json!({ "interface": { "private_key": "", "address": "" } }).to_string();
    assert!(projection.apply_inbounds(&broken).is_err());
    assert_eq!(projection.generation(), generation);
    assert_eq!(
        projection.last_good().map(|state| state.inbound_generation),
        Some(1)
    );
    let persisted = read_last_good(&dir.path().join("state/desired-state.json"))
        .unwrap()
        .unwrap();
    assert_eq!(persisted.inbound_generation, 1);

    // A later successful apply advances normally.
    projection.apply_inbounds(&inbound_set(3)).unwrap();
    assert_eq!(projection.generation(), generation + 1);
    assert_eq!(
        projection.last_good().map(|state| state.inbound_generation),
        Some(3)
    );
}

#[test]
fn disabled_inbound_keeps_the_interface_and_removes_peers() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), crate::id::Id::from(7u128));
    let mut set = inbound_set(1);
    set.inbounds[0].enabled = false;
    projection.apply_inbounds(&set).unwrap();
    let config = fs::read_to_string(dir.path().join("state/wireguard.conf")).unwrap();
    assert!(config.contains("[Interface]"));
    assert!(!config.contains("[Peer]"));
    let state = read_last_good(&dir.path().join("state/desired-state.json"))
        .unwrap()
        .unwrap();
    assert!(state.inbounds_received);
}

#[test]
fn removing_the_wireguard_inbound_removes_the_config() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), crate::id::Id::from(7u128));
    projection.apply_inbounds(&inbound_set(1)).unwrap();
    assert!(dir.path().join("state/wireguard.conf").exists());

    let mut set = inbound_set(2);
    set.inbounds.clear();
    projection.apply_inbounds(&set).unwrap();
    assert!(!dir.path().join("state/wireguard.conf").exists());
}

#[test]
fn wireguard_groups_render_one_interface_per_outbound() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), crate::id::Id::from(7u128));
    let mut policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "inbound-wg".into(),
            name: "wg".into(),
            protocol: "wireguard".into(),
            enabled: true,
            settings: json!({
                "interface": {
                    "private_key": "uuKBsUS35DUq8UjvUr3wfI95WuMUOiOw1JojLMG94+I=",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            })
            .to_string(),
            users: vec![
                crate::control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "public_key": "jyQ/ZmS3QfKwCNHdEa6HZzzqZmtX0Io52qkfsGF7fEU=",
                        "allowed_ips": "10.66.0.2/32"
                    })
                    .to_string(),
                },
                crate::control::InboundUser {
                    subscription_id: 2,
                    enabled: true,
                    credentials: json!({
                        "public_key": "aJITDNOz/rUQk9WC7pe81dygt8U7YKFe04irSWpCA4s=",
                        "allowed_ips": "10.66.0.3/32"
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
                inbound_id: "inbound-wg".into(),
                outbound_id: "eu".into(),
                port: 51820,
                address: "10.66.0.1/24".into(),

                fwmark: 0,
            },
            crate::control::ListenerGroup {
                inbound_id: "inbound-wg".into(),
                outbound_id: "us".into(),
                port: 51821,
                address: "10.66.1.1/24".into(),

                fwmark: 0,
            },
        ],
    };
    projection.apply_policy(&policy).unwrap();

    let eu = fs::read_to_string(dir.path().join("state/sheedwg51820.conf")).unwrap();
    assert!(eu.contains("Address = 10.66.0.1/24"), "{eu}");
    assert!(eu.contains("ListenPort = 51820"), "{eu}");
    assert!(
        eu.contains("PublicKey = jyQ/ZmS3QfKwCNHdEa6HZzzqZmtX0Io52qkfsGF7fEU="),
        "{eu}"
    );
    assert!(
        !eu.contains("aJITDNOz/rUQk9WC7pe81dygt8U7YKFe04irSWpCA4s="),
        "{eu}"
    );
    assert!(eu.contains("AllowedIPs = 10.66.0.2/32"), "{eu}");

    let us = fs::read_to_string(dir.path().join("state/sheedwg51821.conf")).unwrap();
    assert!(us.contains("Address = 10.66.1.1/24"), "{us}");
    assert!(us.contains("ListenPort = 51821"), "{us}");
    assert!(
        us.contains("PublicKey = aJITDNOz/rUQk9WC7pe81dygt8U7YKFe04irSWpCA4s="),
        "{us}"
    );
    assert!(
        !us.contains("jyQ/ZmS3QfKwCNHdEa6HZzzqZmtX0Io52qkfsGF7fEU="),
        "{us}"
    );
    assert!(us.contains("AllowedIPs = 10.66.1.3/32"), "{us}");
    assert_eq!(projection.wireguard_groups.len(), 2);

    // Once no route uses the groups, the old group interfaces and files must
    // be retired instead of staying live alongside the fallback listener.
    policy
        .routes
        .iter_mut()
        .for_each(|route| route.blackhole = true);
    policy.groups.clear();
    projection.apply_policy(&policy).unwrap();
    assert!(projection.wireguard_groups.is_empty());
    assert!(!dir.path().join("state/sheedwg51820.conf").exists());
    assert!(!dir.path().join("state/sheedwg51821.conf").exists());
    let fallback = fs::read_to_string(dir.path().join("state/wireguard.conf")).unwrap();
    assert!(!fallback.contains("[Peer]"), "{fallback}");
}

#[test]
fn generation_and_last_good_survive_restart() {
    let dir = tempdir().unwrap();
    let node_id = crate::id::Id::from(7u128);
    let mut projection = projection_with_id(dir.path(), node_id);
    projection.apply_inbounds(&inbound_set(4)).unwrap();
    let generation = projection.generation();
    assert!(generation > 0);

    let restarted = projection_with_id(dir.path(), node_id);
    assert_eq!(restarted.generation(), generation);
    assert_eq!(
        restarted.last_good().map(|state| state.inbound_generation),
        Some(4)
    );
}

#[test]
fn amneziawg_inbound_writes_awg_parameters() {
    let dir = tempdir().unwrap();
    let mut projection = amneziawg_projection(dir.path(), crate::id::Id::from(7u128));
    let set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01AWG000000000000000000000".into(),
            name: "awg-main".into(),
            protocol: "amneziawg".into(),
            enabled: true,
            settings: json!({
                "interface": {
                    "private_key": "BE1t2oHdrTJIcsGqVabkK6KqYK9XC5ySIs+4Jld9IEU=",
                    "address": "10.77.0.1/24",
                    "listen_port": 51820,
                    "Jc": 4,
                    "Jmin": 50,
                    "Jmax": 1000,
                    "S1": 30,
                    "S2": 40,
                    "H1": 123456
                }
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "public_key": "un9+vyQtO6snnX1H/wiWdTS49NSgepbXAKtXcET2oZM=",
                    "allowed_ips": "10.77.0.2/32"
                })
                .to_string(),
            }],
        }],
    };
    projection.apply_inbounds(&set).unwrap();
    let config = fs::read_to_string(dir.path().join("state/amneziawg.conf")).unwrap();
    assert!(config.contains("PrivateKey = BE1t2oHdrTJIcsGqVabkK6KqYK9XC5ySIs+4Jld9IEU="));
    assert!(config.contains("Jc = 4"));
    assert!(config.contains("Jmin = 50"));
    assert!(config.contains("Jmax = 1000"));
    assert!(config.contains("S1 = 30"));
    assert!(config.contains("S2 = 40"));
    assert!(config.contains("H1 = 123456"));
    assert!(config.contains("PublicKey = un9+vyQtO6snnX1H/wiWdTS49NSgepbXAKtXcET2oZM="));
}

#[test]
fn outbound_wireguard_tunnels_are_rendered_from_policy() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), crate::id::Id::from(7u128));
    let policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![],
        outbounds: vec![
            crate::control::OutboundSpec {
                id: "wg-out".into(),
                name: "WireGuard out".into(),
                protocol: "wireguard".into(),
                enabled: true,
                settings: json!({
                    "device": "sheedwg0",
                    "private_key": "cV3ISTw2V5pbEWmVEA9jXjVy/fhwPnCO8aCNlDs2d04=",
                    "address": "10.30.0.2/32",
                    "peers": [{
                        "public_key": "6aiKIUZzUMkebMVh01v5vLwv2FJE26jowfoVziFNk7E=",
                        "endpoint": "vpn.example.com:51820",
                        "allowed_ips": "0.0.0.0/0",
                        "persistent_keepalive": 25
                    }]
                })
                .to_string(),
            },
            crate::control::OutboundSpec {
                id: "direct".into(),
                name: "Direct".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            },
        ],
        routes: vec![],

        groups: Vec::new(),
    };
    projection.apply_policy(&policy).unwrap();
    let config = fs::read_to_string(dir.path().join("state/outbounds/sheedwg0.conf")).unwrap();
    assert!(config.contains("PrivateKey = cV3ISTw2V5pbEWmVEA9jXjVy/fhwPnCO8aCNlDs2d04="));
    assert!(config.contains("Address = 10.30.0.2/32"));
    assert!(config.contains("PublicKey = 6aiKIUZzUMkebMVh01v5vLwv2FJE26jowfoVziFNk7E="));
    assert!(config.contains("Endpoint = vpn.example.com:51820"));
    assert!(config.contains("AllowedIPs = 0.0.0.0/0"));
}

#[test]
fn outbound_amneziawg_tunnels_include_obfuscation_fields() {
    let settings = OutboundTunnelSettings {
        device: "awg0".into(),
        private_key: "cV3ISTw2V5pbEWmVEA9jXjVy/fhwPnCO8aCNlDs2d04=".into(),
        address: "10.30.0.2/32".into(),
        jc: Some(json!(4)),
        h1: Some(json!(1234)),
        peers: vec![OutboundTunnelPeer {
            public_key: "L/wdBjh++Lt6NDErbGw/aRVQaEUIw85+44iTdaGNb6A=".into(),
            endpoint: "vpn.example.com:51820".into(),
            allowed_ips: "0.0.0.0/0".into(),
            ..OutboundTunnelPeer::default()
        }],
        ..OutboundTunnelSettings::default()
    };
    let config = render_outbound_tunnel_config("awg-out", &settings, true).unwrap();
    assert!(config.contains("Jc = 4"));
    assert!(config.contains("H1 = 1234"));
}

#[test]
fn failing_amneziawg_refresh_does_not_block_openvpn() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_kinds(
        dir.path(),
        crate::id::Id::from(7u128),
        vec![DataPlaneKind::Amneziawg, DataPlaneKind::Openvpn],
    );
    let mut set = openvpn_set();
    set.inbounds.push(InboundSpec {
        id: "01AWG00000000000000000000".into(),
        name: "awg-broken".into(),
        protocol: "amneziawg".into(),
        enabled: true,
        settings: json!({ "interface": {} }).to_string(),
        users: Vec::new(),
    });
    let error = projection
        .apply_policy(&test_policy(set, &[1, 2]))
        .unwrap_err();
    assert!(error.to_string().contains("amneziawg"), "{error:#}");
    let alice = fs::read_to_string(dir.path().join("state/openvpn-ccd/alice")).unwrap();
    assert_eq!(alice, "ifconfig-push 10.8.0.2 255.255.255.0\n");
}

#[test]
fn wireguard_planner_is_side_effect_free() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), crate::id::Id::from(7u128));
    projection.inbounds = Some(inbound_set(4));
    let plan = super::wireguard::plan_wireguard(&projection).unwrap();
    assert!(matches!(
        plan,
        super::wireguard::WireGuardPlan::Listener(super::wireguard::PlannedWireGuard { .. })
    ));
    assert!(!dir.path().join("state/wireguard.conf").exists());
    assert!(!dir.path().join("state/desired-state.json").exists());
}

#[test]
fn policy_amneziawg_omits_users_without_an_open_route() {
    let dir = tempdir().unwrap();
    let mut projection = amneziawg_projection(dir.path(), crate::id::Id::from(7u128));
    let set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01AWG000000000000000000001".into(),
            name: "awg".into(),
            protocol: "amneziawg".into(),
            enabled: true,
            settings: json!({
                "interface": {
                    "private_key": "BE1t2oHdrTJIcsGqVabkK6KqYK9XC5ySIs+4Jld9IEU=",
                    "address": "10.77.0.1/24"
                }
            })
            .to_string(),
            users: vec![
                protocol_user(
                    1,
                    json!({
                        "public_key": "6ALBWv5s02bvOa+1GEivjWFG1pdAkKHrOSvLYxXPs/g=",
                        "allowed_ips": "10.77.0.2/32"
                    }),
                ),
                protocol_user(
                    2,
                    json!({
                        "public_key": "lRJNztkRq8JXm7JQq9eQFyM/ZcL/qG0HdpbUIuS1Lec=",
                        "allowed_ips": "10.77.0.3/32"
                    }),
                ),
            ],
        }],
    };
    projection.apply_policy(&test_policy(set, &[1])).unwrap();
    let config = fs::read_to_string(dir.path().join("state/amneziawg.conf")).unwrap();
    assert!(
        config.contains("6ALBWv5s02bvOa+1GEivjWFG1pdAkKHrOSvLYxXPs/g="),
        "{config}"
    );
    assert!(
        !config.contains("lRJNztkRq8JXm7JQq9eQFyM/ZcL/qG0HdpbUIuS1Lec="),
        "{config}"
    );
}
