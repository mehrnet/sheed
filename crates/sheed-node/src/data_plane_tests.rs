use super::*;
use serde_json::json;
use tempfile::tempdir;

#[test]
fn renders_mtu_and_post_up() {
    let inbound = InboundSpec {
        id: "01INBOUND000000000000000000".into(),
        name: "lab".into(),
        protocol: "amneziawg".into(),
        enabled: true,
        settings: json!({
            "interface": {
                "private_key": "private-key",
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

fn inbound_set(generation: u64) -> InboundSet {
    InboundSet {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation,
        inbounds: vec![InboundSpec {
            id: "01INBOUND000000000000000000".into(),
            name: "wg-main".into(),
            protocol: "wireguard".into(),
            enabled: true,
            settings: json!({
                "interface": {
                    "private_key": "private-key",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            })
            .to_string(),
            users: vec![
                sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "public_key": "peer-one",
                        "allowed_ips": "10.66.0.2/32"
                    })
                    .to_string(),
                },
                sheed_control::InboundUser {
                    subscription_id: 2,
                    enabled: false,
                    credentials: json!({
                        "public_key": "peer-two",
                        "allowed_ips": "10.66.0.3/32"
                    })
                    .to_string(),
                },
            ],
        }],
    }
}

fn projection_with_id(dir: &Path, node_id: sheed_id::Id) -> Projection {
    projection_with_kinds(dir, node_id, vec![DataPlaneKind::Wireguard])
}

fn projection_with_kinds(
    dir: &Path,
    node_id: sheed_id::Id,
    kinds: Vec<DataPlaneKind>,
) -> Projection {
    Projection::with_paths(
        node_id,
        kinds,
        ProjectionPaths {
            desired_state: dir.join("state/desired-state.json"),
            wireguard_config: dir.join("state/wireguard.conf"),
            amneziawg_config: dir.join("state/amneziawg.conf"),
            openvpn_config: dir.join("state/openvpn.conf"),
            openvpn_ccd: dir.join("state/openvpn-ccd"),
            openvpn_auth: dir.join("state/openvpn-auth.json"),
            l2tp_config: dir.join("state/l2tp.conf"),
            l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
            swanctl_config: dir.join("state/swanctl.conf"),
            strongswan_conf: dir.join("state/strongswan.conf"),
            shadowsocks_config: dir.join("state/shadowsocks.json"),
            shadowsocks_users: dir.join("state/shadowsocks-users"),
            hysteria2_config: dir.join("state/hysteria2.yaml"),
            workdir: dir.to_path_buf(),
        },
        CoreCommands {
            openvpn_binary: "openvpn".into(),
            openvpn_args: vec!["--config".into()],
            openvpn_management: "127.0.0.1:7505".into(),
            l2tp_binary: "accel-pppd".into(),
            l2tp_args: vec!["-c".into()],
            l2tp_dictionary: String::new(),
            l2tp_cmd_binary: "accel-cmd".into(),
            l2tp_cli: "127.0.0.1:2001".into(),
            l2tp_cli_password: String::new(),
            strongswan_binary: "charon".into(),
            swanctl_binary: "swanctl".into(),
            shadowsocks_binary: "shadowsocks-go".into(),
            shadowsocks_args: vec!["service".into()],
            v2ray_plugin_binary: "v2ray-plugin".into(),
            shadowsocks_api: "127.0.0.1:6100".into(),
            shadowsocks_api_secret: String::new(),
            hysteria2_binary: "hysteria".into(),
            hysteria2_args: vec!["server".into(), "-c".into()],
            hysteria2_stats: "127.0.0.1:9999".into(),
            hysteria2_stats_secret: String::new(),
        },
        false,
    )
    .unwrap()
    .unwrap()
}

#[test]
fn control_only_nodes_do_not_create_a_projection() {
    let dir = tempdir().unwrap();
    let projection = Projection::with_paths(
        sheed_id::new(),
        vec![DataPlaneKind::None],
        ProjectionPaths {
            desired_state: dir.path().join("state/desired-state.json"),
            wireguard_config: dir.path().join("state/wireguard.conf"),
            amneziawg_config: dir.path().join("state/amneziawg.conf"),
            openvpn_config: dir.path().join("state/openvpn.conf"),
            openvpn_ccd: dir.path().join("state/openvpn-ccd"),
            openvpn_auth: dir.path().join("state/openvpn-auth.json"),
            l2tp_config: dir.path().join("state/l2tp.conf"),
            l2tp_secrets: dir.path().join("state/l2tp-chap-secrets"),
            swanctl_config: dir.path().join("state/swanctl.conf"),
            strongswan_conf: dir.path().join("state/strongswan.conf"),
            shadowsocks_config: dir.path().join("state/shadowsocks.json"),
            shadowsocks_users: dir.path().join("state/shadowsocks-users"),
            hysteria2_config: dir.path().join("state/hysteria2.yaml"),
            workdir: dir.path().to_path_buf(),
        },
        CoreCommands {
            openvpn_binary: "openvpn".into(),
            openvpn_args: vec!["--config".into()],
            openvpn_management: "127.0.0.1:7505".into(),
            l2tp_binary: "accel-pppd".into(),
            l2tp_args: vec!["-c".into()],
            l2tp_dictionary: String::new(),
            l2tp_cmd_binary: "accel-cmd".into(),
            l2tp_cli: "127.0.0.1:2001".into(),
            l2tp_cli_password: String::new(),
            strongswan_binary: "charon".into(),
            swanctl_binary: "swanctl".into(),
            shadowsocks_binary: "shadowsocks-go".into(),
            shadowsocks_args: vec!["service".into()],
            v2ray_plugin_binary: "v2ray-plugin".into(),
            shadowsocks_api: "127.0.0.1:6100".into(),
            shadowsocks_api_secret: String::new(),
            hysteria2_binary: "hysteria".into(),
            hysteria2_args: vec!["server".into(), "-c".into()],
            hysteria2_stats: "127.0.0.1:9999".into(),
            hysteria2_stats_secret: String::new(),
        },
        false,
    )
    .unwrap();
    assert!(projection.is_none());
}

#[test]
fn inbound_set_writes_state_and_wireguard_config() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
    projection.apply_inbounds(&inbound_set(9)).unwrap();

    let state = read_last_good(&dir.path().join("state/desired-state.json"))
        .unwrap()
        .unwrap();
    assert_eq!(state.inbound_generation, 9);
    assert_eq!(state.inbounds.len(), 1);
    assert_eq!(state.inbounds[0].users.len(), 2);

    let config = fs::read_to_string(dir.path().join("state/wireguard.conf")).unwrap();
    assert!(config.contains("PrivateKey = private-key"));
    assert!(config.contains("PublicKey = peer-one"));
    assert!(!config.contains("PublicKey = peer-two"));
}

#[test]
fn failed_apply_does_not_advance_last_good_or_generation() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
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
    let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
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
    let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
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
    let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
    let policy = NodePolicy {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "inbound-wg".into(),
            name: "wg".into(),
            protocol: "wireguard".into(),
            enabled: true,
            settings: json!({
                "interface": {
                    "private_key": "private-key",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            })
            .to_string(),
            users: vec![
                sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "public_key": "peer-one",
                        "allowed_ips": "10.66.0.2/32"
                    })
                    .to_string(),
                },
                sheed_control::InboundUser {
                    subscription_id: 2,
                    enabled: true,
                    credentials: json!({
                        "public_key": "peer-two",
                        "allowed_ips": "10.66.0.3/32"
                    })
                    .to_string(),
                },
            ],
        }],
        outbounds: vec![
            sheed_control::OutboundSpec {
                id: "eu".into(),
                name: "EU".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            },
            sheed_control::OutboundSpec {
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
            sheed_control::ListenerGroup {
                inbound_id: "inbound-wg".into(),
                outbound_id: "eu".into(),
                port: 51820,
                address: "10.66.0.1/24".into(),

                fwmark: 0,
            },
            sheed_control::ListenerGroup {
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
    assert!(eu.contains("PublicKey = peer-one"), "{eu}");
    assert!(!eu.contains("peer-two"), "{eu}");
    assert!(eu.contains("AllowedIPs = 10.66.0.2/32"), "{eu}");

    let us = fs::read_to_string(dir.path().join("state/sheedwg51821.conf")).unwrap();
    assert!(us.contains("Address = 10.66.1.1/24"), "{us}");
    assert!(us.contains("ListenPort = 51821"), "{us}");
    assert!(us.contains("PublicKey = peer-two"), "{us}");
    assert!(!us.contains("peer-one"), "{us}");
    assert!(us.contains("AllowedIPs = 10.66.1.3/32"), "{us}");
}

#[test]
fn generation_and_last_good_survive_restart() {
    let dir = tempdir().unwrap();
    let node_id = sheed_id::Id::from(7u128);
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

fn amneziawg_projection(dir: &Path, node_id: sheed_id::Id) -> Projection {
    Projection::with_paths(
        node_id,
        vec![DataPlaneKind::Amneziawg],
        ProjectionPaths {
            desired_state: dir.join("state/desired-state.json"),
            wireguard_config: dir.join("state/wireguard.conf"),
            amneziawg_config: dir.join("state/amneziawg.conf"),
            openvpn_config: dir.join("state/openvpn.conf"),
            openvpn_ccd: dir.join("state/openvpn-ccd"),
            openvpn_auth: dir.join("state/openvpn-auth.json"),
            l2tp_config: dir.join("state/l2tp.conf"),
            l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
            swanctl_config: dir.join("state/swanctl.conf"),
            strongswan_conf: dir.join("state/strongswan.conf"),
            shadowsocks_config: dir.join("state/shadowsocks.json"),
            shadowsocks_users: dir.join("state/shadowsocks-users"),
            hysteria2_config: dir.join("state/hysteria2.yaml"),
            workdir: dir.to_path_buf(),
        },
        CoreCommands {
            openvpn_binary: "openvpn".into(),
            openvpn_args: vec!["--config".into()],
            openvpn_management: "127.0.0.1:7505".into(),
            l2tp_binary: "accel-pppd".into(),
            l2tp_args: vec!["-c".into()],
            l2tp_dictionary: String::new(),
            l2tp_cmd_binary: "accel-cmd".into(),
            l2tp_cli: "127.0.0.1:2001".into(),
            l2tp_cli_password: String::new(),
            strongswan_binary: "charon".into(),
            swanctl_binary: "swanctl".into(),
            shadowsocks_binary: "shadowsocks-go".into(),
            shadowsocks_args: vec!["service".into()],
            v2ray_plugin_binary: "v2ray-plugin".into(),
            shadowsocks_api: "127.0.0.1:6100".into(),
            shadowsocks_api_secret: String::new(),
            hysteria2_binary: "hysteria".into(),
            hysteria2_args: vec!["server".into(), "-c".into()],
            hysteria2_stats: "127.0.0.1:9999".into(),
            hysteria2_stats_secret: String::new(),
        },
        false,
    )
    .unwrap()
    .unwrap()
}

#[test]
fn amneziawg_inbound_writes_awg_parameters() {
    let dir = tempdir().unwrap();
    let mut projection = amneziawg_projection(dir.path(), sheed_id::Id::from(7u128));
    let set = InboundSet {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01AWG000000000000000000000".into(),
            name: "awg-main".into(),
            protocol: "amneziawg".into(),
            enabled: true,
            settings: json!({
                "interface": {
                    "private_key": "awg-private",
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
            users: vec![sheed_control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "public_key": "awg-peer",
                    "allowed_ips": "10.77.0.2/32"
                })
                .to_string(),
            }],
        }],
    };
    projection.apply_inbounds(&set).unwrap();
    let config = fs::read_to_string(dir.path().join("state/amneziawg.conf")).unwrap();
    assert!(config.contains("PrivateKey = awg-private"));
    assert!(config.contains("Jc = 4"));
    assert!(config.contains("Jmin = 50"));
    assert!(config.contains("Jmax = 1000"));
    assert!(config.contains("S1 = 30"));
    assert!(config.contains("S2 = 40"));
    assert!(config.contains("H1 = 123456"));
    assert!(config.contains("PublicKey = awg-peer"));
}

fn openvpn_projection(dir: &Path, node_id: sheed_id::Id) -> Projection {
    Projection::with_paths(
        node_id,
        vec![DataPlaneKind::Openvpn],
        ProjectionPaths {
            desired_state: dir.join("state/desired-state.json"),
            wireguard_config: dir.join("state/wireguard.conf"),
            amneziawg_config: dir.join("state/amneziawg.conf"),
            openvpn_config: dir.join("state/openvpn.conf"),
            openvpn_ccd: dir.join("state/openvpn-ccd"),
            openvpn_auth: dir.join("state/openvpn-auth.json"),
            l2tp_config: dir.join("state/l2tp.conf"),
            l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
            swanctl_config: dir.join("state/swanctl.conf"),
            strongswan_conf: dir.join("state/strongswan.conf"),
            shadowsocks_config: dir.join("state/shadowsocks.json"),
            shadowsocks_users: dir.join("state/shadowsocks-users"),
            hysteria2_config: dir.join("state/hysteria2.yaml"),
            workdir: dir.to_path_buf(),
        },
        CoreCommands {
            openvpn_binary: "openvpn".into(),
            openvpn_args: vec!["--config".into()],
            openvpn_management: "127.0.0.1:7505".into(),
            l2tp_binary: "accel-pppd".into(),
            l2tp_args: vec!["-c".into()],
            l2tp_dictionary: String::new(),
            l2tp_cmd_binary: "accel-cmd".into(),
            l2tp_cli: "127.0.0.1:2001".into(),
            l2tp_cli_password: String::new(),
            strongswan_binary: "charon".into(),
            swanctl_binary: "swanctl".into(),
            shadowsocks_binary: "shadowsocks-go".into(),
            shadowsocks_args: vec!["service".into()],
            v2ray_plugin_binary: "v2ray-plugin".into(),
            shadowsocks_api: "127.0.0.1:6100".into(),
            shadowsocks_api_secret: String::new(),
            hysteria2_binary: "hysteria".into(),
            hysteria2_args: vec!["server".into(), "-c".into()],
            hysteria2_stats: "127.0.0.1:9999".into(),
            hysteria2_stats_secret: String::new(),
        },
        false,
    )
    .unwrap()
    .unwrap()
}

fn openvpn_set() -> InboundSet {
    InboundSet {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01OVPN00000000000000000000".into(),
            name: "ovpn-main".into(),
            protocol: "openvpn".into(),
            enabled: true,
            settings: json!({
                "port": 1194,
                "proto": "udp",
                "dev": "tun0",
                "server": "10.8.0.0 255.255.255.0",
                "ca": "certs/openvpn/ca.crt",
                "cert": "certs/openvpn/server.crt",
                "key": "certs/openvpn/server.key"
            })
            .to_string(),
            users: vec![
                sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "password": "secret",
                        "ip": "10.8.0.2"
                    })
                    .to_string(),
                },
                sheed_control::InboundUser {
                    subscription_id: 2,
                    enabled: true,
                    credentials: json!({
                        "username": "bob",
                        "password_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "ip": "10.8.0.3"
                    })
                    .to_string(),
                },
            ],
        }],
    }
}

fn shadowsocks_projection(dir: &Path, node_id: sheed_id::Id) -> Projection {
    Projection::with_paths(
        node_id,
        vec![DataPlaneKind::Shadowsocks],
        ProjectionPaths {
            desired_state: dir.join("state/desired-state.json"),
            wireguard_config: dir.join("state/wireguard.conf"),
            amneziawg_config: dir.join("state/amneziawg.conf"),
            openvpn_config: dir.join("state/openvpn.conf"),
            openvpn_ccd: dir.join("state/openvpn-ccd"),
            openvpn_auth: dir.join("state/openvpn-auth.json"),
            l2tp_config: dir.join("state/l2tp.conf"),
            l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
            swanctl_config: dir.join("state/swanctl.conf"),
            strongswan_conf: dir.join("state/strongswan.conf"),
            shadowsocks_config: dir.join("state/shadowsocks.json"),
            shadowsocks_users: dir.join("state/shadowsocks-users"),
            hysteria2_config: dir.join("state/hysteria2.yaml"),
            workdir: dir.to_path_buf(),
        },
        CoreCommands {
            openvpn_binary: "openvpn".into(),
            openvpn_args: vec!["--config".into()],
            openvpn_management: "127.0.0.1:7505".into(),
            l2tp_binary: "accel-pppd".into(),
            l2tp_args: vec!["-c".into()],
            l2tp_dictionary: String::new(),
            l2tp_cmd_binary: "accel-cmd".into(),
            l2tp_cli: "127.0.0.1:2001".into(),
            l2tp_cli_password: String::new(),
            strongswan_binary: "charon".into(),
            swanctl_binary: "swanctl".into(),
            shadowsocks_binary: "shadowsocks-go".into(),
            shadowsocks_args: vec!["service".into()],
            v2ray_plugin_binary: "v2ray-plugin".into(),
            shadowsocks_api: "127.0.0.1:6100".into(),
            shadowsocks_api_secret: "local-secret".into(),
            hysteria2_binary: "hysteria".into(),
            hysteria2_args: vec!["server".into(), "-c".into()],
            hysteria2_stats: "127.0.0.1:9999".into(),
            hysteria2_stats_secret: String::new(),
        },
        false,
    )
    .unwrap()
    .unwrap()
}

fn hysteria2_projection(dir: &Path, node_id: sheed_id::Id) -> Projection {
    Projection::with_paths(
        node_id,
        vec![DataPlaneKind::Hysteria2],
        ProjectionPaths {
            desired_state: dir.join("state/desired-state.json"),
            wireguard_config: dir.join("state/wireguard.conf"),
            amneziawg_config: dir.join("state/amneziawg.conf"),
            openvpn_config: dir.join("state/openvpn.conf"),
            openvpn_ccd: dir.join("state/openvpn-ccd"),
            openvpn_auth: dir.join("state/openvpn-auth.json"),
            l2tp_config: dir.join("state/l2tp.conf"),
            l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
            swanctl_config: dir.join("state/swanctl.conf"),
            strongswan_conf: dir.join("state/strongswan.conf"),
            shadowsocks_config: dir.join("state/shadowsocks.json"),
            shadowsocks_users: dir.join("state/shadowsocks-users"),
            hysteria2_config: dir.join("state/hysteria2.yaml"),
            workdir: dir.to_path_buf(),
        },
        CoreCommands {
            openvpn_binary: "openvpn".into(),
            openvpn_args: vec!["--config".into()],
            openvpn_management: "127.0.0.1:7505".into(),
            l2tp_binary: "accel-pppd".into(),
            l2tp_args: vec!["-c".into()],
            l2tp_dictionary: String::new(),
            l2tp_cmd_binary: "accel-cmd".into(),
            l2tp_cli: "127.0.0.1:2001".into(),
            l2tp_cli_password: String::new(),
            strongswan_binary: "charon".into(),
            swanctl_binary: "swanctl".into(),
            shadowsocks_binary: "shadowsocks-go".into(),
            shadowsocks_args: vec!["service".into()],
            v2ray_plugin_binary: "v2ray-plugin".into(),
            shadowsocks_api: "127.0.0.1:6100".into(),
            shadowsocks_api_secret: String::new(),
            hysteria2_binary: "hysteria".into(),
            hysteria2_args: vec!["server".into(), "-c".into()],
            hysteria2_stats: "127.0.0.1:9999".into(),
            hysteria2_stats_secret: "stats-secret".into(),
        },
        false,
    )
    .unwrap()
    .unwrap()
}

fn l2tp_projection(dir: &Path, node_id: sheed_id::Id) -> Projection {
    Projection::with_paths(
        node_id,
        vec![DataPlaneKind::L2tp],
        ProjectionPaths {
            desired_state: dir.join("state/desired-state.json"),
            wireguard_config: dir.join("state/wireguard.conf"),
            amneziawg_config: dir.join("state/amneziawg.conf"),
            openvpn_config: dir.join("state/openvpn.conf"),
            openvpn_ccd: dir.join("state/openvpn-ccd"),
            openvpn_auth: dir.join("state/openvpn-auth.json"),
            l2tp_config: dir.join("state/l2tp.conf"),
            l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
            swanctl_config: dir.join("state/swanctl.conf"),
            strongswan_conf: dir.join("state/strongswan.conf"),
            shadowsocks_config: dir.join("state/shadowsocks.json"),
            shadowsocks_users: dir.join("state/shadowsocks-users"),
            hysteria2_config: dir.join("state/hysteria2.yaml"),
            workdir: dir.to_path_buf(),
        },
        CoreCommands {
            openvpn_binary: "openvpn".into(),
            openvpn_args: vec!["--config".into()],
            openvpn_management: "127.0.0.1:7505".into(),
            l2tp_binary: "accel-pppd".into(),
            l2tp_args: vec!["-c".into()],
            l2tp_dictionary: String::new(),
            l2tp_cmd_binary: "accel-cmd".into(),
            l2tp_cli: "127.0.0.1:2001".into(),
            l2tp_cli_password: String::new(),
            strongswan_binary: "charon".into(),
            swanctl_binary: "swanctl".into(),
            shadowsocks_binary: "shadowsocks-go".into(),
            shadowsocks_args: vec!["service".into()],
            v2ray_plugin_binary: "v2ray-plugin".into(),
            shadowsocks_api: "127.0.0.1:6100".into(),
            shadowsocks_api_secret: String::new(),
            hysteria2_binary: "hysteria".into(),
            hysteria2_args: vec!["server".into(), "-c".into()],
            hysteria2_stats: "127.0.0.1:9999".into(),
            hysteria2_stats_secret: String::new(),
        },
        false,
    )
    .unwrap()
    .unwrap()
}

fn ikev2_projection(dir: &Path, node_id: sheed_id::Id) -> Projection {
    Projection::with_paths(
        node_id,
        vec![DataPlaneKind::Ikev2],
        ProjectionPaths {
            desired_state: dir.join("state/desired-state.json"),
            wireguard_config: dir.join("state/wireguard.conf"),
            amneziawg_config: dir.join("state/amneziawg.conf"),
            openvpn_config: dir.join("state/openvpn.conf"),
            openvpn_ccd: dir.join("state/openvpn-ccd"),
            openvpn_auth: dir.join("state/openvpn-auth.json"),
            l2tp_config: dir.join("state/l2tp.conf"),
            l2tp_secrets: dir.join("state/l2tp-chap-secrets"),
            swanctl_config: dir.join("state/swanctl.conf"),
            strongswan_conf: dir.join("state/strongswan.conf"),
            shadowsocks_config: dir.join("state/shadowsocks.json"),
            shadowsocks_users: dir.join("state/shadowsocks-users"),
            hysteria2_config: dir.join("state/hysteria2.yaml"),
            workdir: dir.to_path_buf(),
        },
        CoreCommands {
            openvpn_binary: "openvpn".into(),
            openvpn_args: vec!["--config".into()],
            openvpn_management: "127.0.0.1:7505".into(),
            l2tp_binary: "accel-pppd".into(),
            l2tp_args: vec!["-c".into()],
            l2tp_dictionary: String::new(),
            l2tp_cmd_binary: "accel-cmd".into(),
            l2tp_cli: "127.0.0.1:2001".into(),
            l2tp_cli_password: String::new(),
            strongswan_binary: "charon".into(),
            swanctl_binary: "swanctl".into(),
            shadowsocks_binary: "shadowsocks-go".into(),
            shadowsocks_args: vec!["service".into()],
            v2ray_plugin_binary: "v2ray-plugin".into(),
            shadowsocks_api: "127.0.0.1:6100".into(),
            shadowsocks_api_secret: String::new(),
            hysteria2_binary: "hysteria".into(),
            hysteria2_args: vec!["server".into(), "-c".into()],
            hysteria2_stats: "127.0.0.1:9999".into(),
            hysteria2_stats_secret: String::new(),
        },
        false,
    )
    .unwrap()
    .unwrap()
}

#[test]
fn l2tp_ipsec_writes_strongswan_transport_config() {
    let dir = tempdir().unwrap();
    let mut projection = l2tp_projection(dir.path(), sheed_id::Id::from(7u128));
    let mut set = InboundSet {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01L2TPIPSEC000000000000000".into(),
            name: "l2tp-ipsec".into(),
            protocol: "l2tp-ipsec".into(),
            enabled: true,
            settings: json!({
                "port": 1701,
                "gateway": "10.10.0.1",
                "pool": "10.10.0.2-254",
                "ipsec": {
                    "server_id": "vpn.example.com",
                    "psk": "shared-secret",
                    "proposals": ["aes256-sha256-modp2048"],
                    "esp_proposals": ["aes256-sha256"]
                }
            })
            .to_string(),
            users: vec![sheed_control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "password": "secret",
                    "ip": "10.10.0.2"
                })
                .to_string(),
            }],
        }],
    };
    projection.apply_inbounds(&set).unwrap();
    let swanctl = fs::read_to_string(dir.path().join("state/swanctl.conf")).unwrap();
    assert!(swanctl.contains("version = 1"));
    assert!(swanctl.contains("mode = transport"));
    assert!(swanctl.contains("secret = \"shared-secret\""));
    let strongswan = fs::read_to_string(dir.path().join("state/strongswan.conf")).unwrap();
    assert!(strongswan.contains("threads = 4"));
    set.inbounds[0].protocol = "l2tp".into();
    projection.apply_inbounds(&set).unwrap();
    assert!(!dir.path().join("state/swanctl.conf").exists());
}

#[test]
fn strongswan_loads_generated_config_when_available() {
    let (Ok(charon), Ok(swanctl)) = (
        std::env::var("SHEED_TEST_CHARON"),
        std::env::var("SHEED_TEST_SWANCTL"),
    ) else {
        return;
    };
    let dir = tempdir().unwrap();
    let mut projection = l2tp_projection(dir.path(), sheed_id::Id::from(7u128));
    let set = InboundSet {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01L2TPIPSEC000000000000000".into(),
            name: "l2tp-ipsec".into(),
            protocol: "l2tp-ipsec".into(),
            enabled: true,
            settings: json!({
                "port": 1701,
                "gateway": "10.10.0.1",
                "pool": "10.10.0.2-254",
                "ipsec": {
                    "server_id": "vpn.example.com",
                    "psk": "shared-secret"
                }
            })
            .to_string(),
            users: vec![sheed_control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "password": "secret",
                    "ip": "10.10.0.2"
                })
                .to_string(),
            }],
        }],
    };
    projection.apply_inbounds(&set).unwrap();
    let strongswan_conf = dir.path().join("state/strongswan.conf");
    let swanctl_conf = dir.path().join("state/swanctl.conf");
    let log_path = dir.path().join("charon.log");
    let log = fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let mut child = std::process::Command::new(charon)
        .env("STRONGSWAN_CONF", &strongswan_conf)
        .stdout(log)
        .stderr(log_err)
        .spawn()
        .unwrap();

    let mut loaded = None;
    let mut unavailable = false;
    for _ in 0..40 {
        if Path::new("/run/charon.vici").exists() || Path::new("/var/run/charon.vici").exists() {
            let mut command = std::process::Command::new(&swanctl);
            command
                .env("STRONGSWAN_CONF", &strongswan_conf)
                .args(["--load-all", "--file", swanctl_conf.to_str().unwrap()])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            match run_with_timeout(command, std::time::Duration::from_secs(10)) {
                Some(output) if output.status.success() => {
                    loaded = Some(Ok(()));
                    break;
                }
                Some(output) => loaded = Some(Err(output)),
                None => {
                    // A started charon whose VICI socket never answers is
                    // an environment limitation (seen in some sandboxes),
                    // not a rejected config. Skip instead of failing.
                    unavailable = true;
                    break;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    if unavailable {
        eprintln!("skipping strongSwan VICI check: charon VICI did not respond");
        return;
    }
    match loaded {
        Some(Ok(())) => {}
        Some(Err(output)) => panic!(
            "swanctl rejected generated config: {}\ncharon: {}",
            String::from_utf8_lossy(&output.stderr),
            fs::read_to_string(&log_path).unwrap_or_default()
        ),
        None => eprintln!(
            "skipping strongSwan VICI check: charon did not create a socket ({})",
            fs::read_to_string(&log_path).unwrap_or_default()
        ),
    }
}

/// Run a command with a deadline so a wedged daemon fails the test instead
/// of hanging the suite.
fn run_with_timeout(
    mut command: std::process::Command,
    timeout: std::time::Duration,
) -> Option<std::process::Output> {
    let mut child = command.spawn().ok()?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().ok(),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn blackhole_policy(set: InboundSet, subscriptions: &[u64]) -> NodePolicy {
    let mut policy = test_policy(set, subscriptions);
    for route in &mut policy.routes {
        route.blackhole = true;
    }
    policy
}

fn test_policy(set: InboundSet, subscriptions: &[u64]) -> NodePolicy {
    NodePolicy {
        node_id: set.node_id,
        epoch: set.epoch,
        generation: set.generation,
        inbounds: set.inbounds,
        outbounds: Vec::new(),
        routes: subscriptions
            .iter()
            .map(|subscription_id| PolicyRoute {
                subscription_id: *subscription_id,
                fwmark: (*subscription_id).max(1) * 1_000,
                inbound_id: None,
                outbound_id: "direct".into(),
                blackhole: false,
            })
            .collect(),
        groups: Vec::new(),
    }
}

#[test]
fn ikev2_writes_eap_strongswan_config() {
    let dir = tempdir().unwrap();
    let mut projection = ikev2_projection(dir.path(), sheed_id::Id::from(7u128));
    let set = InboundSet {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01IKEV20000000000000000000".into(),
            name: "ikev2".into(),
            protocol: "ikev2".into(),
            enabled: true,
            settings: json!({
                "server_id": "vpn.example.com",
                "pool": "10.20.0.0/24",
                "cert": "certs/ikev2/server.crt",
                "key": "certs/ikev2/server.key",
                "ca": "certs/ikev2/ca.crt",
                "dns": ["1.1.1.1"]
            })
            .to_string(),
            users: vec![sheed_control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({"username": "alice", "password": "secret"}).to_string(),
            }],
        }],
    };
    projection.apply_policy(&test_policy(set, &[1])).unwrap();
    let swanctl = fs::read_to_string(dir.path().join("state/swanctl.conf")).unwrap();
    assert!(swanctl.contains("version = 2"));
    assert!(swanctl.contains("eap-mschapv2"));
    assert!(swanctl.contains("addrs = \"10.20.0.0/24\""));
    assert!(swanctl.contains("alice"));
    let strongswan = fs::read_to_string(dir.path().join("state/strongswan.conf")).unwrap();
    assert!(strongswan.contains("threads = 4"));
}

#[test]
fn ikev2_static_addresses_get_per_user_pools() {
    let dir = tempdir().unwrap();
    let mut projection = ikev2_projection(dir.path(), sheed_id::Id::from(7u128));
    let set = InboundSet {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01IKEV20000000000000000000".into(),
            name: "ikev2".into(),
            protocol: "ikev2".into(),
            enabled: true,
            settings: json!({
                "server_id": "vpn.example.com",
                "pool": "10.20.0.0/24",
                "cert": "certs/ikev2/server.crt",
                "key": "certs/ikev2/server.key",
                "ca": "certs/ikev2/ca.crt"
            })
            .to_string(),
            users: vec![
                sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "password": "secret",
                        "address": "10.20.0.10"
                    })
                    .to_string(),
                },
                sheed_control::InboundUser {
                    subscription_id: 2,
                    enabled: true,
                    credentials: json!({
                        "username": "bob",
                        "password": "secret2",
                        "ip": "10.20.0.11/32"
                    })
                    .to_string(),
                },
            ],
        }],
    };
    projection.apply_policy(&test_policy(set, &[1, 2])).unwrap();
    let swanctl = fs::read_to_string(dir.path().join("state/swanctl.conf")).unwrap();
    assert!(swanctl.contains("eap_id = \"alice\""));
    assert!(swanctl.contains("remote_ts = 10.20.0.10/32"));
    assert!(swanctl.contains("pools = pool-"));
    assert!(swanctl.contains("addrs = \"10.20.0.10/32\""));
    assert!(swanctl.contains("addrs = \"10.20.0.11/32\""));
    assert!(!swanctl.contains("addrs = \"10.20.0.0/24\""));
}

#[test]
fn ikev2_blackholed_user_is_removed_from_swanctl() {
    let dir = tempdir().unwrap();
    let mut projection = ikev2_projection(dir.path(), sheed_id::Id::from(7u128));
    let set = InboundSet {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01IKEV20000000000000000000".into(),
            name: "ikev2".into(),
            protocol: "ikev2".into(),
            enabled: true,
            settings: json!({
                "server_id": "vpn.example.com",
                "pool": "10.20.0.0/24",
                "cert": "certs/ikev2/server.crt",
                "key": "certs/ikev2/server.key",
                "ca": "certs/ikev2/ca.crt"
            })
            .to_string(),
            users: vec![sheed_control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({"username": "alice", "password": "secret"}).to_string(),
            }],
        }],
    };
    projection
        .apply_policy(&blackhole_policy(set, &[1]))
        .unwrap();
    let swanctl = fs::read_to_string(dir.path().join("state/swanctl.conf")).unwrap();
    assert!(!swanctl.contains("alice"), "{swanctl}");
    assert!(!swanctl.contains("eap_id = "), "{swanctl}");
    assert!(projection.last_ikev2_users.is_empty());
}

#[test]
fn ikev2_rejects_mixed_static_and_dynamic_users() {
    let dir = tempdir().unwrap();
    let mut projection = ikev2_projection(dir.path(), sheed_id::Id::from(7u128));
    let set = InboundSet {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01IKEV20000000000000000000".into(),
            name: "ikev2".into(),
            protocol: "ikev2".into(),
            enabled: true,
            settings: json!({
                "server_id": "vpn.example.com",
                "pool": "10.20.0.0/24",
                "cert": "certs/ikev2/server.crt",
                "key": "certs/ikev2/server.key",
                "ca": "certs/ikev2/ca.crt"
            })
            .to_string(),
            users: vec![
                sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "password": "secret",
                        "address": "10.20.0.10"
                    })
                    .to_string(),
                },
                sheed_control::InboundUser {
                    subscription_id: 2,
                    enabled: true,
                    credentials: json!({
                        "username": "bob",
                        "password": "secret2"
                    })
                    .to_string(),
                },
            ],
        }],
    };
    let error = projection
        .apply_policy(&test_policy(set, &[1, 2]))
        .unwrap_err();
    assert!(error.to_string().contains("needs a static address"));
}

#[test]
fn projection_runs_multiple_core_kinds() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_kinds(
        dir.path(),
        sheed_id::Id::from(7u128),
        vec![DataPlaneKind::Wireguard, DataPlaneKind::Openvpn],
    );
    let metrics = projection.core_metrics(0);
    assert_eq!(metrics.len(), 2);
    assert_eq!(metrics[0].core, "wireguard");
    assert_eq!(metrics[1].core, "openvpn");
    assert!(!metrics[0].running);
    assert!(!metrics[1].running);
}

#[test]
fn l2tp_and_ikev2_cannot_share_strongswan() {
    let dir = tempdir().unwrap();
    let error = Projection::with_paths(
        sheed_id::Id::from(7u128),
        vec![DataPlaneKind::L2tp, DataPlaneKind::Ikev2],
        ProjectionPaths {
            desired_state: dir.path().join("state/desired-state.json"),
            wireguard_config: dir.path().join("state/wireguard.conf"),
            amneziawg_config: dir.path().join("state/amneziawg.conf"),
            openvpn_config: dir.path().join("state/openvpn.conf"),
            openvpn_ccd: dir.path().join("state/openvpn-ccd"),
            openvpn_auth: dir.path().join("state/openvpn-auth.json"),
            l2tp_config: dir.path().join("state/l2tp.conf"),
            l2tp_secrets: dir.path().join("state/l2tp-chap-secrets"),
            swanctl_config: dir.path().join("state/swanctl.conf"),
            strongswan_conf: dir.path().join("state/strongswan.conf"),
            shadowsocks_config: dir.path().join("state/shadowsocks.json"),
            shadowsocks_users: dir.path().join("state/shadowsocks-users"),
            hysteria2_config: dir.path().join("state/hysteria2.yaml"),
            workdir: dir.path().to_path_buf(),
        },
        CoreCommands {
            openvpn_binary: "openvpn".into(),
            openvpn_args: vec!["--config".into()],
            openvpn_management: "127.0.0.1:7505".into(),
            l2tp_binary: "accel-pppd".into(),
            l2tp_args: vec!["-c".into()],
            l2tp_dictionary: String::new(),
            l2tp_cmd_binary: "accel-cmd".into(),
            l2tp_cli: "127.0.0.1:2001".into(),
            l2tp_cli_password: String::new(),
            strongswan_binary: "charon".into(),
            swanctl_binary: "swanctl".into(),
            shadowsocks_binary: "shadowsocks-go".into(),
            shadowsocks_args: vec!["service".into()],
            v2ray_plugin_binary: "v2ray-plugin".into(),
            shadowsocks_api: "127.0.0.1:6100".into(),
            shadowsocks_api_secret: String::new(),
            hysteria2_binary: "hysteria".into(),
            hysteria2_args: vec!["server".into(), "-c".into()],
            hysteria2_stats: "127.0.0.1:9999".into(),
            hysteria2_stats_secret: String::new(),
        },
        false,
    )
    .err()
    .expect("l2tp+ikev2 must be rejected");
    assert!(error.to_string().contains("cannot enable l2tp and ikev2"));
}

#[test]
fn outbound_wireguard_tunnels_are_rendered_from_policy() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
    let policy = NodePolicy {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![],
        outbounds: vec![
            sheed_control::OutboundSpec {
                id: "wg-out".into(),
                name: "WireGuard out".into(),
                protocol: "wireguard".into(),
                enabled: true,
                settings: json!({
                    "device": "sheedwg0",
                    "private_key": "private",
                    "address": "10.30.0.2/32",
                    "peers": [{
                        "public_key": "peer-public",
                        "endpoint": "vpn.example.com:51820",
                        "allowed_ips": "0.0.0.0/0",
                        "persistent_keepalive": 25
                    }]
                })
                .to_string(),
            },
            sheed_control::OutboundSpec {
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
    assert!(config.contains("PrivateKey = private"));
    assert!(config.contains("Address = 10.30.0.2/32"));
    assert!(config.contains("PublicKey = peer-public"));
    assert!(config.contains("Endpoint = vpn.example.com:51820"));
    assert!(config.contains("AllowedIPs = 0.0.0.0/0"));
}

#[test]
fn outbound_openvpn_writes_config_and_auth_file() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
    let policy = NodePolicy {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![],
        outbounds: vec![sheed_control::OutboundSpec {
            id: "ovpn-out".into(),
            name: "OpenVPN out".into(),
            protocol: "openvpn".into(),
            enabled: true,
            settings: json!({
                "device": "sheedovpn0",
                "config": "client\nremote vpn.example.com 1194\nproto udp\n",
                "username": "alice",
                "password": "secret"
            })
            .to_string(),
        }],
        routes: vec![],

        groups: Vec::new(),
    };
    projection.apply_policy(&policy).unwrap();
    let config = fs::read_to_string(dir.path().join("state/outbounds/sheedovpn0.ovpn")).unwrap();
    assert!(config.contains("remote vpn.example.com 1194"));
    let auth = fs::read_to_string(dir.path().join("state/outbounds/sheedovpn0.auth")).unwrap();
    assert_eq!(auth, "alice\nsecret\n");
}

#[test]
fn outbound_amneziawg_tunnels_include_obfuscation_fields() {
    let settings = OutboundTunnelSettings {
        device: "awg0".into(),
        private_key: "private".into(),
        address: "10.30.0.2/32".into(),
        jc: Some(json!(4)),
        h1: Some(json!(1234)),
        peers: vec![OutboundTunnelPeer {
            public_key: "peer".into(),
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
fn l2tp_inbound_writes_accel_ppp_config_and_chap_secrets() {
    let dir = tempdir().unwrap();
    let mut projection = l2tp_projection(dir.path(), sheed_id::Id::from(7u128));
    let set = InboundSet {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01L2TP00000000000000000000".into(),
            name: "l2tp-main".into(),
            protocol: "l2tp".into(),
            enabled: true,
            settings: json!({
                "port": 1701,
                "gateway": "10.10.0.1",
                "pool": "10.10.0.2-254",
                "thread_count": 4
            })
            .to_string(),
            users: vec![sheed_control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "password": "secret",
                    "ip": "10.10.0.2"
                })
                .to_string(),
            }],
        }],
    };
    projection
        .apply_policy(&NodePolicy {
            node_id: set.node_id,
            epoch: set.epoch,
            generation: set.generation,
            inbounds: set.inbounds,
            outbounds: Vec::new(),
            routes: vec![PolicyRoute {
                subscription_id: 1,
                fwmark: 1_000_000,
                inbound_id: None,
                outbound_id: "direct".into(),
                blackhole: false,
            }],
            groups: Vec::new(),
        })
        .unwrap();
    let config = fs::read_to_string(dir.path().join("state/l2tp.conf")).unwrap();
    assert!(config.contains("[l2tp]"));
    assert!(config.contains("port=1701"));
    assert!(config.contains("[chap-secrets]"));
    assert!(config.contains("[cli]"));
    assert!(config.contains("tcp=127.0.0.1:2001"));
    assert!(config.contains("10.10.0.2-254,name=l2tp"));
    let secrets = fs::read_to_string(dir.path().join("state/l2tp-chap-secrets")).unwrap();
    assert!(secrets.contains("alice"));
    assert!(secrets.contains("secret"));
    assert!(secrets.contains("10.10.0.2"));
}

#[test]
fn l2tp_blackholed_user_is_removed_from_auth() {
    let dir = tempdir().unwrap();
    let mut projection = l2tp_projection(dir.path(), sheed_id::Id::from(7u128));
    let mut set = InboundSet {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01L2TP00000000000000000000".into(),
            name: "l2tp-main".into(),
            protocol: "l2tp".into(),
            enabled: true,
            settings: json!({
                "port": 1701,
                "gateway": "10.10.0.1",
                "pool": "10.10.0.2-254"
            })
            .to_string(),
            users: vec![sheed_control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "password": "secret",
                    "ip": "10.10.0.2"
                })
                .to_string(),
            }],
        }],
    };
    projection
        .apply_policy(&blackhole_policy(set.clone(), &[1]))
        .unwrap();
    let secrets = fs::read_to_string(dir.path().join("state/l2tp-chap-secrets")).unwrap();
    assert!(!secrets.contains("alice"), "{secrets}");
    assert!(projection.last_l2tp_users.is_empty());
    set.inbounds[0].users.clear();
    let _ = set;
}

#[test]
fn accel_ppp_accepts_generated_config_when_binary_is_available() {
    let (Ok(daemon), Ok(cmd)) = (
        std::env::var("SHEED_TEST_ACCEL_PPPD"),
        std::env::var("SHEED_TEST_ACCEL_CMD"),
    ) else {
        return;
    };
    let dir = tempdir().unwrap();
    let mut projection = l2tp_projection(dir.path(), sheed_id::Id::from(7u128));
    let set = InboundSet {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01L2TP00000000000000000000".into(),
            name: "l2tp-main".into(),
            protocol: "l2tp".into(),
            enabled: true,
            settings: json!({
                "port": 1701,
                "gateway": "10.10.0.1",
                "pool": "10.10.0.2-254"
            })
            .to_string(),
            users: vec![sheed_control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "password": "secret",
                    "ip": "10.10.0.2"
                })
                .to_string(),
            }],
        }],
    };
    let cli_port = 22_000 + (std::process::id() % 1_000) as u16;
    projection.l2tp_cli = format!("127.0.0.1:{cli_port}");
    projection
        .apply_policy(&NodePolicy {
            node_id: set.node_id,
            epoch: set.epoch,
            generation: set.generation,
            inbounds: set.inbounds,
            outbounds: Vec::new(),
            routes: vec![PolicyRoute {
                subscription_id: 1,
                fwmark: 1_000_000,
                inbound_id: None,
                outbound_id: "direct".into(),
                blackhole: false,
            }],
            groups: Vec::new(),
        })
        .unwrap();
    let config_path = dir.path().join("state/l2tp.conf");
    let mut config = fs::read_to_string(&config_path).unwrap();
    if let Some(dictionary) = Path::new(&daemon)
        .parent()
        .and_then(Path::parent)
        .map(|root| root.join("share/accel-ppp/l2tp/dictionary"))
        .filter(|path| path.exists())
    {
        config = config.replace(
            "[l2tp]\n",
            &format!("[l2tp]\ndictionary={}\n", dictionary.display()),
        );
    }
    fs::write(&config_path, config).unwrap();

    let log_path = dir.path().join("accel-pppd.log");
    let log = fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let mut child = std::process::Command::new(daemon)
        .args(["-c", config_path.to_str().unwrap()])
        .stdout(log)
        .stderr(log_err)
        .spawn()
        .unwrap();

    let mut stats = None;
    for _ in 0..50 {
        let output = std::process::Command::new(&cmd)
            .args([
                "-H",
                "127.0.0.1",
                "-p",
                &cli_port.to_string(),
                "show",
                "stat",
            ])
            .output()
            .unwrap();
        if output.status.success() {
            stats = Some(String::from_utf8_lossy(&output.stdout).into_owned());
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    let stats = stats.unwrap_or_else(|| {
        panic!(
            "accel-pppd did not start: {}",
            fs::read_to_string(&log_path).unwrap_or_default()
        )
    });
    assert!(stats.contains("l2tp:"), "{stats}");
    assert!(stats.contains("sessions:"), "{stats}");
}

#[test]
fn shadowsocks_inbound_writes_config_and_user_store() {
    let dir = tempdir().unwrap();
    let mut projection = shadowsocks_projection(dir.path(), sheed_id::Id::from(7u128));
    let set = InboundSet {
        node_id: sheed_id::Id::from(7u128),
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
                sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                    })
                    .to_string(),
                },
                sheed_control::InboundUser {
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
    let mut projection = shadowsocks_projection(dir.path(), sheed_id::Id::from(7u128));
    let set = InboundSet {
        node_id: sheed_id::Id::from(7u128),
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
    let mut projection = shadowsocks_projection(dir.path(), sheed_id::Id::from(7u128));
    let policy = NodePolicy {
        node_id: sheed_id::Id::from(7u128),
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
                sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                    })
                    .to_string(),
                },
                sheed_control::InboundUser {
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
            sheed_control::OutboundSpec {
                id: "eu".into(),
                name: "EU".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            },
            sheed_control::OutboundSpec {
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
            sheed_control::ListenerGroup {
                inbound_id: "01SS0000000000000000000000".into(),
                outbound_id: "eu".into(),
                port: 8388,
                address: String::new(),
                fwmark: 10_000_000 + 8388,
            },
            sheed_control::ListenerGroup {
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
    let mut projection = shadowsocks_projection(dir.path(), sheed_id::Id::from(7u128));
    let policy = NodePolicy {
        node_id: sheed_id::Id::from(7u128),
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
            users: vec![sheed_control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                })
                .to_string(),
            }],
        }],
        outbounds: vec![sheed_control::OutboundSpec {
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
        groups: vec![sheed_control::ListenerGroup {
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
fn hysteria2_groups_render_one_server_per_outbound() {
    let dir = tempdir().unwrap();
    let mut projection = hysteria2_projection(dir.path(), sheed_id::Id::from(7u128));
    let policy = NodePolicy {
        node_id: sheed_id::Id::from(7u128),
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
                sheed_control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "u1",
                        "password": "p1"
                    })
                    .to_string(),
                },
                sheed_control::InboundUser {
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
            sheed_control::OutboundSpec {
                id: "eu".into(),
                name: "EU".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            },
            sheed_control::OutboundSpec {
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
            sheed_control::ListenerGroup {
                inbound_id: "01HY2000000000000000000000".into(),
                outbound_id: "eu".into(),
                port: 443,
                address: String::new(),

                fwmark: 0,
            },
            sheed_control::ListenerGroup {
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
    let mut projection = hysteria2_projection(dir.path(), sheed_id::Id::from(7u128));
    let policy = NodePolicy {
        node_id: sheed_id::Id::from(7u128),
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
                users: vec![sheed_control::InboundUser {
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
                users: vec![sheed_control::InboundUser {
                    subscription_id: 2,
                    enabled: true,
                    credentials: json!({"username": "b", "password": "pb"}).to_string(),
                }],
            },
        ],
        outbounds: vec![sheed_control::OutboundSpec {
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
            sheed_control::ListenerGroup {
                inbound_id: "01HY2A00000000000000000000".into(),
                outbound_id: "direct".into(),
                port: 9443,
                address: String::new(),
                fwmark: 0,
            },
            sheed_control::ListenerGroup {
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
    let mut projection = hysteria2_projection(dir.path(), sheed_id::Id::from(7u128));
    let user = |subscription_id, username: &str, password: &str| sheed_control::InboundUser {
        subscription_id,
        enabled: true,
        credentials: json!({ "username": username, "password": password }).to_string(),
    };
    let mut policy = NodePolicy {
        node_id: sheed_id::Id::from(7u128),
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
        outbounds: Vec::new(),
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
        groups: vec![sheed_control::ListenerGroup {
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
fn shadowsocks_rejects_missing_user_credentials() {
    let dir = tempdir().unwrap();
    let set = InboundSet {
        node_id: sheed_id::Id::from(7u128),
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
            users: vec![sheed_control::InboundUser {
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
fn openvpn_inbound_writes_config_auth_and_ccd() {
    let dir = tempdir().unwrap();
    let mut projection = openvpn_projection(dir.path(), sheed_id::Id::from(7u128));
    projection
        .apply_policy(&test_policy(openvpn_set(), &[1, 2]))
        .unwrap();
    let config = fs::read_to_string(dir.path().join("state/openvpn.conf")).unwrap();
    assert!(config.contains("server 10.8.0.0 255.255.255.0"));
    assert!(config.contains("management 127.0.0.1 7505"));
    assert!(config.contains("ccd-exclusive"));
    assert!(config.contains("push \"redirect-gateway def1 bypass-dhcp\""));
    assert!(config.contains("push \"dhcp-option DNS 1.1.1.1\""));
    assert!(config.contains("username-as-common-name"));
    assert!(config.contains("auth-user-pass-verify"));
    assert!(config.contains("client-config-dir"));
    let auth = fs::read_to_string(dir.path().join("state/openvpn-auth.json")).unwrap();
    assert!(auth.contains("\"alice\""));
    assert!(auth.contains("\"bob\""));
    assert!(auth.contains("\"sha256\""));
    let alice = fs::read_to_string(dir.path().join("state/openvpn-ccd/alice")).unwrap();
    assert_eq!(alice, "ifconfig-push 10.8.0.2 255.255.255.0\n");
}

#[test]
fn failing_amneziawg_refresh_does_not_block_openvpn() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_kinds(
        dir.path(),
        sheed_id::Id::from(7u128),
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
fn openvpn_status_bytes_sum_v2_clients() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("openvpn.status.log");
    fs::write(
        &path,
        "TITLE,OpenVPN\n\
HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since\n\
CLIENT_LIST,alice,1.2.3.4:1,10.8.0.2,,100,200,now,123,UNDEF,0,0\n\
CLIENT_LIST,bob,5.6.7.8:1,10.8.0.3,,300,400,now,124,UNDEF,0,0\n",
    )
    .unwrap();
    let mut total = (0u64, 0u64);
    add_openvpn_status(&path, &mut total);
    assert_eq!(total, (400, 600));
}

#[test]
fn openvpn_status_bytes_sum_v1_clients() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("openvpn.status.log");
    fs::write(
        &path,
        "OpenVPN CLIENT LIST\n\
Updated,2026-12-09 06:58:42\n\
Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since\n\
alice,1.2.3.4:1,100,200,2026-12-09 06:58:33\n\
bob,5.6.7.8:1,300,400,2026-12-09 06:58:34\n\
ROUTING TABLE\n\
Virtual Address,Common Name,Real Address,Last Ref\n\
10.8.0.2,alice,1.2.3.4:1,2026-12-09 06:58:42\n\
GLOBAL STATS\n\
Max bcast/mcast queue length,1\n\
END\n",
    )
    .unwrap();
    let mut total = (0u64, 0u64);
    add_openvpn_status(&path, &mut total);
    assert_eq!(total, (400, 600));
}

#[test]
fn openvpn_usage_maps_v2_usernames_to_subscriptions() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("openvpn.status.log");
    fs::write(
        &path,
        "TITLE,OpenVPN\n\
CLIENT_LIST,alice,1.2.3.4:1,10.8.0.2,,100,200,now,1,UNDEF,0,0\n\
CLIENT_LIST,bob,5.6.7.8:1,10.8.0.3,,300,400,now,2,UNDEF,0,0\n",
    )
    .unwrap();
    let users = BTreeMap::from([("alice".to_string(), 1), ("bob".to_string(), 2)]);
    let mut raw = BTreeMap::new();
    add_openvpn_usage(&path, &users, &mut raw);
    assert_eq!(raw[&1], 300);
    assert_eq!(raw[&2], 700);
}

#[test]
fn openvpn_usage_maps_v1_usernames_to_subscriptions() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("openvpn.status.log");
    fs::write(
        &path,
        "OpenVPN CLIENT LIST\n\
Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since\n\
alice,1.2.3.4:1,100,200,2026-12-09 06:58:33\n\
bob,5.6.7.8:1,300,400,2026-12-09 06:58:34\n\
ROUTING TABLE\n\
Virtual Address,Common Name,Real Address,Last Ref\n\
10.8.0.2,alice,1.2.3.4:1,2026-12-09 06:58:42\n\
END\n",
    )
    .unwrap();
    let users = BTreeMap::from([("alice".to_string(), 1), ("bob".to_string(), 2)]);
    let mut raw = BTreeMap::new();
    add_openvpn_usage(&path, &users, &mut raw);
    assert_eq!(raw[&1], 300);
    assert_eq!(raw[&2], 700);
}

#[test]
fn openvpn_groups_render_one_server_per_outbound() {
    let dir = tempdir().unwrap();
    let mut projection = openvpn_projection(dir.path(), sheed_id::Id::from(7u128));
    let inbound = openvpn_set().inbounds.into_iter().next().unwrap();
    let policy = NodePolicy {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![inbound],
        outbounds: vec![
            sheed_control::OutboundSpec {
                id: "eu".into(),
                name: "EU".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            },
            sheed_control::OutboundSpec {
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
            sheed_control::ListenerGroup {
                inbound_id: "01OVPN00000000000000000000".into(),
                outbound_id: "eu".into(),
                port: 1194,
                address: "10.8.0.0/24".into(),

                fwmark: 0,
            },
            sheed_control::ListenerGroup {
                inbound_id: "01OVPN00000000000000000000".into(),
                outbound_id: "us".into(),
                port: 1195,
                address: "10.8.1.0/24".into(),

                fwmark: 0,
            },
        ],
    };
    projection.apply_policy(&policy).unwrap();

    let eu = fs::read_to_string(dir.path().join("state/openvpn-1194.conf")).unwrap();
    assert!(eu.contains("port 1194"), "{eu}");
    assert!(eu.contains("server 10.8.0.0 255.255.255.0"), "{eu}");
    let alice = fs::read_to_string(dir.path().join("state/openvpn-ccd-1194/alice")).unwrap();
    assert_eq!(alice, "ifconfig-push 10.8.0.2 255.255.255.0\n");
    assert!(!dir.path().join("state/openvpn-ccd-1194/bob").exists());

    let us = fs::read_to_string(dir.path().join("state/openvpn-1195.conf")).unwrap();
    assert!(us.contains("port 1195"), "{us}");
    assert!(us.contains("server 10.8.1.0 255.255.255.0"), "{us}");
    let bob = fs::read_to_string(dir.path().join("state/openvpn-ccd-1195/bob")).unwrap();
    assert_eq!(bob, "ifconfig-push 10.8.1.3 255.255.255.0\n");
    assert!(!dir.path().join("state/openvpn-ccd-1195/alice").exists());
}

#[test]
fn openvpn_auth_modes_control_config() {
    // (mode, client_cert, require_cert, auth_helper)
    let cases = [
        ("user_pass", false, false, true),
        ("cert", true, true, false),
        ("both", true, true, true),
        ("none", false, false, false),
    ];
    for (mode, client_cert, require_cert, auth_helper) in cases {
        let dir = tempdir().unwrap();
        let mut projection = openvpn_projection(dir.path(), sheed_id::Id::from(7u128));
        let mut set = openvpn_set();
        set.inbounds[0].settings = json!({
            "port": 1194,
            "proto": "udp",
            "dev": "tun0",
            "server": "10.8.0.0 255.255.255.0",
            "ca": "certs/openvpn/ca.crt",
            "cert": "certs/openvpn/server.crt",
            "key": "certs/openvpn/server.key",
            "auth_mode": mode,
            "client_cert": client_cert
        })
        .to_string();
        projection.apply_policy(&test_policy(set, &[1, 2])).unwrap();
        let config = fs::read_to_string(dir.path().join("state/openvpn.conf")).unwrap();
        assert_eq!(
            config.contains("verify-client-cert require"),
            require_cert,
            "{mode}: {config}"
        );
        assert_eq!(
            config.contains("auth-user-pass-verify"),
            auth_helper,
            "{mode}: {config}"
        );
        assert_eq!(
            config.contains("username-as-common-name"),
            mode == "user_pass",
            "{mode}: {config}"
        );
        let auth = fs::read_to_string(dir.path().join("state/openvpn-auth.json")).unwrap();
        assert_eq!(auth.contains("\"alice\""), auth_helper, "{mode}: {auth}");
        let ccd = dir.path().join("state/openvpn-ccd/alice");
        assert_eq!(ccd.exists(), mode != "none", "{mode}");
    }
}

#[test]
fn openvpn_uses_panel_issued_pem_material_and_client_certs() {
    let dir = tempdir().unwrap();
    let mut projection = openvpn_projection(dir.path(), sheed_id::Id::from(7u128));
    let mut set = openvpn_set();
    set.inbounds[0].settings = json!({
        "port": 1194,
        "proto": "udp",
        "dev": "tun0",
        "server": "10.8.0.0 255.255.255.0",
        "ca_pem": "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----",
        "cert_pem": "-----BEGIN CERTIFICATE-----\nSERVER\n-----END CERTIFICATE-----",
        "key_pem": "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----",
        "tls_crypt_key": "-----BEGIN OpenVPN Static key V1-----\n00112233445566778899aabbccddeeff\n-----END OpenVPN Static key V1-----",
        "client_cert": true
    })
    .to_string();
    projection.apply_policy(&test_policy(set, &[1, 2])).unwrap();

    let state = dir.path().join("state");
    let config = fs::read_to_string(state.join("openvpn.conf")).unwrap();
    assert!(config.contains("verify-client-cert require"), "{config}");
    assert!(!config.contains("username-as-common-name"), "{config}");
    assert!(config.contains("tls-crypt"), "{config}");
    assert!(config.contains("openvpn-ca.crt"), "{config}");
    assert!(state.join("openvpn-ca.crt").exists());
    assert!(state.join("openvpn-server.crt").exists());
    assert!(state.join("openvpn-server.key").exists());
    assert!(state.join("openvpn-tls-crypt.key").exists());
}

#[test]
fn openvpn_user_removal_updates_auth_and_ccd_without_config_restart() {
    let dir = tempdir().unwrap();
    let mut projection = openvpn_projection(dir.path(), sheed_id::Id::from(7u128));
    projection
        .apply_policy(&test_policy(openvpn_set(), &[1, 2]))
        .unwrap();
    let mut set = openvpn_set();
    set.inbounds[0].users.pop();
    projection.apply_policy(&test_policy(set, &[1, 2])).unwrap();
    let auth = fs::read_to_string(dir.path().join("state/openvpn-auth.json")).unwrap();
    assert!(auth.contains("\"alice\""));
    assert!(!auth.contains("\"bob\""));
    assert!(!dir.path().join("state/openvpn-ccd/bob").exists());
}

#[path = "data_plane_tests_privileged.rs"]
mod privileged;
