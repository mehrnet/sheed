use super::shadowsocks::render_shadowsocks;
use super::usage::{add_openvpn_status, add_openvpn_usage};
use super::*;
use serde_json::json;
use tempfile::tempdir;

fn test_paths(dir: &Path) -> ProjectionPaths {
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
        trojan_config: dir.join("state/trojan.json"),
        xray_config: dir.join("state/xray.json"),
        workdir: dir.to_path_buf(),
    }
}

fn test_commands() -> CoreCommands {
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
        hysteria2_stats_secret: "stats-secret".into(),
        trojan_binary: "trojan-go-fork".into(),
        trojan_args: vec!["-config".into()],
        trojan_api: "127.0.0.1:11000".into(),
        trojan_api_token: String::new(),
        xray_binary: "xray".into(),
        xray_args: vec!["run".into(), "-c".into()],
        xray_api: "127.0.0.1:12000".into(),
    }
}

fn inbound_set(generation: u64) -> InboundSet {
    InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation,
        inbounds: vec![InboundSpec {
            id: "01INBOUND000000000000000000".into(),
            name: "wg-main".into(),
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
                    enabled: false,
                    credentials: json!({
                        "public_key": "aJITDNOz/rUQk9WC7pe81dygt8U7YKFe04irSWpCA4s=",
                        "allowed_ips": "10.66.0.3/32"
                    })
                    .to_string(),
                },
            ],
        }],
    }
}

fn projection_with_id(dir: &Path, node_id: crate::id::Id) -> Projection {
    projection_with_kinds(dir, node_id, vec![DataPlaneKind::Wireguard])
}

fn projection_with_kinds(
    dir: &Path,
    node_id: crate::id::Id,
    kinds: Vec<DataPlaneKind>,
) -> Projection {
    Projection::with_paths(node_id, kinds, test_paths(dir), test_commands(), false)
        .unwrap()
        .unwrap()
}

fn amneziawg_projection(dir: &Path, node_id: crate::id::Id) -> Projection {
    Projection::with_paths(
        node_id,
        vec![DataPlaneKind::Amneziawg],
        test_paths(dir),
        test_commands(),
        false,
    )
    .unwrap()
    .unwrap()
}

pub(super) fn openvpn_projection(dir: &Path, node_id: crate::id::Id) -> Projection {
    Projection::with_paths(
        node_id,
        vec![DataPlaneKind::Openvpn],
        test_paths(dir),
        test_commands(),
        false,
    )
    .unwrap()
    .unwrap()
}

fn openvpn_set() -> InboundSet {
    InboundSet {
        node_id: crate::id::Id::from(7u128),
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
                crate::control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "password": "secret",
                        "ip": "10.8.0.2"
                    })
                    .to_string(),
                },
                crate::control::InboundUser {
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

fn shadowsocks_projection(dir: &Path, node_id: crate::id::Id) -> Projection {
    Projection::with_paths(
        node_id,
        vec![DataPlaneKind::Shadowsocks],
        test_paths(dir),
        test_commands(),
        false,
    )
    .unwrap()
    .unwrap()
}

fn hysteria2_projection(dir: &Path, node_id: crate::id::Id) -> Projection {
    Projection::with_paths(
        node_id,
        vec![DataPlaneKind::Hysteria2],
        test_paths(dir),
        test_commands(),
        false,
    )
    .unwrap()
    .unwrap()
}

fn l2tp_projection(dir: &Path, node_id: crate::id::Id) -> Projection {
    Projection::with_paths(
        node_id,
        vec![DataPlaneKind::L2tp],
        test_paths(dir),
        test_commands(),
        false,
    )
    .unwrap()
    .unwrap()
}

fn ikev2_projection(dir: &Path, node_id: crate::id::Id) -> Projection {
    Projection::with_paths(
        node_id,
        vec![DataPlaneKind::Ikev2],
        test_paths(dir),
        test_commands(),
        false,
    )
    .unwrap()
    .unwrap()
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

fn protocol_user(
    subscription_id: u64,
    credentials: serde_json::Value,
) -> crate::control::InboundUser {
    crate::control::InboundUser {
        subscription_id,
        enabled: true,
        credentials: credentials.to_string(),
    }
}

#[path = "data_plane_tests_privileged.rs"]
mod privileged;

#[path = "data_plane_tests/hysteria2.rs"]
mod hysteria2;
#[path = "data_plane_tests/mixed.rs"]
mod mixed;
#[path = "data_plane_tests/openvpn.rs"]
mod openvpn;
#[path = "data_plane_tests/shadowsocks.rs"]
mod shadowsocks;
#[path = "data_plane_tests/strongswan.rs"]
mod strongswan;
#[path = "data_plane_tests/wireguard.rs"]
mod wireguard;

#[test]
fn node_rejects_unsafe_legacy_settings_and_credentials() {
    use crate::control::InboundUser;
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), crate::id::Id::from(7u128));

    let mut control = inbound_set(1);
    control.inbounds[0].settings = json!({
        "interface": {
            "private_key": "uuKBsUS35DUq8UjvUr3wfI95WuMUOiOw1JojLMG94+I=",
            "address": "10.66.0.1/24",
            "post_up": "echo one\necho two"
        }
    })
    .to_string();
    assert!(projection.apply_inbounds(&control).is_err());

    let mut bad_port = inbound_set(1);
    bad_port.inbounds[0].settings = json!({
        "interface": {
            "private_key": "uuKBsUS35DUq8UjvUr3wfI95WuMUOiOw1JojLMG94+I=",
            "address": "10.66.0.1/24",
            "listen_port": "51820\n[Peer]"
        }
    })
    .to_string();
    assert!(projection.apply_inbounds(&bad_port).is_err());

    let mut bad_credentials = inbound_set(1);
    bad_credentials.inbounds[0].users = vec![InboundUser {
        subscription_id: 1,
        enabled: true,
        credentials: json!({
            "public_key": "peer\n[Peer]",
            "allowed_ips": "10.66.0.2/32"
        })
        .to_string(),
    }];
    assert!(projection.apply_inbounds(&bad_credentials).is_err());

    let pem_dir = tempdir().unwrap();
    let mut pem_projection = openvpn_projection(pem_dir.path(), crate::id::Id::from(7u128));
    let mut bad_pem = inbound_set(1);
    bad_pem.inbounds[0].protocol = "openvpn".into();
    bad_pem.inbounds[0].settings = json!({
        "port": 1194,
        "server": "10.8.0.0 255.255.255.0",
        "cert": "cert.pem",
        "key": "key.pem",
        "ca_pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----"
    })
    .to_string();
    bad_pem.inbounds[0].users.clear();
    assert!(pem_projection.apply_inbounds(&bad_pem).is_err());

    let policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![],
        outbounds: vec![crate::control::OutboundSpec {
            id: "out".into(),
            name: "out".into(),
            protocol: "wireguard".into(),
            enabled: true,
            settings: json!({
                "device": "wg0 ",
                "private_key": "cV3ISTw2V5pbEWmVEA9jXjVy/fhwPnCO8aCNlDs2d04=",
                "address": "10.30.0.2/32",
                "peers": []
            })
            .to_string(),
        }],
        routes: vec![],
        groups: vec![],
    };
    assert!(projection.apply_policy(&policy).is_err());
}

#[test]
fn configured_but_unavailable_core_rejects_policy_inbound() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), crate::id::Id::from(7u128));
    projection.available_kinds.clear();
    let error = projection
        .apply_policy(&test_policy(inbound_set(1), &[1]))
        .expect_err("unavailable configured core must reject the inbound");
    assert!(format!("{error:#}").contains("unavailable"), "{error:#}");
}
