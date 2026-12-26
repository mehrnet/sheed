use super::*;
use crate::control::{InboundSpec, InboundUser, OutboundSpec, PolicyRoute};
use crate::node::kernel::is_proxy_mark;
use serde_json::json;

fn policy() -> NodePolicy {
    NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 3,
        inbounds: vec![InboundSpec {
            id: "inbound-1".into(),
            name: "wg-main".into(),
            protocol: "wireguard".into(),
            enabled: true,
            settings: "{}".into(),
            users: vec![InboundUser {
                subscription_id: 42,
                enabled: true,
                credentials: json!({"allowed_ips": "10.66.0.2/32"}).to_string(),
            }],
        }],
        outbounds: vec![
            OutboundSpec {
                id: "direct".into(),
                name: "Direct".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            },
            OutboundSpec {
                id: "wg-eu".into(),
                name: "WG EU".into(),
                protocol: "wireguard".into(),
                enabled: true,
                settings: json!({"device": "wg0", "gateway": "10.0.0.1"}).to_string(),
            },
        ],
        routes: vec![
            PolicyRoute {
                subscription_id: 42,
                fwmark: 1_000_000,
                inbound_id: None,
                outbound_id: "wg-eu".into(),
                blackhole: false,
            },
            PolicyRoute {
                subscription_id: 42,
                fwmark: 2_000_000,
                inbound_id: Some("inbound-1".into()),
                outbound_id: "direct".into(),
                blackhole: false,
            },
        ],
        groups: Vec::new(),
    }
}

#[test]
fn fail_closed_blackholes_every_known_mark_and_keeps_sources() {
    let policy = policy();
    let last = kernel_desired(&policy).unwrap();
    let mut failed = policy.clone();
    failed.routes.push(PolicyRoute {
        subscription_id: 42,
        fwmark: 3_000_000,
        inbound_id: None,
        outbound_id: "wg-eu".into(),
        blackhole: false,
    });

    let closed = fail_closed_desired(&last, &failed);
    assert!(closed.outbounds.is_empty());
    assert!(
        closed
            .routes
            .iter()
            .all(|route| route.target == RouteTarget::Blackhole)
    );
    assert_eq!(
        closed
            .routes
            .iter()
            .map(|route| route.fwmark)
            .collect::<Vec<_>>(),
        vec![1_000_000, 2_000_000, 3_000_000]
    );
    assert_eq!(closed.sources, last.sources);
}

#[test]
fn group_marks_route_to_their_outbound_table() {
    let mut policy = policy();
    policy.groups.push(crate::control::ListenerGroup {
        inbound_id: "ss-1".into(),
        outbound_id: "wg-eu".into(),
        port: 8388,
        address: String::new(),
        fwmark: 10_000_000 + 8388,
    });
    let desired = kernel_desired(&policy).unwrap();
    assert!(desired.routes.iter().any(|route| {
        route.fwmark == 10_000_000 + 8388 && route.target == RouteTarget::Table(OUTBOUND_TABLE_BASE)
    }));
    assert!(
        !desired
            .sources
            .iter()
            .any(|source| source.fwmark == 10_000_000 + 8388)
    );
}

#[test]
fn grouped_sources_use_the_group_mark() {
    let mut policy = policy();
    policy.routes = vec![PolicyRoute {
        subscription_id: 42,
        fwmark: 1_000_000,
        inbound_id: Some("inbound-1".into()),
        outbound_id: "wg-eu".into(),
        blackhole: false,
    }];
    policy.groups.push(crate::control::ListenerGroup {
        inbound_id: "inbound-1".into(),
        outbound_id: "wg-eu".into(),
        port: 51820,
        address: String::new(),
        fwmark: 10_000_000 + 51820,
    });
    let desired = kernel_desired(&policy).unwrap();
    assert!(desired.sources.iter().any(|source| {
        source.fwmark == 10_000_000 + 51820 && source.address.to_string() == "10.66.0.2"
    }));
    assert!(!desired.routes.iter().any(|route| route.fwmark == 1_000_000));
    assert!(
        desired
            .routes
            .iter()
            .any(|route| route.fwmark == 10_000_000 + 51820)
    );
}

#[test]
fn blackholed_groups_keep_a_per_subscription_mark() {
    let mut policy = policy();
    policy.routes = vec![PolicyRoute {
        subscription_id: 42,
        fwmark: 1_000_000,
        inbound_id: Some("inbound-1".into()),
        outbound_id: "wg-eu".into(),
        blackhole: true,
    }];
    policy.groups.push(crate::control::ListenerGroup {
        inbound_id: "inbound-1".into(),
        outbound_id: "wg-eu".into(),
        port: 51820,
        address: String::new(),
        fwmark: 10_000_000 + 51820,
    });
    let desired = kernel_desired(&policy).unwrap();
    assert!(
        desired.sources.iter().any(|source| {
            source.fwmark == 1_000_000 && source.address.to_string() == "10.66.0.2"
        })
    );
    assert!(
        desired
            .routes
            .iter()
            .any(|route| { route.fwmark == 1_000_000 && route.target == RouteTarget::Blackhole })
    );
}

#[test]
fn proxy_routes_gain_a_private_subscription_mark() {
    let mut next = policy();
    next.inbounds.push(InboundSpec {
        id: "proxy-1".into(),
        name: "proxy".into(),
        protocol: "socks".into(),
        enabled: true,
        settings: json!({"listen": "0.0.0.0", "port": 1080}).to_string(),
        users: vec![InboundUser {
            subscription_id: 42,
            enabled: true,
            credentials: json!({"username": "alice", "password": "secret"}).to_string(),
        }],
    });
    next.routes.push(PolicyRoute {
        subscription_id: 42,
        fwmark: 1_000_000,
        inbound_id: Some("proxy-1".into()),
        outbound_id: "wg-eu".into(),
        blackhole: false,
    });
    let desired = kernel_desired(&next).unwrap();
    let mark = proxy_mark(1_000_000).unwrap();
    assert_eq!(mark, crate::node::kernel::PROXY_MARK_BASE + 1_000_000);
    assert!(is_proxy_mark(mark));
    assert!(desired.routes.iter().any(|route| {
        route.fwmark == mark && route.target == RouteTarget::Table(OUTBOUND_TABLE_BASE)
    }));
    assert!(!desired.sources.iter().any(|source| source.fwmark == mark));
}

#[test]
fn blackholed_proxy_routes_blackhole_the_private_mark() {
    let mut next = policy();
    next.inbounds.push(InboundSpec {
        id: "proxy-1".into(),
        name: "proxy".into(),
        protocol: "mixed".into(),
        enabled: true,
        settings: "{}".into(),
        users: Vec::new(),
    });
    next.routes.push(PolicyRoute {
        subscription_id: 42,
        fwmark: 4_000_000,
        inbound_id: Some("proxy-1".into()),
        outbound_id: "wg-eu".into(),
        blackhole: true,
    });
    let desired = kernel_desired(&next).unwrap();
    let mark = proxy_mark(4_000_000).unwrap();
    assert!(
        desired
            .routes
            .iter()
            .any(|route| route.fwmark == mark && route.target == RouteTarget::Blackhole)
    );
}

#[test]
fn builds_outbound_tables_routes_and_source_marks() {
    let desired = kernel_desired(&policy()).unwrap();
    let tables = desired
        .outbounds
        .iter()
        .map(|link| (link.id.as_str(), link.table, link.interface.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(tables, vec![("wg-eu", OUTBOUND_TABLE_BASE, "wg0")]);
    assert!(desired.routes.iter().any(|route| {
        route.fwmark == 1_000_000 && route.target == RouteTarget::Table(OUTBOUND_TABLE_BASE)
    }));
    assert!(
        desired
            .routes
            .iter()
            .any(|route| { route.fwmark == 2_000_000 && route.target == RouteTarget::Direct })
    );
    assert_eq!(
        desired.sources,
        vec![SourceMark {
            address: "10.66.0.2".parse().unwrap(),
            fwmark: 2_000_000,
        }]
    );
}

#[test]
fn policy_plan_bundles_routes_and_shape_targets() {
    let plan = plan_kernel_policy(&policy()).unwrap();
    assert_eq!(plan.route_subscriptions.get(&1_000_000), Some(&42));
    assert_eq!(plan.route_subscriptions.get(&2_000_000), Some(&42));
    assert_eq!(
        plan.shape_targets.get(&1_000_000).map(String::as_str),
        Some("wg0")
    );
    assert_eq!(plan.shape_targets.get(&2_000_000), None);
    assert!(plan.desired.routes.iter().any(|route| {
        route.fwmark == 1_000_000 && route.target == RouteTarget::Table(OUTBOUND_TABLE_BASE)
    }));
}

#[test]
fn per_inbound_route_overrides_the_default_mark() {
    let mut next = policy();
    next.routes.pop();
    next.routes[0].inbound_id = Some("inbound-1".into());
    next.routes[0].outbound_id = "direct".into();
    let desired = kernel_desired(&next).unwrap();
    assert_eq!(desired.sources[0].fwmark, 1_000_000);
    assert_eq!(desired.routes[0].target, RouteTarget::Direct);
}

#[test]
fn disabled_or_unavailable_outbounds_blackhole() {
    let mut next = policy();
    next.outbounds[1].enabled = false;
    let desired = kernel_desired(&next).unwrap();
    assert!(desired.outbounds.is_empty());
    assert!(
        desired
            .routes
            .iter()
            .all(|route| route.target == RouteTarget::Blackhole
                || route.target == RouteTarget::Direct)
    );
}

#[test]
fn non_direct_outbound_needs_a_device() {
    let mut next = policy();
    next.outbounds[1].settings = "{}".into();
    let error = kernel_desired(&next).unwrap_err();
    assert!(error.to_string().contains("kernel `device`"));
}

#[test]
fn tunnel_source_marks_require_an_effective_route() {
    let mut next = policy();
    next.routes.clear();
    let desired = kernel_desired(&next).unwrap();
    assert_eq!(
        desired.routes,
        vec![MarkRoute {
            fwmark: DISABLED_MARK,
            target: RouteTarget::Blackhole,
        }]
    );
    assert_eq!(
        desired.sources,
        vec![SourceMark {
            address: "10.66.0.2".parse().unwrap(),
            fwmark: DISABLED_MARK,
        }]
    );
}

#[test]
fn disabled_users_are_fail_closed_to_the_disabled_mark() {
    let mut next = policy();
    next.inbounds[0].users[0].enabled = false;
    let desired = kernel_desired(&next).unwrap();
    assert!(
        desired.routes.iter().any(|route| {
            route.fwmark == DISABLED_MARK && route.target == RouteTarget::Blackhole
        })
    );
    assert_eq!(
        desired.sources,
        vec![SourceMark {
            address: "10.66.0.2".parse().unwrap(),
            fwmark: DISABLED_MARK,
        }]
    );
}

#[test]
fn removed_sources_stay_blackholed_for_the_retirement_window() {
    let mut desired = KernelDesired {
        outbounds: Vec::new(),
        routes: vec![MarkRoute {
            fwmark: 1_000_000,
            target: RouteTarget::Table(OUTBOUND_TABLE_BASE),
        }],
        sources: Vec::new(),
        tunnels: Vec::new(),
    };
    let previous = vec![SourceMark {
        address: "10.66.0.9".parse().unwrap(),
        fwmark: 1_000_000,
    }];
    let mut retired = BTreeMap::new();
    let now = Instant::now();
    merge_retired_sources(&mut desired, &previous, &mut retired, now);
    assert_eq!(
        desired.sources,
        vec![SourceMark {
            address: "10.66.0.9".parse().unwrap(),
            fwmark: DISABLED_MARK,
        }]
    );
    assert!(
        desired.routes.iter().any(|route| {
            route.fwmark == DISABLED_MARK && route.target == RouteTarget::Blackhole
        })
    );

    // Once the address becomes active again, its active mark wins and the
    // retired entry is dropped.
    desired.sources = vec![SourceMark {
        address: "10.66.0.9".parse().unwrap(),
        fwmark: 1_000_000,
    }];
    merge_retired_sources(&mut desired, &previous, &mut retired, now);
    assert_eq!(desired.sources[0].fwmark, 1_000_000);
    assert!(!retired.contains_key(&"10.66.0.9".parse::<IpAddr>().unwrap()));
}

#[test]
fn ikev2_static_addresses_become_source_marks() {
    let mut next = policy();
    next.inbounds[0].protocol = "ikev2".into();
    next.inbounds[0].users[0].credentials =
        json!({"username": "alice", "password": "secret", "address": "10.9.0.2"}).to_string();
    next.routes.truncate(1);
    let desired = kernel_desired(&next).unwrap();
    assert_eq!(
        desired.sources,
        vec![SourceMark {
            address: "10.9.0.2".parse().unwrap(),
            fwmark: 1_000_000,
        }]
    );
}

#[test]
fn shaping_targets_only_devices_and_skips_blackholes() {
    let mut next = policy();
    next.routes[0].blackhole = true;
    let targets = shape_targets(&next);
    assert_eq!(targets.get(&1_000_000), None);
    assert_eq!(targets.get(&2_000_000), None);
    next.routes[0].blackhole = false;
    let targets = shape_targets(&next);
    assert_eq!(targets.get(&1_000_000).map(String::as_str), Some("wg0"));
    assert_eq!(targets.get(&2_000_000), None);
}

#[test]
fn shaping_burst_has_a_floor() {
    assert_eq!(burst_bytes(0), 32_000);
    assert_eq!(burst_bytes(8_000_000), 50_000);
}

fn ovpn_inbound(id: &str, settings: serde_json::Value) -> InboundSpec {
    InboundSpec {
        id: id.into(),
        name: "ovpn".into(),
        protocol: "openvpn".into(),
        enabled: true,
        settings: settings.to_string(),
        users: Vec::new(),
    }
}

#[test]
fn openvpn_groups_derive_forwarded_devices_and_subnets() {
    let mut next = policy();
    next.inbounds.push(ovpn_inbound(
        "ovpn-1",
        json!({"dev": "tun0", "server": "10.8.0.0 255.255.255.0"}),
    ));
    next.groups.push(crate::control::ListenerGroup {
        inbound_id: "ovpn-1".into(),
        outbound_id: "direct".into(),
        port: 1024,
        address: "10.8.1.0/24".into(),
        fwmark: 0,
    });
    let desired = kernel_desired(&next).unwrap();
    assert_eq!(
        desired.tunnels,
        vec![TunnelDevice {
            device: "tun1024".into(),
            subnet: Some("10.8.1.0/24".into()),
        }]
    );
}

#[test]
fn legacy_openvpn_derives_device_and_server_network() {
    let mut next = policy();
    next.inbounds.push(ovpn_inbound(
        "ovpn-1",
        json!({"dev": "tun0", "server": "10.8.0.0 255.255.255.0"}),
    ));
    let desired = kernel_desired(&next).unwrap();
    assert_eq!(
        desired.tunnels,
        vec![TunnelDevice {
            device: "tun0".into(),
            subnet: Some("10.8.0.0/24".into()),
        }]
    );
}

#[test]
fn wireguard_groups_derive_forwarded_devices_and_normalize_subnets() {
    let mut next = policy();
    next.inbounds[0].protocol = "wireguard".into();
    next.inbounds[0].settings = json!({"interface": {"address": "10.66.0.1/24"}}).to_string();
    next.groups.push(crate::control::ListenerGroup {
        inbound_id: "inbound-1".into(),
        outbound_id: "wg-eu".into(),
        port: 51821,
        address: "10.66.1.1/24".into(),
        fwmark: 10_000_000 + 51821,
    });
    let desired = kernel_desired(&next).unwrap();
    assert!(
        desired.tunnels.contains(&TunnelDevice {
            device: "sheedwg51821".into(),
            subnet: Some("10.66.1.0/24".into()),
        }),
        "{:?}",
        desired.tunnels
    );
}

#[test]
fn legacy_wireguard_and_amneziawg_derive_their_default_devices() {
    let mut next = policy();
    next.inbounds[0].protocol = "wireguard".into();
    next.inbounds[0].settings = json!({"interface": {"address": "10.66.0.1/24"}}).to_string();
    assert_eq!(
        kernel_desired(&next).unwrap().tunnels,
        vec![TunnelDevice {
            device: "wireguard".into(),
            subnet: Some("10.66.0.0/24".into()),
        }]
    );
    next.inbounds[0].protocol = "amneziawg".into();
    assert_eq!(
        kernel_desired(&next).unwrap().tunnels,
        vec![TunnelDevice {
            device: "amneziawg".into(),
            subnet: Some("10.66.0.0/24".into()),
        }]
    );
}

#[test]
fn disabled_inbounds_do_not_add_tunnel_devices() {
    let mut next = policy();
    let mut inbound = ovpn_inbound(
        "ovpn-1",
        json!({"dev": "tun0", "server": "10.8.0.0 255.255.255.0"}),
    );
    inbound.enabled = false;
    next.inbounds.push(inbound);
    assert!(kernel_desired(&next).unwrap().tunnels.is_empty());
}

#[test]
fn ipv4_network_normalizes_masks_and_rejects_invalid_input() {
    assert_eq!(ipv4_network("10.8.0.0/24").as_deref(), Some("10.8.0.0/24"));
    assert_eq!(
        ipv4_network("10.8.0.1 255.255.255.0").as_deref(),
        Some("10.8.0.0/24")
    );
    assert_eq!(ipv4_network("10.8.0.0/33"), None);
    assert_eq!(ipv4_network("10.8.0.0 255.0.255.0"), None);
    assert_eq!(ipv4_network(""), None);
}

#[test]
fn grouped_wireguard_sources_use_the_remapped_group_address() {
    let mut next = policy();
    next.inbounds[0].settings = json!({"interface": {"address": "10.66.0.1/24"}}).to_string();
    next.routes = vec![PolicyRoute {
        subscription_id: 42,
        fwmark: 1_000_000,
        inbound_id: Some("inbound-1".into()),
        outbound_id: "wg-eu".into(),
        blackhole: false,
    }];
    next.groups.push(crate::control::ListenerGroup {
        inbound_id: "inbound-1".into(),
        outbound_id: "wg-eu".into(),
        port: 51820,
        address: "10.66.7.1/24".into(),
        fwmark: 10_000_000 + 51820,
    });
    let desired = kernel_desired(&next).unwrap();
    assert!(
        desired.sources.iter().any(|source| {
            source.fwmark == 10_000_000 + 51820 && source.address.to_string() == "10.66.7.2"
        }),
        "{:?}",
        desired.sources
    );
    assert!(
        !desired
            .sources
            .iter()
            .any(|source| source.address.to_string() == "10.66.0.2")
    );
}

#[test]
fn grouped_openvpn_sources_use_the_remapped_group_address() {
    let mut next = policy();
    let mut inbound = ovpn_inbound(
        "ovpn-1",
        json!({
            "dev": "tun0",
            "server": "10.8.0.0 255.255.255.0"
        }),
    );
    inbound.users.push(InboundUser {
        subscription_id: 42,
        enabled: true,
        credentials: json!({"ip": "10.8.0.2"}).to_string(),
    });
    next.inbounds[0] = inbound;
    next.routes = vec![PolicyRoute {
        subscription_id: 42,
        fwmark: 1_000_000,
        inbound_id: Some("ovpn-1".into()),
        outbound_id: "wg-eu".into(),
        blackhole: false,
    }];
    next.groups.push(crate::control::ListenerGroup {
        inbound_id: "ovpn-1".into(),
        outbound_id: "wg-eu".into(),
        port: 1194,
        address: "10.8.3.0/24".into(),
        fwmark: 10_000_000 + 1194,
    });
    let desired = kernel_desired(&next).unwrap();
    assert!(
        desired.sources.iter().any(|source| {
            source.fwmark == 10_000_000 + 1194 && source.address.to_string() == "10.8.3.2"
        }),
        "{:?}",
        desired.sources
    );
    assert!(
        !desired
            .sources
            .iter()
            .any(|source| source.address.to_string() == "10.8.0.2")
    );
}

#[test]
fn disabled_grouped_users_use_the_remapped_group_address() {
    let mut next = policy();
    next.inbounds[0].settings = json!({"interface": {"address": "10.66.0.1/24"}}).to_string();
    next.inbounds[0].users[0].enabled = false;
    next.routes = vec![PolicyRoute {
        subscription_id: 42,
        fwmark: 1_000_000,
        inbound_id: Some("inbound-1".into()),
        outbound_id: "wg-eu".into(),
        blackhole: false,
    }];
    next.groups.push(crate::control::ListenerGroup {
        inbound_id: "inbound-1".into(),
        outbound_id: "wg-eu".into(),
        port: 51820,
        address: "10.66.7.1/24".into(),
        fwmark: 10_000_000 + 51820,
    });
    let desired = kernel_desired(&next).unwrap();
    assert_eq!(
        desired.sources,
        vec![SourceMark {
            address: "10.66.7.2".parse().unwrap(),
            fwmark: DISABLED_MARK,
        }]
    );
}
