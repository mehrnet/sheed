//! Pure node policy planning.
//!
//! Turns a complete [`NodePolicy`] into the kernel routing, source-mark,
//! tunnel-device, and shaping plan. Planning is deterministic and performs no
//! IO, so it can be unit-tested independently from kernel and process
//! reconciliation in `executor`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::control::NodePolicy;
use crate::node::kernel::{
    DISABLED_MARK, KernelDesired, MarkRoute, OUTBOUND_TABLE_BASE, OutboundLink, RouteTarget,
    SourceMark, TunnelDevice, proxy_mark,
};

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
struct KernelOutboundSettings {
    /// Kernel device carrying this outbound, e.g. `wg0`, `tun0`, `ppp0`.
    device: String,
    gateway: Option<String>,
}

/// How long a removed tunnel source address stays pigeonholed to the disabled
/// mark. Protocol-level kills should finish well inside this window; the grace
/// period prevents an in-flight session from falling through to the main table.
const RETIRED_SOURCE_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Default)]
pub(crate) struct KernelPolicyPlan {
    pub desired: KernelDesired,
    pub route_subscriptions: BTreeMap<u64, u64>,
    pub shape_targets: BTreeMap<u64, String>,
}

/// Build the complete deterministic policy plan for one node policy.
pub(crate) fn plan_kernel_policy(policy: &NodePolicy) -> Result<KernelPolicyPlan> {
    let desired = kernel_desired(policy)?;
    let route_subscriptions = policy
        .routes
        .iter()
        .filter(|route| !group_marked_route(policy, route))
        .map(|route| (route.fwmark, route.subscription_id))
        .collect();
    Ok(KernelPolicyPlan {
        desired,
        route_subscriptions,
        shape_targets: shape_targets(policy),
    })
}

fn shape_targets(policy: &NodePolicy) -> BTreeMap<u64, String> {
    let devices: BTreeMap<&str, String> = policy
        .outbounds
        .iter()
        .filter(|outbound| outbound.enabled && outbound.protocol != "direct")
        .filter_map(|outbound| {
            let settings: KernelOutboundSettings = serde_json::from_str(&outbound.settings).ok()?;
            let device = settings.device.trim();
            if device.is_empty() {
                None
            } else {
                Some((outbound.id.as_str(), device.to_owned()))
            }
        })
        .collect();
    policy
        .routes
        .iter()
        .filter(|route| !route.blackhole)
        .filter_map(|route| {
            devices
                .get(route.outbound_id.as_str())
                .map(|device| (route.fwmark, device.clone()))
        })
        .collect()
}

/// Burst large enough to absorb scheduler jitter: about 50ms of traffic with a
/// 32 KiB floor.
pub(crate) fn burst_bytes(rate_bps: u64) -> u64 {
    (rate_bps / 8 / 20).max(32_000)
}

/// Every mark the node knows about, pointed at the blackhole table.
pub(crate) fn fail_closed_desired(last: &KernelDesired, policy: &NodePolicy) -> KernelDesired {
    let mut marks: BTreeSet<u64> = last.routes.iter().map(|route| route.fwmark).collect();
    if let Ok(desired) = kernel_desired(policy) {
        marks.extend(desired.routes.iter().map(|route| route.fwmark));
    }
    KernelDesired {
        outbounds: Vec::new(),
        routes: marks
            .into_iter()
            .map(|fwmark| MarkRoute {
                fwmark,
                target: RouteTarget::Blackhole,
            })
            .collect(),
        sources: last.sources.clone(),
        tunnels: last.tunnels.clone(),
    }
}

pub fn kernel_desired(policy: &NodePolicy) -> Result<KernelDesired> {
    let mut enabled: Vec<_> = policy
        .outbounds
        .iter()
        .filter(|outbound| outbound.enabled)
        .collect();
    enabled.sort_by(|left, right| left.id.cmp(&right.id));

    let mut links = Vec::new();
    let mut targets: BTreeMap<String, RouteTarget> = BTreeMap::new();
    let mut tables = 0u32;
    for outbound in enabled {
        if outbound.protocol == "direct" {
            targets.insert(outbound.id.clone(), RouteTarget::Direct);
            continue;
        }
        let settings: KernelOutboundSettings = serde_json::from_str(&outbound.settings)
            .with_context(|| {
                format!(
                    "parsing kernel settings for outbound {} ({})",
                    outbound.id, outbound.name
                )
            })?;
        if settings.device.trim().is_empty() {
            bail!(
                "outbound {} needs a kernel `device` in its settings",
                outbound.id
            );
        }
        let table = OUTBOUND_TABLE_BASE
            .checked_add(tables)
            .context("too many outbounds")?;
        tables += 1;
        targets.insert(outbound.id.clone(), RouteTarget::Table(table));
        links.push(OutboundLink {
            id: outbound.id.clone(),
            table,
            interface: settings.device,
            gateway: settings.gateway,
        });
    }

    let mut routes = Vec::new();
    let mut mark_targets: BTreeMap<u64, RouteTarget> = BTreeMap::new();
    for route in &policy.routes {
        if group_marked_route(policy, route) {
            continue;
        }
        let target = if route.blackhole {
            RouteTarget::Blackhole
        } else {
            targets
                .get(&route.outbound_id)
                .copied()
                .unwrap_or(RouteTarget::Blackhole)
        };
        match mark_targets.get(&route.fwmark) {
            Some(existing) if existing != &target => bail!(
                "route mark {} has conflicting targets {:?} and {:?}",
                route.fwmark,
                existing,
                target
            ),
            Some(_) => {}
            None => {
                mark_targets.insert(route.fwmark, target);
                routes.push(MarkRoute {
                    fwmark: route.fwmark,
                    target,
                });
            }
        }
    }

    // Authenticated native proxy sessions carry a private mark derived from
    // the subscription route mark. Install it even for blackholed routes so
    // in-flight sockets are dropped before their session is closed.
    let proxy_inbounds: BTreeSet<&str> = policy
        .inbounds
        .iter()
        .filter(|inbound| matches!(inbound.protocol.as_str(), "socks" | "http" | "mixed"))
        .map(|inbound| inbound.id.as_str())
        .collect();
    for route in &policy.routes {
        let Some(inbound_id) = route.inbound_id.as_deref() else {
            continue;
        };
        if !proxy_inbounds.contains(inbound_id) {
            continue;
        }
        let Some(mark) = proxy_mark(route.fwmark) else {
            continue;
        };
        let target = if route.blackhole {
            RouteTarget::Blackhole
        } else {
            targets
                .get(&route.outbound_id)
                .copied()
                .unwrap_or(RouteTarget::Blackhole)
        };
        match mark_targets.get(&mark) {
            Some(existing) if existing != &target => bail!(
                "proxy mark {mark} has conflicting targets {:?} and {:?}",
                existing,
                target
            ),
            Some(_) => {}
            None => {
                mark_targets.insert(mark, target);
                routes.push(MarkRoute {
                    fwmark: mark,
                    target,
                });
            }
        }
    }

    // Process-global cores (Shadowsocks) mark their outbound sockets with a
    // group fwmark instead of per-subscription marks.
    for group in &policy.groups {
        if group.fwmark == 0 {
            continue;
        }
        let target = targets
            .get(&group.outbound_id)
            .copied()
            .unwrap_or(RouteTarget::Blackhole);
        match mark_targets.get(&group.fwmark) {
            Some(existing) if existing != &target => bail!(
                "group mark {} has conflicting targets {:?} and {:?}",
                group.fwmark,
                existing,
                target
            ),
            Some(_) => {}
            None => {
                mark_targets.insert(group.fwmark, target);
                routes.push(MarkRoute {
                    fwmark: group.fwmark,
                    target,
                });
            }
        }
    }

    // Reserved target for disabled or route-less tunnel users. It is only
    // installed when a source actually needs it.
    if let Some(existing) = mark_targets.insert(DISABLED_MARK, RouteTarget::Blackhole)
        && existing != RouteTarget::Blackhole
    {
        bail!(
            "reserved disabled mark {DISABLED_MARK} conflicts with target {:?}",
            existing
        );
    }
    let sources = source_marks(policy, &mark_targets)?;
    if sources.iter().any(|source| source.fwmark == DISABLED_MARK)
        && !routes.iter().any(|route| route.fwmark == DISABLED_MARK)
    {
        routes.push(MarkRoute {
            fwmark: DISABLED_MARK,
            target: RouteTarget::Blackhole,
        });
    }
    Ok(KernelDesired {
        outbounds: links,
        routes,
        sources,
        tunnels: tunnel_devices(policy),
    })
}

/// Devices created by tunnel inbounds, plus the client subnet that needs
/// source NAT when the route leaves through a direct outbound.
fn tunnel_devices(policy: &NodePolicy) -> Vec<TunnelDevice> {
    let mut devices: BTreeMap<String, Option<String>> = BTreeMap::new();
    for inbound in policy.inbounds.iter().filter(|inbound| inbound.enabled) {
        let groups: Vec<_> = policy
            .groups
            .iter()
            .filter(|group| group.inbound_id == inbound.id)
            .collect();
        match inbound.protocol.as_str() {
            "openvpn" => {
                let settings: TunnelSettings =
                    serde_json::from_str(&inbound.settings).unwrap_or_default();
                if groups.is_empty() {
                    let device = settings.dev.trim();
                    if !device.is_empty() {
                        devices.insert(device.to_owned(), ipv4_network(&settings.server));
                    }
                } else {
                    for group in groups {
                        devices.insert(format!("tun{}", group.port), ipv4_network(&group.address));
                    }
                }
            }
            "wireguard" => {
                let settings: TunnelSettings =
                    serde_json::from_str(&inbound.settings).unwrap_or_default();
                if groups.is_empty() {
                    if !settings.interface.address.trim().is_empty() {
                        devices.insert(
                            "wireguard".into(),
                            ipv4_network(&settings.interface.address),
                        );
                    }
                } else {
                    for group in groups {
                        devices.insert(
                            format!("sheedwg{}", group.port),
                            ipv4_network(&group.address),
                        );
                    }
                }
            }
            "amneziawg" => {
                let settings: TunnelSettings =
                    serde_json::from_str(&inbound.settings).unwrap_or_default();
                if !settings.interface.address.trim().is_empty() {
                    devices.insert(
                        "amneziawg".into(),
                        ipv4_network(&settings.interface.address),
                    );
                }
            }
            _ => {}
        }
    }
    devices
        .into_iter()
        .map(|(device, subnet)| TunnelDevice { device, subnet })
        .collect()
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
struct TunnelSettings {
    dev: String,
    server: String,
    interface: TunnelInterface,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
struct TunnelInterface {
    address: String,
}

/// Normalize `10.8.0.1/24`, `10.8.0.0 255.255.255.0`, or `10.8.0.0/24` to a
/// network CIDR. Returns `None` for empty or malformed values.
fn ipv4_network(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let (address, mask) = match value.split_once('/') {
        Some((address, prefix)) => {
            let prefix: u8 = prefix.trim().parse().ok()?;
            if prefix > 32 {
                return None;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (address.trim().parse::<std::net::Ipv4Addr>().ok()?, mask)
        }
        None => {
            let mut parts = value.split_whitespace();
            let address: std::net::Ipv4Addr = parts.next()?.parse().ok()?;
            let mask: std::net::Ipv4Addr = parts.next()?.parse().ok()?;
            if parts.next().is_some() {
                return None;
            }
            (address, u32::from(mask))
        }
    };
    let prefix = mask.leading_ones() as u8;
    if mask
        != (if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        })
    {
        return None;
    }
    let network = u32::from(address) & mask;
    Some(format!("{}/{}", std::net::Ipv4Addr::from(network), prefix))
}

/// A non-blackholed route whose users share a group mark.
fn group_marked_route(policy: &NodePolicy, route: &crate::control::PolicyRoute) -> bool {
    if route.blackhole {
        return false;
    }
    let Some(inbound_id) = route.inbound_id.as_deref() else {
        return false;
    };
    let Some(inbound) = policy
        .inbounds
        .iter()
        .find(|inbound| inbound.id == inbound_id)
    else {
        return false;
    };
    if !matches!(
        inbound.protocol.as_str(),
        "wireguard" | "openvpn" | "shadowsocks" | "hysteria2" | "trojan"
    ) {
        return false;
    }
    policy.groups.iter().any(|group| {
        group.fwmark != 0
            && group.inbound_id == inbound_id
            && group.outbound_id == route.outbound_id
    })
}

fn source_marks(
    policy: &NodePolicy,
    mark_targets: &BTreeMap<u64, RouteTarget>,
) -> Result<Vec<SourceMark>> {
    let mut specific: BTreeMap<(&str, u64), &crate::control::PolicyRoute> = BTreeMap::new();
    let mut default: BTreeMap<u64, &crate::control::PolicyRoute> = BTreeMap::new();
    for route in &policy.routes {
        match route.inbound_id.as_deref() {
            Some(inbound_id) => {
                specific.insert((inbound_id, route.subscription_id), route);
            }
            None => {
                default.insert(route.subscription_id, route);
            }
        }
    }

    let mut seen: BTreeMap<IpAddr, u64> = BTreeMap::new();
    // Active users first. They win over stale disabled/retired entries.
    for inbound in policy.inbounds.iter().filter(|inbound| inbound.enabled) {
        for user in inbound.users.iter().filter(|user| user.enabled) {
            let route = specific
                .get(&(inbound.id.as_str(), user.subscription_id))
                .copied()
                .or_else(|| default.get(&user.subscription_id).copied());
            let Some(route) = route else {
                continue;
            };
            let group_mark = if route.blackhole {
                None
            } else {
                policy
                    .groups
                    .iter()
                    .find(|group| {
                        group.fwmark != 0
                            && group.inbound_id == inbound.id
                            && group.outbound_id == route.outbound_id
                    })
                    .map(|group| group.fwmark)
            };
            let mut mark = group_mark.unwrap_or(route.fwmark);
            if !mark_targets.contains_key(&mark) {
                mark = DISABLED_MARK;
            }
            for address in credential_addresses(&user.credentials)? {
                match seen.get(&address) {
                    Some(existing) if *existing != mark => bail!(
                        "tunnel address {address} maps to conflicting marks {existing} and {mark}"
                    ),
                    Some(_) => {}
                    None => {
                        seen.insert(address, mark);
                    }
                }
            }
        }
    }
    // Disabled users, users in a disabled inbound, and enabled users with no
    // route are fail-closed to the reserved disabled mark. This keeps an
    // existing tunnel session from falling through to the main table.
    for inbound in &policy.inbounds {
        for user in &inbound.users {
            let route = specific
                .get(&(inbound.id.as_str(), user.subscription_id))
                .copied()
                .or_else(|| default.get(&user.subscription_id).copied());
            if inbound.enabled && user.enabled && route.is_some() {
                continue;
            }
            for address in credential_addresses(&user.credentials)? {
                seen.entry(address).or_insert(DISABLED_MARK);
            }
        }
    }
    Ok(seen
        .into_iter()
        .map(|(address, fwmark)| SourceMark { address, fwmark })
        .collect())
}

/// Keep recently removed tunnel sources pointed at the disabled mark for a
/// grace period. Protocol-level kills should finish inside this window.
pub(crate) fn merge_retired_sources(
    desired: &mut KernelDesired,
    previous: &[SourceMark],
    retired: &mut BTreeMap<IpAddr, Instant>,
    now: Instant,
) {
    retired.retain(|_, expires| *expires > now);
    let active: BTreeSet<IpAddr> = desired
        .sources
        .iter()
        .map(|source| source.address)
        .collect();
    for address in &active {
        retired.remove(address);
    }
    for source in previous {
        if source.fwmark != DISABLED_MARK && !active.contains(&source.address) {
            retired
                .entry(source.address)
                .or_insert(now + RETIRED_SOURCE_TTL);
        }
    }
    let existing: BTreeSet<IpAddr> = desired
        .sources
        .iter()
        .map(|source| source.address)
        .collect();
    let mut added = false;
    for address in retired.keys() {
        if !existing.contains(address) {
            desired.sources.push(SourceMark {
                address: *address,
                fwmark: DISABLED_MARK,
            });
            added = true;
        }
    }
    if added
        && !desired
            .routes
            .iter()
            .any(|route| route.fwmark == DISABLED_MARK)
    {
        desired.routes.push(MarkRoute {
            fwmark: DISABLED_MARK,
            target: RouteTarget::Blackhole,
        });
    }
}

fn credential_addresses(credentials: &str) -> Result<BTreeSet<IpAddr>> {
    let value: serde_json::Value =
        serde_json::from_str(credentials).context("parsing user credentials")?;
    let mut addresses = BTreeSet::new();
    for key in ["allowed_ips", "address", "ip", "local_address"] {
        let Some(text) = value.get(key).and_then(serde_json::Value::as_str) else {
            continue;
        };
        for entry in text.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let address = entry.split('/').next().unwrap_or(entry);
            if let Ok(address) = address.parse::<IpAddr>() {
                addresses.insert(address);
            }
        }
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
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
            route.fwmark == 10_000_000 + 8388
                && route.target == RouteTarget::Table(OUTBOUND_TABLE_BASE)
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
        assert!(desired.sources.iter().any(|source| {
            source.fwmark == 1_000_000 && source.address.to_string() == "10.66.0.2"
        }));
        assert!(
            desired.routes.iter().any(|route| {
                route.fwmark == 1_000_000 && route.target == RouteTarget::Blackhole
            })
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
        assert!(desired.routes.iter().any(|route| {
            route.fwmark == DISABLED_MARK && route.target == RouteTarget::Blackhole
        }));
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
        assert!(desired.routes.iter().any(|route| {
            route.fwmark == DISABLED_MARK && route.target == RouteTarget::Blackhole
        }));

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
}
