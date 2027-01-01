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
        "wireguard"
            | "openvpn"
            | "shadowsocks"
            | "hysteria2"
            | "trojan"
            | "vless"
            | "vmess"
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
            let group = policy.groups.iter().find(|group| {
                group.inbound_id == inbound.id && group.outbound_id == route.outbound_id
            });
            let group_mark = if route.blackhole {
                None
            } else {
                group
                    .filter(|group| group.fwmark != 0)
                    .map(|group| group.fwmark)
            };
            let mut mark = group_mark.unwrap_or(route.fwmark);
            if !mark_targets.contains_key(&mark) {
                mark = DISABLED_MARK;
            }
            for address in credential_addresses(&user.credentials, inbound, group)? {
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
        let groups: Vec<_> = policy
            .groups
            .iter()
            .filter(|group| group.inbound_id == inbound.id)
            .collect();
        for user in &inbound.users {
            let route = specific
                .get(&(inbound.id.as_str(), user.subscription_id))
                .copied()
                .or_else(|| default.get(&user.subscription_id).copied());
            if inbound.enabled && user.enabled && route.is_some() {
                continue;
            }
            if groups.is_empty() {
                for address in credential_addresses(&user.credentials, inbound, None)? {
                    seen.entry(address).or_insert(DISABLED_MARK);
                }
            } else {
                for group in &groups {
                    for address in credential_addresses(&user.credentials, inbound, Some(group))? {
                        seen.entry(address).or_insert(DISABLED_MARK);
                    }
                }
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

fn remap_credential_entry(
    inbound: &crate::control::InboundSpec,
    group: Option<&crate::control::ListenerGroup>,
    entry: &str,
) -> String {
    let Some(group) = group.filter(|group| !group.address.trim().is_empty()) else {
        return entry.to_owned();
    };
    let Ok(settings) = serde_json::from_str::<TunnelSettings>(&inbound.settings) else {
        return entry.to_owned();
    };
    match inbound.protocol.as_str() {
        "wireguard" | "amneziawg" => {
            let base = settings.interface.address.trim();
            if base.is_empty() {
                return entry.to_owned();
            }
            crate::address::remap_allowed_ips(entry, base, &group.address)
        }
        "openvpn" => {
            let base = settings.server.trim();
            if base.is_empty() {
                return entry.to_owned();
            }
            if let Some((host, prefix)) = entry.split_once('/') {
                let remapped = crate::address::remap_ipv4_host(host, base, &group.address);
                format!("{remapped}/{prefix}")
            } else {
                crate::address::remap_ipv4_host(entry, base, &group.address)
            }
        }
        _ => entry.to_owned(),
    }
}

fn credential_addresses(
    credentials: &str,
    inbound: &crate::control::InboundSpec,
    group: Option<&crate::control::ListenerGroup>,
) -> Result<BTreeSet<IpAddr>> {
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
            let remapped = remap_credential_entry(inbound, group, entry);
            let address = remapped.split('/').next().unwrap_or(&remapped);
            if let Ok(address) = address.parse::<IpAddr>() {
                addresses.insert(address);
            }
        }
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests;
