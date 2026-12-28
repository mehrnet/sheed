//! Data-plane usage handling.

use super::*;
use std::net::IpAddr;

fn add_wireguard_usage(
    applier: &mut WireGuardApplier,
    keys: &BTreeMap<String, u64>,
    raw: &mut BTreeMap<u64, u64>,
    endpoints: &mut BTreeMap<u64, IpAddr>,
) {
    let Ok(peers) = applier.peer_dump() else {
        return;
    };
    for (public_key, peer) in peers {
        let Some(subscription_id) = keys.get(&public_key) else {
            continue;
        };
        let entry = raw.entry(*subscription_id).or_insert(0);
        *entry = entry.saturating_add(peer.rx.saturating_add(peer.tx));
        if let Some(endpoint) = peer.endpoint {
            endpoints.insert(*subscription_id, endpoint);
        }
    }
}

/// Fold core-side counters into monotonic per-subscription totals and return
/// the positive deltas observed in this sample.
///
/// The first observation for a subscription only records the baseline. Both
/// OpenVPN status and WireGuard peer counters are cumulative and can survive a
/// node restart, so billing the first value would charge usage that was
/// already reported before the restart.
pub(super) fn accumulate_tunnel_usage_with_deltas(
    totals: &mut BTreeMap<u64, u64>,
    last: &mut BTreeMap<u64, u64>,
    raw: BTreeMap<u64, u64>,
    seed_first: bool,
) -> BTreeMap<u64, u64> {
    let mut deltas = BTreeMap::new();
    for (subscription_id, current) in raw {
        let Some(previous) = last.get(&subscription_id).copied() else {
            last.insert(subscription_id, current);
            if seed_first {
                continue;
            }
            let entry = totals.entry(subscription_id).or_insert(0);
            *entry = entry.saturating_add(current);
            if current > 0 {
                deltas.insert(subscription_id, current);
            }
            continue;
        };
        let delta = if current >= previous {
            current - previous
        } else {
            // A counter reset means the tunnel process restarted; the new
            // value is usage from zero.
            current
        };
        let entry = totals.entry(subscription_id).or_insert(0);
        *entry = entry.saturating_add(delta);
        if delta > 0 {
            deltas.insert(subscription_id, delta);
        }
        last.insert(subscription_id, current);
    }
    deltas
}

pub(super) fn accumulate_tunnel_usage(
    totals: &mut BTreeMap<u64, u64>,
    last: &mut BTreeMap<u64, u64>,
    raw: BTreeMap<u64, u64>,
    seed_first: bool,
) {
    let _ = accumulate_tunnel_usage_with_deltas(totals, last, raw, seed_first);
}

fn read_openvpn_usage(
    path: &Path,
    users: &BTreeMap<String, u64>,
    raw: &mut BTreeMap<u64, u64>,
    endpoints: &mut BTreeMap<u64, IpAddr>,
) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    for line in text.lines() {
        let Some((username, ip, rx, tx)) = openvpn_client_observation(line) else {
            continue;
        };
        let Some(subscription_id) = users.get(username) else {
            continue;
        };
        let entry = raw.entry(*subscription_id).or_insert(0);
        *entry = entry.saturating_add(rx.saturating_add(tx));
        if let Some(ip) = ip {
            endpoints.insert(*subscription_id, ip);
        }
    }
}

pub(super) fn add_openvpn_usage(
    path: &Path,
    users: &BTreeMap<String, u64>,
    raw: &mut BTreeMap<u64, u64>,
) {
    let mut endpoints = BTreeMap::new();
    read_openvpn_usage(path, users, raw, &mut endpoints);
}

fn parse_openvpn_endpoint(value: &str) -> Option<IpAddr> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if let Ok(address) = value.parse::<std::net::SocketAddr>() {
        return Some(address.ip());
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Some(ip);
    }
    let (host, _) = value.rsplit_once(':')?;
    host.trim_matches(['[', ']']).parse().ok()
}

/// Parse one client row from an OpenVPN status file, including the observed
/// real client address when present.
pub(super) fn openvpn_client_observation(
    line: &str,
) -> Option<(&str, Option<IpAddr>, u64, u64)> {
    if let Some(rest) = line.strip_prefix("CLIENT_LIST,") {
        // CLIENT_LIST,Common Name,Real Address,Virtual Address,
        // Virtual IPv6 Address,Bytes Received,Bytes Sent,...
        let fields: Vec<&str> = rest.split(',').collect();
        if fields.len() < 6 {
            return None;
        }
        let rx = fields[4].trim().parse::<u64>().ok()?;
        let tx = fields[5].trim().parse::<u64>().ok()?;
        return Some((
            fields[0].trim(),
            parse_openvpn_endpoint(fields[1]),
            rx,
            tx,
        ));
    }
    // Version 1: Common Name,Real Address,Bytes Received,Bytes Sent,...
    let fields: Vec<&str> = line.split(',').collect();
    if fields.len() < 5 {
        return None;
    }
    let username = fields[0].trim();
    if username.is_empty() || username.eq_ignore_ascii_case("Common Name") {
        return None;
    }
    let rx = fields[2].trim().parse::<u64>().ok()?;
    let tx = fields[3].trim().parse::<u64>().ok()?;
    Some((
        username,
        parse_openvpn_endpoint(fields[1]),
        rx,
        tx,
    ))
}

/// Parse one client row from an OpenVPN status file.
///
/// OpenVPN writes status version 1 by default (`Common Name,Real Address,...`)
/// and version 2/3 when `status-version` is set (`CLIENT_LIST,...`). Accept
/// both so billing does not depend on which format the running server uses.
pub(super) fn openvpn_client_usage(line: &str) -> Option<(&str, u64, u64)> {
    openvpn_client_observation(line).map(|(username, _, rx, tx)| (username, rx, tx))
}

pub(super) fn add_openvpn_status(path: &Path, total: &mut (u64, u64)) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    for line in text.lines() {
        let Some((_, received, sent)) = openvpn_client_usage(line) else {
            continue;
        };
        total.0 = total.0.saturating_add(received);
        total.1 = total.1.saturating_add(sent);
    }
}
pub(super) fn add_peer_bytes(applier: &mut WireGuardApplier, total: &mut (u64, u64)) {
    if let Ok(transfer) = applier.peer_transfer() {
        for (rx, tx) in transfer.values() {
            total.0 = total.0.saturating_add(*rx);
            total.1 = total.1.saturating_add(*tx);
        }
    }
}

impl Projection {
    /// Shared per-subscription WG/OpenVPN usage for the node meter.
    pub fn tunnel_usage(&self) -> Arc<Mutex<BTreeMap<u64, u64>>> {
        self.tunnel_usage.clone()
    }
    /// Refresh per-subscription usage from WireGuard peer dumps and OpenVPN
    /// status files. Counters reset when an interface/process restarts, so the
    /// node accumulates deltas and keeps a monotonic total.
    pub(super) fn refresh_tunnel_usage(&mut self, now: u64) {
        let Some(set) = self.inbounds.as_ref() else {
            return;
        };
        let mut wg_keys: BTreeMap<String, u64> = BTreeMap::new();
        let mut awg_keys: BTreeMap<String, u64> = BTreeMap::new();
        let mut ovpn_users: BTreeMap<String, u64> = BTreeMap::new();
        for inbound in &set.inbounds {
            match inbound.protocol.as_str() {
                // AmneziaWG still uses per-subscription kernel marks, so it is
                // intentionally excluded from billing here to avoid
                // double-counting. Its peer dump is still useful evidence.
                "wireguard" | "amneziawg" => {
                    for user in inbound.users.iter().filter(|user| user.enabled) {
                        let Ok(credentials) =
                            serde_json::from_str::<WireGuardCredentials>(&user.credentials)
                        else {
                            continue;
                        };
                        if inbound.protocol == "wireguard" {
                            wg_keys.insert(credentials.public_key, user.subscription_id);
                        } else {
                            awg_keys.insert(credentials.public_key, user.subscription_id);
                        }
                    }
                }
                "openvpn" => {
                    for user in inbound.users.iter().filter(|user| user.enabled) {
                        let Ok(value) =
                            serde_json::from_str::<serde_json::Value>(&user.credentials)
                        else {
                            continue;
                        };
                        if let Some(username) = value
                            .get("username")
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim)
                            .filter(|name| !name.is_empty())
                        {
                            ovpn_users.insert(username.to_owned(), user.subscription_id);
                        }
                    }
                }
                _ => {}
            }
        }

        let mut wireguard_raw: BTreeMap<u64, u64> = BTreeMap::new();
        let mut wireguard_endpoints: BTreeMap<u64, IpAddr> = BTreeMap::new();
        if !wg_keys.is_empty() {
            if let Some(applier) = &mut self.applier {
                add_wireguard_usage(
                    applier,
                    &wg_keys,
                    &mut wireguard_raw,
                    &mut wireguard_endpoints,
                );
            }
            for group in self.wireguard_groups.values_mut() {
                if let Some(applier) = &mut group.applier {
                    add_wireguard_usage(
                        applier,
                        &wg_keys,
                        &mut wireguard_raw,
                        &mut wireguard_endpoints,
                    );
                }
            }
        }
        let mut amneziawg_raw: BTreeMap<u64, u64> = BTreeMap::new();
        let mut amneziawg_endpoints: BTreeMap<u64, IpAddr> = BTreeMap::new();
        if !awg_keys.is_empty()
            && let Some(applier) = &mut self.amneziawg_applier
        {
            add_wireguard_usage(
                applier,
                &awg_keys,
                &mut amneziawg_raw,
                &mut amneziawg_endpoints,
            );
        }
        let mut openvpn_raw: BTreeMap<u64, u64> = BTreeMap::new();
        let mut openvpn_endpoints: BTreeMap<u64, IpAddr> = BTreeMap::new();
        if !ovpn_users.is_empty() {
            read_openvpn_usage(
                &self.openvpn_config_path.with_extension("status.log"),
                &ovpn_users,
                &mut openvpn_raw,
                &mut openvpn_endpoints,
            );
            for group in self.openvpn_groups.values() {
                read_openvpn_usage(
                    &group.config_path.with_extension("status.log"),
                    &ovpn_users,
                    &mut openvpn_raw,
                    &mut openvpn_endpoints,
                );
            }
        }

        // WireGuard peer counters survive a node restart, so the first
        // observation seeds their baseline. OpenVPN counters restart with the
        // supervised process, so their first observation is real usage.
        let wireguard_deltas = accumulate_tunnel_usage_with_deltas(
            &mut self.tunnel_totals,
            &mut self.wireguard_last,
            wireguard_raw,
            true,
        );
        let openvpn_deltas = accumulate_tunnel_usage_with_deltas(
            &mut self.tunnel_totals,
            &mut self.openvpn_last,
            openvpn_raw,
            false,
        );
        let mut amneziawg_totals = BTreeMap::new();
        let amneziawg_deltas = accumulate_tunnel_usage_with_deltas(
            &mut amneziawg_totals,
            &mut self.amneziawg_last,
            amneziawg_raw,
            true,
        );
        for (subscription_id, ip) in &wireguard_endpoints {
            let bytes = wireguard_deltas
                .get(subscription_id)
                .copied()
                .unwrap_or(0);
            self.observation_tracker.observe(
                *subscription_id,
                "wireguard",
                *ip,
                bytes,
                now,
            );
        }
        for (subscription_id, ip) in &amneziawg_endpoints {
            let bytes = amneziawg_deltas
                .get(subscription_id)
                .copied()
                .unwrap_or(0);
            self.observation_tracker.observe(
                *subscription_id,
                "amneziawg",
                *ip,
                bytes,
                now,
            );
        }
        for (subscription_id, ip) in &openvpn_endpoints {
            let bytes = openvpn_deltas
                .get(subscription_id)
                .copied()
                .unwrap_or(0);
            self.observation_tracker.observe(
                *subscription_id,
                "openvpn",
                *ip,
                bytes,
                now,
            );
        }
        if let Ok(mut shared) = self.tunnel_usage.lock() {
            *shared = self.tunnel_totals.clone();
        }
    }
    /// Health, session count, and authentication failures for every active core.
    pub fn core_metrics(&mut self, now_ms: u64) -> Vec<CoreMetrics> {
        let now = now_ms / 1000;
        self.refresh_tunnel_usage(now);
        let kinds = self.kinds.clone();
        let mut out = Vec::with_capacity(kinds.len());
        for kind in kinds {
            let (rx_bytes, tx_bytes) = match kind {
                DataPlaneKind::Wireguard => self.wireguard_peer_bytes(false),
                DataPlaneKind::Amneziawg => self.wireguard_peer_bytes(true),
                DataPlaneKind::Openvpn => self.openvpn_status_bytes(),
                _ => (0, 0),
            };
            let requests = 0u64;
            let (running, sessions) = match kind {
                DataPlaneKind::Wireguard => match self.applier.as_mut() {
                    Some(applier) => (applier.is_up(), applier.active_peers(now, 180).unwrap_or(0)),
                    None => (false, 0),
                },
                DataPlaneKind::Amneziawg => match self.amneziawg_applier.as_mut() {
                    Some(applier) => (applier.is_up(), applier.active_peers(now, 180).unwrap_or(0)),
                    None => (false, 0),
                },
                DataPlaneKind::Openvpn => (
                    self.openvpn_process
                        .as_mut()
                        .is_some_and(ProcessSupervisor::is_running)
                        || self.openvpn_groups.values_mut().any(|group| {
                            group
                                .process
                                .as_mut()
                                .is_some_and(ProcessSupervisor::is_running)
                        }),
                    self.configured_users(&["openvpn"]),
                ),
                DataPlaneKind::L2tp => (
                    self.l2tp_process
                        .as_mut()
                        .is_some_and(ProcessSupervisor::is_running),
                    self.configured_users(&["l2tp", "l2tp-ipsec"]),
                ),
                DataPlaneKind::Ikev2 => (
                    self.strongswan_process
                        .as_mut()
                        .is_some_and(ProcessSupervisor::is_running),
                    self.configured_users(&["ikev2"]),
                ),
                DataPlaneKind::Shadowsocks => (
                    self.shadowsocks_process
                        .as_mut()
                        .is_some_and(ProcessSupervisor::is_running)
                        || self.shadowsocks_groups.values_mut().any(|group| {
                            group
                                .process
                                .as_mut()
                                .is_some_and(ProcessSupervisor::is_running)
                        })
                        || self.shadowsocks_ws_groups.values_mut().any(|group| {
                            group
                                .process
                                .as_mut()
                                .is_some_and(ProcessSupervisor::is_running)
                                && group
                                    .transport_process
                                    .as_mut()
                                    .is_some_and(ProcessSupervisor::is_running)
                        }),
                    self.configured_users(&["shadowsocks"]),
                ),
                DataPlaneKind::Hysteria2 => {
                    let running = self.hysteria2_groups.values_mut().any(|group| {
                        group
                            .process
                            .as_mut()
                            .is_some_and(ProcessSupervisor::is_running)
                    });
                    (running, self.configured_users(&["hysteria2"]))
                }
                DataPlaneKind::Trojan => {
                    let running = self.trojan_groups.values_mut().any(|group| {
                        group
                            .process
                            .as_mut()
                            .is_some_and(ProcessSupervisor::is_running)
                    });
                    (running, self.configured_users(&["trojan"]))
                }
                DataPlaneKind::Proxy => (
                    !self.proxy_groups.is_empty(),
                    self.configured_users(&["socks", "http", "mixed"]),
                ),
                DataPlaneKind::None => (false, 0),
            };
            let auth_failures = self
                .core_logs
                .get_mut(&kind)
                .map(|logs| {
                    logs.iter_mut()
                        .map(LogTail::scan)
                        .fold(0u64, u64::saturating_add)
                })
                .unwrap_or(0);
            out.push(CoreMetrics {
                core: kind.as_str().to_owned(),
                running,
                sessions,
                rx_bytes,
                tx_bytes,
                drops: 0,
                requests,
                auth_failures,
            });
        }
        out
    }
    pub(super) fn configured_users(&self, protocols: &[&str]) -> u64 {
        self.inbounds
            .as_ref()
            .map(|set| {
                set.inbounds
                    .iter()
                    .filter(|inbound| {
                        inbound.enabled && protocols.contains(&inbound.protocol.as_str())
                    })
                    .flat_map(|inbound| inbound.users.iter())
                    .filter(|user| user.enabled)
                    .count() as u64
            })
            .unwrap_or(0)
    }
    /// Aggregate `rx` and `tx` bytes from OpenVPN status files.
    pub(super) fn openvpn_status_bytes(&self) -> (u64, u64) {
        let mut total = (0u64, 0u64);
        add_openvpn_status(
            &self.openvpn_config_path.with_extension("status.log"),
            &mut total,
        );
        for group in self.openvpn_groups.values() {
            add_openvpn_status(&group.config_path.with_extension("status.log"), &mut total);
        }
        total
    }
    /// Aggregate `rx` and `tx` bytes across WireGuard/AmneziaWG peers.
    pub(super) fn wireguard_peer_bytes(&mut self, amnezia: bool) -> (u64, u64) {
        let mut total = (0u64, 0u64);
        if amnezia {
            if let Some(applier) = &mut self.amneziawg_applier {
                add_peer_bytes(applier, &mut total);
            }
            return total;
        }
        for group in self.wireguard_groups.values_mut() {
            if let Some(applier) = &mut group.applier {
                add_peer_bytes(applier, &mut total);
            }
        }
        if let Some(applier) = &mut self.applier {
            add_peer_bytes(applier, &mut total);
        }
        total
    }
}
