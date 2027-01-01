use super::*;

impl Projection {
    pub fn last_good(&self) -> Option<&DesiredState> {
        self.last_good.as_ref()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn apply_inbounds(&mut self, set: &InboundSet) -> Result<()> {
        self.inbounds = Some(set.clone());
        self.routes_authoritative = false;
        self.routes.clear();
        self.write()
    }

    pub fn apply_policy(&mut self, policy: &NodePolicy) -> Result<()> {
        let update = plan_policy_update(policy);
        self.inbounds = Some(update.inbounds);
        self.routes = update.routes;
        self.routes_authoritative = true;
        self.outbounds = update.outbounds;
        self.groups = update.groups;
        self.write_checked(true)
    }

    fn write(&mut self) -> Result<()> {
        self.write_checked(false)
    }

    /// Defer data-plane writes while the master replays the assignment set.
    /// Each assignment would otherwise re-render and re-apply every core.
    pub(crate) fn begin_assignments(&mut self) {
        self.deferred_writes = true;
        self.dirty = false;
    }

    pub(crate) fn end_assignments(&mut self) {
        self.deferred_writes = false;
        if !self.dirty {
            return;
        }
        self.dirty = false;
        if let Err(error) = self.write() {
            eprintln!("writing batched data-plane assignments: {error:#}");
        }
    }

    pub(super) fn write_deferred(&mut self) -> Result<()> {
        if self.deferred_writes {
            self.dirty = true;
            Ok(())
        } else {
            self.write()
        }
    }

    /// Apply all selected data-plane protocols and, optionally, outbounds.
    ///
    /// The last-good state and generation advance only when every part of the
    /// apply succeeded. A failed render must never become restart state.
    fn write_checked(&mut self, include_outbounds: bool) -> Result<()> {
        let generation = self.generation.saturating_add(1);
        let DesiredStatePlan { state, json } = plan_desired_state(
            &self.node_id,
            generation,
            unix_time(),
            self.inbounds.as_ref(),
            &self.assignments,
        )?;

        let mut failures = Vec::new();
        if let Some(set) = self.inbounds.as_ref() {
            for inbound in &set.inbounds {
                let configured = self.kinds.iter().copied().find(|kind| {
                    super::validate::inbound_matches_kind(
                        *kind,
                        &inbound.protocol,
                        &inbound.settings,
                    )
                });
                match configured {
                    None => failures.push(format!(
                        "{}: node does not run a core for protocol {}",
                        inbound.id, inbound.protocol
                    )),
                    Some(kind) if !self.available_kinds.contains(&kind) => failures.push(format!(
                        "{}: node core for protocol {} is unavailable",
                        inbound.id, inbound.protocol
                    )),
                    Some(_) => {}
                }
            }
        }
        for kind in self.kinds.clone() {
            if let Err(error) = super::validate::validate_kind(self, kind) {
                failures.push(format!("{}: {error:#}", kind.as_str()));
                continue;
            }
            let result = match kind {
                DataPlaneKind::None => Ok(()),
                DataPlaneKind::Wireguard => self.refresh_wireguard(),
                DataPlaneKind::Amneziawg => self.refresh_amneziawg(),
                DataPlaneKind::Openvpn => self.refresh_openvpn(),
                DataPlaneKind::L2tp => self.refresh_l2tp(),
                DataPlaneKind::Ikev2 => self.refresh_ikev2(),
                DataPlaneKind::Shadowsocks => {
                    self.refresh_shadowsocks()?;
                    shadowsocks_ws::refresh(self)
                }
                DataPlaneKind::Hysteria2 => self.refresh_hysteria2(),
                DataPlaneKind::Trojan => trojan::refresh(self),
                DataPlaneKind::Xray => xray::refresh(self),
                DataPlaneKind::Proxy => self.refresh_proxy(),
            };
            if let Err(error) = result {
                failures.push(format!("{}: {error:#}", kind.as_str()));
            }
        }
        if include_outbounds {
            if let Err(error) = super::validate::validate_outbounds(&self.outbounds) {
                failures.push(format!("outbounds: {error:#}"));
            } else if let Err(error) = self.refresh_outbounds() {
                failures.push(format!("outbounds: {error:#}"));
            }
        }
        if !failures.is_empty() {
            bail!(
                "data-plane refresh failed for {} part(s): {}",
                failures.len(),
                failures.join("; ")
            );
        }

        write_atomic(&self.desired_state_path, &json, false)?;
        self.generation = generation;
        self.last_good = Some(state);
        Ok(())
    }

    fn refresh_outbounds(&mut self) -> Result<()> {
        self.refresh_tunnel_outbounds()?;
        self.refresh_openvpn_outbounds()
    }

    fn refresh_tunnel_outbounds(&mut self) -> Result<()> {
        let desired = plan_tunnel_outbounds(&self.outbounds, &self.outbound_dir)?;

        let mut next = BTreeMap::new();
        for (id, planned) in desired {
            let PlannedTunnelOutbound {
                protocol,
                device,
                config,
                path,
            } = planned;
            let existing = self.outbound_tunnels.remove(&id);
            let mut tunnel = match existing {
                Some(tunnel) if tunnel.protocol == protocol && tunnel.device == device => tunnel,
                Some(mut tunnel) => {
                    if let Some(applier) = &mut tunnel.applier {
                        applier.down(&tunnel.path)?;
                    }
                    let _ = fs::remove_file(&tunnel.path);
                    let applier = if self.apply {
                        Some(tunnel_applier(&protocol, &path)?)
                    } else {
                        None
                    };
                    OutboundTunnel {
                        protocol,
                        device,
                        config: String::new(),
                        path,
                        applier,
                    }
                }
                None => {
                    let applier = if self.apply {
                        Some(tunnel_applier(&protocol, &path)?)
                    } else {
                        None
                    };
                    OutboundTunnel {
                        protocol,
                        device,
                        config: String::new(),
                        path,
                        applier,
                    }
                }
            };
            if tunnel.config != config {
                write_atomic(&tunnel.path, config.as_bytes(), true)?;
                let previous = (!tunnel.config.is_empty()).then_some(tunnel.config.as_str());
                if let Some(applier) = &mut tunnel.applier {
                    applier
                        .sync(&tunnel.path, previous, &config)
                        .with_context(|| {
                            format!("applying outbound tunnel {}", tunnel.path.display())
                        })?;
                }
                tunnel.config = config;
            }
            next.insert(id, tunnel);
        }
        for (_, mut tunnel) in std::mem::take(&mut self.outbound_tunnels) {
            if let Some(applier) = &mut tunnel.applier {
                applier.down(&tunnel.path)?;
            }
            let _ = fs::remove_file(&tunnel.path);
        }
        self.outbound_tunnels = next;
        Ok(())
    }

    /// Native SOCKS5/HTTP/mixed listeners, one per egress group.
    fn refresh_proxy(&mut self) -> Result<()> {
        if !self.kinds.contains(&DataPlaneKind::Proxy) {
            self.stop_proxy();
            return Ok(());
        }
        if !self.apply {
            self.stop_proxy();
            return Ok(());
        }
        let Some(set) = self.inbounds.as_ref() else {
            self.stop_proxy();
            return Ok(());
        };
        let inbounds: Vec<_> = set
            .inbounds
            .iter()
            .filter(|inbound| {
                inbound.enabled
                    && matches!(inbound.protocol.as_str(), "socks" | "http" | "mixed")
                    && !crate::xray_config::uses_xray_engine_str(
                        &inbound.protocol,
                        &inbound.settings,
                    )
            })
            .cloned()
            .collect();
        let mut next = BTreeMap::new();
        for inbound in inbounds {
            let protocol = match inbound.protocol.as_str() {
                "socks" => crate::node::proxy::ProxyProtocol::Socks,
                "http" => crate::node::proxy::ProxyProtocol::Http,
                "mixed" => crate::node::proxy::ProxyProtocol::Mixed,
                _ => continue,
            };
            let settings: serde_json::Value =
                serde_json::from_str(&inbound.settings).unwrap_or_default();
            let listen = settings
                .get("listen")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|listen| !listen.is_empty())
                .unwrap_or("0.0.0.0")
                .to_owned();
            let auth = crate::node::proxy::AuthMode::parse(
                settings.get("auth").and_then(serde_json::Value::as_str),
            );
            let udp = settings
                .get("udp")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            let groups: Vec<_> = self
                .groups
                .iter()
                .filter(|group| group.inbound_id == inbound.id)
                .cloned()
                .collect();
            for group in groups {
                // Auth users are scoped to the group they route through. A
                // blackholed subscription is removed from the auth map, just
                // like the tunnel and Shadowsocks/Hysteria 2 renderers.
                let mut users = BTreeMap::new();
                if auth == crate::node::proxy::AuthMode::UserPass {
                    for user in inbound.users.iter().filter(|user| user.enabled) {
                        let route = self
                            .routes
                            .iter()
                            .find(|route| {
                                route.subscription_id == user.subscription_id
                                    && route.inbound_id.as_deref() == Some(inbound.id.as_str())
                            })
                            .or_else(|| {
                                self.routes.iter().find(|route| {
                                    route.subscription_id == user.subscription_id
                                        && route.inbound_id.is_none()
                                })
                            });
                        let Some(route) = route.filter(|route| {
                            self.route_open(route) && route.outbound_id == group.outbound_id
                        }) else {
                            continue;
                        };
                        let credentials: serde_json::Value =
                            serde_json::from_str(&user.credentials).unwrap_or_default();
                        let username = credentials
                            .get("username")
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim)
                            .unwrap_or_default();
                        let password = credentials
                            .get("password")
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim)
                            .unwrap_or_default();
                        if !username.is_empty() && !password.is_empty() {
                            // Authenticated sessions use a private mark
                            // derived from the subscription route. The group
                            // mark remains the fallback for anonymous
                            // listeners and invalid route marks.
                            let fwmark = crate::node::proxy::proxy_session_mark(route, &group);
                            users.insert(
                                username.to_owned(),
                                crate::node::proxy::ProxyUser {
                                    username: username.to_owned(),
                                    password: password.to_owned(),
                                    subscription_id: user.subscription_id,
                                    fwmark,
                                },
                            );
                        }
                    }
                    if users.is_empty() {
                        continue;
                    }
                }
                let subscriptions: BTreeSet<u64> =
                    users.values().map(|user| user.subscription_id).collect();
                let config = crate::node::proxy::ProxySettings {
                    protocol,
                    listen: listen.clone(),
                    port: group.port,
                    auth,
                    udp,
                    fwmark: u32::try_from(group.fwmark).unwrap_or(0),
                    users: Arc::new(Mutex::new(users.clone())),
                    sessions: crate::node::proxy::SessionRegistry::default(),
                    usage: self.proxy_usage.clone(),
                    observations: Some(self.observation_tracker.clone()),
                };
                let listener_signature = config.listener_signature();
                let users_signature = config.users_signature();
                let key = format!("{}\u{0}{}", inbound.id, group.outbound_id);
                if let Some(mut existing) = self.proxy_groups.remove(&key) {
                    if existing.listener_signature == listener_signature {
                        if existing.users_signature != users_signature
                            && let Some(handle) = existing.handle.as_ref()
                        {
                            // Update auth in place and terminate sessions for
                            // users that are no longer allowed on this group.
                            handle.set_users(users.clone());
                            handle.retain_subscriptions(&subscriptions);
                            existing.users_signature = users_signature;
                        }
                        next.insert(key, existing);
                        continue;
                    }
                    if let Some(handle) = existing.handle {
                        handle.stop();
                    }
                }
                let handle = crate::node::proxy::spawn(config)?;
                next.insert(
                    key,
                    ProxyGroup {
                        listener_signature,
                        users_signature,
                        handle: Some(handle),
                    },
                );
            }
        }
        self.stop_proxy();
        self.proxy_groups = next;
        Ok(())
    }

    fn stop_proxy(&mut self) {
        for (_, group) in std::mem::take(&mut self.proxy_groups) {
            if let Some(handle) = group.handle {
                handle.stop();
            }
        }
    }

    /// Shared per-subscription bytes counted by the native proxy listeners.
    pub fn proxy_usage(&self) -> crate::node::shadowsocks_stats::SharedUsage {
        self.proxy_usage.clone()
    }

    /// Shared collector for source-IP access observation windows.
    pub fn observation_tracker(&self) -> crate::node::observations::ObservationTracker {
        self.observation_tracker.clone()
    }
}
