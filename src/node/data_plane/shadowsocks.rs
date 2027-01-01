//! Data-plane shadowsocks handling.

use super::*;

pub(super) fn render_shadowsocks(
    set: &InboundSet,
    users_dir: &Path,
    api: &str,
    api_secret: &str,
) -> Result<Option<ShadowsocksRendered>> {
    let mut servers = Vec::new();
    let mut stores = Vec::new();
    let mut maps = Vec::new();
    let mut signature = String::new();
    let mut users_signature = String::new();
    for inbound in set.inbounds.iter().filter(|inbound| {
        inbound.protocol == "shadowsocks"
            && inbound.enabled
            && !crate::xray_config::uses_xray_engine_str(&inbound.protocol, &inbound.settings)
    }) {
        let settings: serde_json::Value = serde_json::from_str(&inbound.settings)
            .with_context(|| format!("parsing Shadowsocks settings for {}", inbound.id))?;
        let method = settings
            .get("method")
            .and_then(serde_json::Value::as_str)
            .with_context(|| format!("Shadowsocks inbound {} needs a method", inbound.id))?;
        let port = settings
            .get("port")
            .and_then(serde_json::Value::as_u64)
            .filter(|port| (1..=u16::MAX as u64).contains(port))
            .with_context(|| format!("Shadowsocks inbound {} needs a valid port", inbound.id))?;
        let server_psk = settings
            .get("server_psk")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .with_context(|| format!("Shadowsocks inbound {} needs server_psk", inbound.id))?;
        let mtu = settings
            .get("mtu")
            .and_then(serde_json::Value::as_u64)
            .filter(|mtu| *mtu > 0)
            .unwrap_or(1500);
        let listen = settings
            .get("listen")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim();
        let address = if listen.is_empty() {
            format!(":{port}")
        } else if listen.contains(':') && !listen.starts_with('[') {
            format!("[{listen}]:{port}")
        } else {
            format!("{listen}:{port}")
        };

        let stem = safe_state_stem(&inbound.id);
        let store_path = users_dir.join(format!("{stem}.json"));
        let map_path = users_dir.join(format!("{stem}.map.json"));
        let mut users = serde_json::Map::new();
        let mut user_map = serde_json::Map::new();
        for user in inbound.users.iter().filter(|user| user.enabled) {
            let credentials: ShadowsocksCredentials = serde_json::from_str(&user.credentials)
                .with_context(|| {
                    format!(
                        "parsing Shadowsocks credentials for {}",
                        user.subscription_id
                    )
                })?;
            let username = credentials.username.trim();
            if username.is_empty() {
                bail!("Shadowsocks user {} needs a username", user.subscription_id);
            }
            if credentials.u_psk.trim().is_empty() {
                bail!("Shadowsocks user {username} needs a u_psk");
            }
            users.insert(
                username.to_owned(),
                serde_json::Value::String(credentials.u_psk.trim().to_owned()),
            );
            user_map.insert(
                username.to_owned(),
                serde_json::Value::from(user.subscription_id),
            );
        }
        let store = serde_json::to_string_pretty(&users)
            .with_context(|| format!("encoding Shadowsocks users for {}", inbound.id))?;
        let map = serde_json::to_string_pretty(&user_map)
            .with_context(|| format!("encoding Shadowsocks user map for {}", inbound.id))?;
        signature.push_str(&format!(
            "{}|{}|{}|{}|{}",
            inbound.id, method, address, mtu, server_psk
        ));
        users_signature.push_str(&format!("{}|{}|{}", inbound.id, store, map));
        stores.push((store_path.clone(), store));
        maps.push((map_path, map));
        servers.push(serde_json::json!({
            "name": inbound.id,
            "protocol": method,
            "tcpListeners": [{ "network": "tcp", "address": address }],
            "udpListeners": [{ "network": "udp", "address": address }],
            "mtu": mtu,
            "psk": server_psk,
            "uPSKStorePath": store_path.display().to_string(),
        }));
    }
    if servers.is_empty() {
        return Ok(None);
    }
    let mut api_config = serde_json::json!({
        "enabled": true,
        "listeners": [{ "network": "tcp", "address": api }],
    });
    if !api_secret.trim().is_empty() {
        api_config["secretPath"] = serde_json::Value::String(api_secret.trim().to_owned());
    }
    let config = serde_json::json!({
        "servers": servers,
        "api": api_config,
    });
    let config = serde_json::to_string_pretty(&config).context("encoding shadowsocks-go config")?;
    Ok(Some(ShadowsocksRendered {
        config,
        users: stores,
        maps,
        signature,
        users_signature,
    }))
}
pub(super) fn render_shadowsocks_group(
    inbound: &InboundSpec,
    group: &crate::control::ListenerGroup,
    users: &[&crate::control::InboundUser],
    users_path: &Path,
    api: &str,
    api_secret: &str,
) -> Result<ShadowsocksGroupRendered> {
    let settings: serde_json::Value = serde_json::from_str(&inbound.settings)
        .with_context(|| format!("parsing Shadowsocks settings for {}", inbound.id))?;
    let listen = settings
        .get("listen")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim();
    render_shadowsocks_listener(
        inbound, &settings, group, users, users_path, api, api_secret, listen, group.port,
    )
}

impl Projection {
    pub(super) fn refresh_shadowsocks(&mut self) -> Result<()> {
        let Some(set) = self.inbounds.as_ref() else {
            return Ok(());
        };
        let inbound = set
            .inbounds
            .iter()
            .find(|inbound| {
                inbound.protocol == "shadowsocks"
                    && inbound_ws_transport(inbound).is_none()
                    && !crate::xray_config::uses_xray_engine_str(
                        &inbound.protocol,
                        &inbound.settings,
                    )
            })
            .cloned();
        let Some(inbound) = inbound else {
            self.stop_shadowsocks()?;
            return Ok(());
        };
        if self
            .groups
            .iter()
            .any(|group| group.inbound_id == inbound.id)
        {
            return self.refresh_shadowsocks_grouped(&inbound);
        }
        if self.routes_authoritative {
            // A policy-managed Shadowsocks inbound without a listener group has
            // no open route. Never fall back to the legacy unmarked listener,
            // which would bypass quota and outbound policy.
            self.stop_shadowsocks()?;
            return Ok(());
        }
        let rendered = render_shadowsocks(
            set,
            &self.shadowsocks_users_path,
            &self.shadowsocks_api,
            &self.shadowsocks_api_secret,
        )?;
        let Some(rendered) = rendered else {
            self.stop_shadowsocks()?;
            return Ok(());
        };
        for (path, contents) in &rendered.users {
            write_atomic(path, contents.as_bytes(), true)?;
        }
        for (path, contents) in &rendered.maps {
            write_atomic(path, contents.as_bytes(), true)?;
        }
        write_atomic(
            &self.shadowsocks_config_path,
            rendered.config.as_bytes(),
            true,
        )?;
        let current_users: BTreeMap<String, BTreeMap<String, String>> = rendered
            .users
            .iter()
            .filter_map(|(path, contents)| {
                let server = path.file_stem()?.to_str()?.to_owned();
                let users = serde_json::from_str(contents).ok()?;
                Some((server, users))
            })
            .collect();
        let config_changed =
            self.last_shadowsocks_signature.as_deref() != Some(rendered.signature.as_str());
        let users_changed = self.last_shadowsocks_users_signature.as_deref()
            != Some(rendered.users_signature.as_str());
        let mut kicks = Vec::new();
        if let Some(process) = &mut self.shadowsocks_process {
            if !process.is_running() {
                process.start()?;
            } else if config_changed {
                process.restart()?;
            } else if users_changed {
                // Only the user stores changed. Reload credentials, then kick
                // users that were removed or changed.
                process.signal("USR1")?;
                for (server, previous) in &self.last_shadowsocks_users {
                    let Some(current) = current_users.get(server) else {
                        continue;
                    };
                    let revoked: Vec<String> = previous
                        .iter()
                        .filter(|(username, psk)| current.get(*username) != Some(*psk))
                        .map(|(username, _)| username.clone())
                        .collect();
                    if !revoked.is_empty() {
                        kicks.push(crate::node::shadowsocks_stats::KickRequest {
                            api: self.shadowsocks_api.clone(),
                            secret: self.shadowsocks_api_secret.clone(),
                            server: server.clone(),
                            users: revoked,
                        });
                    }
                }
            }
        }
        self.last_shadowsocks_signature = Some(rendered.signature);
        self.last_shadowsocks_users_signature = Some(rendered.users_signature);
        self.last_shadowsocks_users = current_users;
        crate::node::shadowsocks_stats::spawn_kicks(kicks);
        Ok(())
    }
    pub(super) fn stop_shadowsocks(&mut self) -> Result<()> {
        if let Some(process) = &mut self.shadowsocks_process {
            process.stop()?;
        }
        self.shadowsocks_process = None;
        let _ = fs::remove_file(&self.shadowsocks_config_path);
        self.last_shadowsocks_signature = None;
        self.last_shadowsocks_users_signature = None;
        self.last_shadowsocks_users.clear();
        for (_, mut entry) in std::mem::take(&mut self.shadowsocks_groups) {
            if let Some(process) = &mut entry.process {
                process.stop()?;
            }
            let _ = fs::remove_file(&entry.config_path);
            let _ = fs::remove_file(&entry.users_path);
            let _ = fs::remove_file(&entry.map_path);
        }
        Ok(())
    }
    /// One shadowsocks-go process per `(inbound, outbound)` egress group.
    pub(super) fn refresh_shadowsocks_grouped(&mut self, inbound: &InboundSpec) -> Result<()> {
        if let Some(process) = &mut self.shadowsocks_process {
            process.stop()?;
        }
        self.shadowsocks_process = None;
        let _ = fs::remove_file(&self.shadowsocks_config_path);
        self.last_shadowsocks_signature = None;
        self.last_shadowsocks_users_signature = None;

        let groups: Vec<_> = self
            .groups
            .iter()
            .filter(|group| group.inbound_id == inbound.id)
            .cloned()
            .collect();
        let aux_ports = super::plan::allocate_shadowsocks_aux_ports(self)?;
        let mut next = BTreeMap::new();
        let mut kicks = Vec::new();
        for group in groups {
            let users = self.group_users(inbound, &group);
            if users.is_empty() {
                continue;
            }
            let key = group_key(&group);
            let config_path = self
                .shadowsocks_config_path
                .with_file_name(format!("shadowsocks-{}.json", group.port));
            let users_path = self.shadowsocks_users_path.join(format!(
                "{}-{}.json",
                safe_state_stem(&inbound.id),
                group.port
            ));
            let map_path = users_path.with_extension("map.json");
            let api = aux_ports
                .get(&format!(
                    "{}\u{0}{}\u{0}{}",
                    inbound.id, group.outbound_id, group.port
                ))
                .map(|ports| ports.api.clone())
                .unwrap_or_else(|| self.shadowsocks_api.clone());
            let rendered = render_shadowsocks_group(
                inbound,
                &group,
                &users,
                &users_path,
                &api,
                &self.shadowsocks_api_secret,
            )?;
            write_atomic(&users_path, rendered.users.as_bytes(), true)?;
            write_atomic(&map_path, rendered.map.as_bytes(), true)?;
            write_atomic(&config_path, rendered.config.as_bytes(), true)?;
            let current_users: BTreeMap<String, String> =
                serde_json::from_str(&rendered.users).unwrap_or_default();
            let mut entry = match self.shadowsocks_groups.remove(&key) {
                Some(entry) if entry.config_path == config_path => entry,
                Some(mut entry) => {
                    if let Some(process) = &mut entry.process {
                        process.stop()?;
                    }
                    let _ = fs::remove_file(&entry.config_path);
                    let _ = fs::remove_file(&entry.users_path);
                    let _ = fs::remove_file(&entry.map_path);
                    ShadowsocksGroup {
                        config_path: config_path.clone(),
                        users_path: users_path.clone(),
                        map_path: map_path.clone(),
                        api: api.clone(),
                        server: inbound.id.clone(),
                        process: None,
                        last_signature: None,
                        last_users_signature: None,
                        last_users: BTreeMap::new(),
                    }
                }
                None => ShadowsocksGroup {
                    config_path: config_path.clone(),
                    users_path: users_path.clone(),
                    map_path: map_path.clone(),
                    api: api.clone(),
                    server: inbound.id.clone(),
                    process: None,
                    last_signature: None,
                    last_users_signature: None,
                    last_users: BTreeMap::new(),
                },
            };
            let previous_users = entry.last_users.clone();
            let revoked: Vec<String> = previous_users
                .iter()
                .filter(|(username, psk)| current_users.get(*username) != Some(*psk))
                .map(|(username, _)| username.clone())
                .collect();
            ensure_group_process(self.apply, &mut entry.process, || {
                let mut spec = ProcessSpec::new(
                    "shadowsocks",
                    self.shadowsocks_binary.clone(),
                    config_path.with_file_name(format!("shadowsocks-{}.log", group.port)),
                );
                spec.args = self.shadowsocks_args.clone();
                spec.args.push(config_path.display().to_string());
                spec.workdir = config_path.parent().map(Path::to_path_buf);
                spec
            });
            let signature_changed =
                entry.last_signature.as_deref() != Some(rendered.signature.as_str());
            let users_changed =
                entry.last_users_signature.as_deref() != Some(rendered.users_signature.as_str());
            let restarted = reconcile_group_process(&mut entry.process, signature_changed)?;
            if !restarted
                && users_changed
                && let Some(process) = &mut entry.process
            {
                // Reload credentials, then kick only the users whose
                // credentials were removed or changed. Other users on the
                // shared process keep their TCP and UDP sessions.
                process.signal("USR1")?;
                if !revoked.is_empty() {
                    kicks.push(crate::node::shadowsocks_stats::KickRequest {
                        api: api.clone(),
                        secret: self.shadowsocks_api_secret.clone(),
                        server: inbound.id.clone(),
                        users: revoked.clone(),
                    });
                }
            }
            entry.api = api;
            entry.server = inbound.id.clone();
            entry.last_signature = Some(rendered.signature);
            entry.last_users_signature = Some(rendered.users_signature);
            entry.last_users = current_users;
            next.insert(key, entry);
        }
        for (_, mut entry) in std::mem::take(&mut self.shadowsocks_groups) {
            if let Some(process) = &mut entry.process {
                process.stop()?;
            }
            let _ = fs::remove_file(&entry.config_path);
            let _ = fs::remove_file(&entry.users_path);
            let _ = fs::remove_file(&entry.map_path);
        }
        self.shadowsocks_groups = next;
        crate::node::shadowsocks_stats::spawn_kicks(kicks);
        Ok(())
    }
}
