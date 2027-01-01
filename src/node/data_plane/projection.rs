use super::*;

impl Projection {
    /// Create a projection when the node is configured for a data plane.
    /// `None` means the node stays control-only.
    pub fn new(instance: &NodeInstance, node_id: crate::id::Id) -> Result<Option<Self>> {
        let kinds = instance.config.data_plane.effective_kinds();
        let apply = instance.config.data_plane.apply;
        // Render-only nodes (`apply = false`) intentionally do not need the
        // real binaries, so availability enforcement only applies when the
        // node is actually executing cores.
        let available_kinds = if apply {
            kinds
                .iter()
                .copied()
                .filter(|kind| crate::node::state::kind_available(instance, *kind))
                .collect()
        } else {
            kinds.clone()
        };
        Self::with_paths_availability(
            node_id,
            kinds,
            ProjectionPaths {
                desired_state: instance.desired_state_path(),
                wireguard_config: instance.wireguard_config_path(),
                amneziawg_config: instance.amneziawg_config_path(),
                openvpn_config: instance.openvpn_config_path(),
                openvpn_ccd: instance.openvpn_ccd_path(),
                openvpn_auth: instance.openvpn_auth_path(),
                l2tp_config: instance.l2tp_config_path(),
                l2tp_secrets: instance.l2tp_secrets_path(),
                swanctl_config: instance.swanctl_config_path(),
                strongswan_conf: instance.strongswan_config_path(),
                shadowsocks_config: instance.shadowsocks_config_path(),
                shadowsocks_users: instance.shadowsocks_users_path(),
                hysteria2_config: instance.hysteria2_config_path(),
                trojan_config: instance.trojan_config_path(),
                xray_config: instance.xray_config_path(),
                workdir: instance.root.clone(),
            },
            CoreCommands {
                openvpn_binary: instance.config.data_plane.openvpn_binary.clone(),
                openvpn_args: instance.config.data_plane.openvpn_args.clone(),
                openvpn_management: instance.config.data_plane.openvpn_management.clone(),
                l2tp_binary: instance.config.data_plane.l2tp_binary.clone(),
                l2tp_args: instance.config.data_plane.l2tp_args.clone(),
                l2tp_dictionary: instance.config.data_plane.l2tp_dictionary.clone(),
                l2tp_cmd_binary: instance.config.data_plane.l2tp_cmd_binary.clone(),
                l2tp_cli: instance.config.data_plane.l2tp_cli.clone(),
                l2tp_cli_password: instance.config.data_plane.l2tp_cli_password.clone(),
                strongswan_binary: instance.config.data_plane.strongswan_binary.clone(),
                swanctl_binary: instance.config.data_plane.swanctl_binary.clone(),
                shadowsocks_binary: instance.config.data_plane.shadowsocks_binary.clone(),
                shadowsocks_args: instance.config.data_plane.shadowsocks_args.clone(),
                v2ray_plugin_binary: instance.config.data_plane.v2ray_plugin_binary.clone(),
                shadowsocks_api: instance.config.data_plane.shadowsocks_api.clone(),
                shadowsocks_api_secret: instance.config.data_plane.shadowsocks_api_secret.clone(),
                hysteria2_binary: instance.config.data_plane.hysteria2_binary.clone(),
                hysteria2_args: instance.config.data_plane.hysteria2_args.clone(),
                hysteria2_stats: instance.config.data_plane.hysteria2_stats.clone(),
                hysteria2_stats_secret: instance.config.data_plane.hysteria2_stats_secret.clone(),
                trojan_binary: instance.config.data_plane.trojan_binary.clone(),
                trojan_args: instance.config.data_plane.trojan_args.clone(),
                trojan_api: instance.config.data_plane.trojan_api.clone(),
                trojan_api_token: instance.config.data_plane.trojan_api_token.clone(),
                xray_binary: instance.config.data_plane.xray_binary.clone(),
                xray_args: instance.config.data_plane.xray_args.clone(),
                xray_api: instance.config.data_plane.xray_api.clone(),
            },
            apply,
            available_kinds,
        )
    }

    #[cfg(test)]
    pub(super) fn with_paths(
        node_id: crate::id::Id,
        kinds: Vec<DataPlaneKind>,
        paths: ProjectionPaths,
        commands: CoreCommands,
        apply: bool,
    ) -> Result<Option<Self>> {
        let available_kinds = kinds.clone();
        Self::with_paths_availability(node_id, kinds, paths, commands, apply, available_kinds)
    }

    fn with_paths_availability(
        node_id: crate::id::Id,
        kinds: Vec<DataPlaneKind>,
        paths: ProjectionPaths,
        commands: CoreCommands,
        apply: bool,
        available_kinds: Vec<DataPlaneKind>,
    ) -> Result<Option<Self>> {
        let Some(kinds) = normalize_kinds(kinds)? else {
            return Ok(None);
        };
        let available_kinds: Vec<DataPlaneKind> = available_kinds
            .into_iter()
            .filter(|kind| kinds.contains(kind))
            .collect();
        let last_good = load_last_good_state(node_id, &paths.desired_state);
        let generation = last_good.as_ref().map_or(0, |state| state.generation);
        let processes = build_projection_processes(&kinds, &paths, &commands, apply)?;
        let core_logs = initial_core_logs(&kinds, &paths, apply);
        let ProjectionPaths {
            desired_state: desired_state_path,
            wireguard_config: wireguard_config_path,
            amneziawg_config: amneziawg_config_path,
            openvpn_config: openvpn_config_path,
            openvpn_ccd: openvpn_ccd_path,
            openvpn_auth: openvpn_auth_path,
            l2tp_config: l2tp_config_path,
            l2tp_secrets: l2tp_secrets_path,
            swanctl_config: swanctl_config_path,
            strongswan_conf: strongswan_config_path,
            shadowsocks_config: shadowsocks_config_path,
            shadowsocks_users: shadowsocks_users_path,
            hysteria2_config: hysteria2_config_path,
            trojan_config: trojan_config_path,
            xray_config: xray_config_path,
            workdir,
        } = paths;
        let CoreCommands {
            openvpn_binary,
            openvpn_args,
            openvpn_management,
            l2tp_dictionary,
            l2tp_cmd_binary,
            l2tp_cli,
            l2tp_cli_password,
            shadowsocks_binary,
            shadowsocks_args,
            v2ray_plugin_binary,
            shadowsocks_api,
            shadowsocks_api_secret,
            hysteria2_binary,
            hysteria2_args,
            hysteria2_stats,
            hysteria2_stats_secret,
            trojan_binary,
            trojan_args,
            trojan_api,
            trojan_api_token,
            xray_binary,
            xray_args,
            xray_api,
            ..
        } = commands;
        let ProjectionProcesses {
            applier,
            amneziawg_applier,
            openvpn_process,
            l2tp_process,
            strongswan_process,
            swanctl_loader,
            shadowsocks_process,
        } = processes;
        let mut projection = Self {
            node_id: node_id.to_string(),
            kinds: kinds.clone(),
            available_kinds,
            desired_state_path,
            wireguard_config_path,
            amneziawg_config_path,
            openvpn_config_path,
            openvpn_ccd_path,
            openvpn_auth_path,
            l2tp_config_path,
            l2tp_secrets_path,
            swanctl_config_path,
            strongswan_config_path,
            shadowsocks_config_path,
            shadowsocks_users_path,
            shadowsocks_api,
            shadowsocks_api_secret,
            shadowsocks_binary,
            shadowsocks_args,
            v2ray_plugin_binary,
            hysteria2_config_path,
            hysteria2_stats,
            hysteria2_stats_secret,
            hysteria2_binary,
            hysteria2_args,
            hysteria2_auth: crate::node::hysteria2_auth::Hysteria2Auth::new(),
            hysteria2_auth_server: None,
            routes: Vec::new(),
            routes_authoritative: false,
            assignments: BTreeMap::new(),
            blocked: BTreeSet::new(),
            inbounds: None,
            generation,
            last_good,
            applier,
            last_wireguard_config: None,
            wireguard_groups: BTreeMap::new(),
            groups: Vec::new(),
            amneziawg_applier,
            last_amneziawg_config: None,
            openvpn_process,
            last_openvpn_signature: None,
            openvpn_management,
            last_openvpn_users: BTreeMap::new(),
            openvpn_groups: BTreeMap::new(),
            l2tp_process,
            last_l2tp_signature: None,
            l2tp_dictionary,
            l2tp_cmd_binary,
            l2tp_cli,
            l2tp_cli_password,
            last_l2tp_users: BTreeMap::new(),
            strongswan_process,
            swanctl_loader,
            last_swanctl: None,
            last_ikev2_users: BTreeMap::new(),
            shadowsocks_process,
            last_shadowsocks_signature: None,
            last_shadowsocks_users_signature: None,
            last_shadowsocks_users: BTreeMap::new(),
            shadowsocks_groups: BTreeMap::new(),
            shadowsocks_ws_groups: BTreeMap::new(),
            hysteria2_groups: BTreeMap::new(),
            trojan_config_path,
            trojan_binary,
            trojan_args,
            trojan_api,
            trojan_api_token,
            trojan_groups: BTreeMap::new(),
            xray_config_path,
            xray_binary,
            xray_args,
            xray_api,
            xray_groups: BTreeMap::new(),
            proxy_groups: BTreeMap::new(),
            proxy_usage: crate::node::shadowsocks_stats::shared_usage(),
            observation_tracker: crate::node::observations::ObservationTracker::new(),
            tunnel_usage: Arc::new(Mutex::new(BTreeMap::new())),
            tunnel_totals: BTreeMap::new(),
            wireguard_last: BTreeMap::new(),
            amneziawg_last: BTreeMap::new(),
            openvpn_last: BTreeMap::new(),
            deferred_writes: false,
            dirty: false,
            core_logs,
            outbounds: Vec::new(),
            outbound_dir: workdir.join("state/outbounds"),
            outbound_tunnels: BTreeMap::new(),
            outbound_openvpn: BTreeMap::new(),
            openvpn_binary,
            openvpn_args,
            apply,
        };
        projection
            .hysteria2_auth
            .set_observations(projection.observation_tracker.clone());
        projection.restore_last_good(apply)?;
        Ok(Some(projection))
    }

    fn restore_last_good(&mut self, apply: bool) -> Result<()> {
        if let Some(state) = self.last_good.clone()
            && self.applier.is_some()
        {
            if state.inbounds_received && state.inbounds.is_empty() {
                if self.wireguard_config_path.exists() {
                    let path = self.wireguard_config_path.clone();
                    if let Some(applier) = self.applier.as_mut() {
                        match applier.down(&path) {
                            Ok(()) => eprintln!("removed last-good WireGuard interface"),
                            Err(error) => eprintln!(
                                "could not remove last-good WireGuard interface {}: {error:#}",
                                path.display()
                            ),
                        }
                    }
                    let _ = fs::remove_file(&self.wireguard_config_path);
                }
            } else if self.wireguard_config_path.exists() {
                let path = self.wireguard_config_path.clone();
                if let Some(applier) = self.applier.as_mut() {
                    match applier.apply(&path) {
                        Ok(outcome) => {
                            self.last_wireguard_config = fs::read_to_string(&path).ok();
                            eprintln!(
                                "applied last-good WireGuard config {} ({outcome:?})",
                                path.display()
                            );
                        }
                        Err(error) => eprintln!(
                            "could not apply last-good WireGuard config {}: {error:#}",
                            path.display()
                        ),
                    }
                }
            }
        }
        if let Some(state) = self.last_good.clone()
            && self.amneziawg_applier.is_some()
        {
            if state.inbounds_received && state.inbounds.is_empty() {
                if self.amneziawg_config_path.exists() {
                    let path = self.amneziawg_config_path.clone();
                    if let Some(applier) = self.amneziawg_applier.as_mut() {
                        match applier.down(&path) {
                            Ok(()) => eprintln!("removed last-good AmneziaWG interface"),
                            Err(error) => eprintln!(
                                "could not remove last-good AmneziaWG interface {}: {error:#}",
                                path.display()
                            ),
                        }
                    }
                    let _ = fs::remove_file(&self.amneziawg_config_path);
                }
            } else if self.amneziawg_config_path.exists() {
                let path = self.amneziawg_config_path.clone();
                if let Some(applier) = self.amneziawg_applier.as_mut() {
                    match applier.apply(&path) {
                        Ok(outcome) => {
                            self.last_amneziawg_config = fs::read_to_string(&path).ok();
                            eprintln!(
                                "applied last-good AmneziaWG config {} ({outcome:?})",
                                path.display()
                            );
                        }
                        Err(error) => eprintln!(
                            "could not apply last-good AmneziaWG config {}: {error:#}",
                            path.display()
                        ),
                    }
                }
            }
        }
        if let Some(state) = self.last_good.clone()
            && self.kinds.contains(&DataPlaneKind::Openvpn)
            && self.openvpn_process.is_some()
        {
            if state.inbounds_received
                && !state
                    .inbounds
                    .iter()
                    .any(|inbound| inbound.protocol == "openvpn")
            {
                if let Some(process) = &mut self.openvpn_process {
                    process.stop()?;
                }
                let _ = fs::remove_file(&self.openvpn_config_path);
                let _ = fs::remove_file(&self.openvpn_auth_path);
                let _ = fs::remove_dir_all(&self.openvpn_ccd_path);
            } else if self.openvpn_config_path.exists()
                && let Some(process) = &mut self.openvpn_process
            {
                process.start()?;
            }
        }
        if let Some(state) = self.last_good.clone()
            && self.kinds.contains(&DataPlaneKind::Shadowsocks)
            && self.shadowsocks_process.is_some()
        {
            if state.inbounds_received
                && !state
                    .inbounds
                    .iter()
                    .any(|inbound| inbound.protocol == "shadowsocks")
            {
                if let Some(process) = &mut self.shadowsocks_process {
                    process.stop()?;
                }
                let _ = fs::remove_file(&self.shadowsocks_config_path);
            } else if self.shadowsocks_config_path.exists()
                && let Some(process) = &mut self.shadowsocks_process
            {
                process.start()?;
            }
        }
        if let Some(state) = self.last_good.clone()
            && self.kinds.contains(&DataPlaneKind::L2tp)
            && self.l2tp_process.is_some()
        {
            if state.inbounds_received
                && !state
                    .inbounds
                    .iter()
                    .any(|inbound| inbound.protocol == "l2tp")
            {
                if let Some(process) = &mut self.l2tp_process {
                    process.stop()?;
                }
                let _ = fs::remove_file(&self.l2tp_config_path);
                let _ = fs::remove_file(&self.l2tp_secrets_path);
            } else if self.l2tp_config_path.exists()
                && let Some(process) = &mut self.l2tp_process
            {
                process.start()?;
            }
        }
        if (self.kinds.contains(&DataPlaneKind::L2tp) || self.kinds.contains(&DataPlaneKind::Ikev2))
            && apply
            && let Some(state) = &self.last_good
            && state.inbounds_received
            && state
                .inbounds
                .iter()
                .any(|inbound| inbound.protocol == "l2tp-ipsec" || inbound.protocol == "ikev2")
            && self.swanctl_config_path.exists()
        {
            if let Some(process) = &mut self.strongswan_process {
                process.start()?;
            }
            if let Some(loader) = &mut self.swanctl_loader {
                loader.load(&self.swanctl_config_path)?;
            }
        }
        Ok(())
    }
}
