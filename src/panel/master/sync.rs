use super::*;

pub(super) struct PolicyDispatchData {
    pub assigned_marks: Vec<crate::store::AssignedMark>,
    pub persisted: Vec<crate::store::PersistedSubscription>,
}

struct PolicyDraft {
    inbounds: Vec<InboundSpec>,
    outbounds: Vec<OutboundSpec>,
    routes: Vec<PolicyRoute>,
    group_inputs: Vec<ListenerGroupInput>,
}

impl MasterService {
    pub(super) async fn snapshots_for(
        &mut self,
        subscription_id: SubscriptionId,
        request_id: Option<&str>,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        self.snapshots_for_ids(&[subscription_id], request_id).await
    }

    pub(super) async fn snapshots_for_item(
        &mut self,
        item: &PersistedSubscription,
        request_id: Option<&str>,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        self.snapshots_for_ids(&[item.id], request_id).await
    }

    /// Dispatch subscription snapshots and the matching node policy from one
    /// node-locked repeatable-read transaction per target node, so a node
    /// cannot observe a snapshot from one revision and a policy from another.
    pub(super) async fn snapshots_for_ids(
        &mut self,
        subscription_ids: &[SubscriptionId],
        request_id: Option<&str>,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        if subscription_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut snapshot = self.store.read_snapshot().await?;
        let targets = snapshot.assignment_targets(subscription_ids).await?;
        snapshot.finish().await?;
        let mut nodes = BTreeSet::new();
        for node_ids in targets.values() {
            nodes.extend(node_ids.iter().copied());
        }
        let mut out = Vec::new();
        for node_id in nodes {
            let Some(connection_id) = self.node_connections.get(&node_id).copied() else {
                continue;
            };
            let Some(session) = self.sessions.get(&connection_id).cloned() else {
                continue;
            };
            let (policy_message, data) = self.policy_with_data(node_id, session.epoch).await?;
            let assigned: BTreeSet<SubscriptionId> = data
                .assigned_marks
                .iter()
                .map(|assigned| assigned.subscription_id)
                .collect();
            let requested: BTreeSet<SubscriptionId> = subscription_ids
                .iter()
                .copied()
                .filter(|id| assigned.contains(id))
                .collect();
            if requested.is_empty() {
                continue;
            }
            let mut sent_versions = Vec::new();
            for item in data
                .persisted
                .iter()
                .filter(|item| requested.contains(&item.id))
            {
                if let Some(request_id) = request_id {
                    let attribution = self
                        .store
                        .request_context(request_id)
                        .await?
                        .unwrap_or_default();
                    self.audit_attributed(
                        "system",
                        "info",
                        "Snapshot dispatch",
                        Some(node_id.to_string()),
                        Some(request_id),
                        "success",
                        serde_json::json!({
                            "kind": "snapshot",
                            "node_id": node_id.to_string(),
                            "subscription_id": item.id,
                            "request_id": request_id,
                            "control_version": item.control_version,
                        }),
                        &attribution,
                        self.last_now,
                    )
                    .await;
                }
                if let Some(current) = self.sessions.get(&connection_id) {
                    out.push((
                        connection_id,
                        Message::Snapshot(self.snapshot_for(
                            item,
                            connection_id,
                            current.epoch,
                            request_id,
                        )),
                    ));
                    if current.lease_ready {
                        out.push((
                            connection_id,
                            Message::Lease(self.lease_for(item, current.node_id)),
                        ));
                    }
                }
                sent_versions.push((item.id, u64::try_from(item.control_version).unwrap_or(0)));
            }
            if let Some(current) = self.sessions.get_mut(&connection_id) {
                for (id, version) in sent_versions {
                    current.sent_versions.insert(id, version);
                }
            }
            self.record_policy_expectation(node_id, &policy_message);
            out.push((connection_id, policy_message));
        }
        Ok(out)
    }

    /// Dispatch snapshots for several subscriptions, sending one policy per
    /// affected node instead of repeating the full policy for every item.
    pub(super) async fn snapshots_for_many(
        &mut self,
        items: &[PersistedSubscription],
        request_id: Option<&str>,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let ids: Vec<u64> = items.iter().map(|item| item.id).collect();
        self.snapshots_for_ids(&ids, request_id).await
    }

    pub(super) fn snapshot_for(
        &self,
        item: &PersistedSubscription,
        connection_id: ConnectionId,
        epoch: SessionEpoch,
        request_id: Option<&str>,
    ) -> Snapshot {
        let enabled = item.subscription.active().is_some();
        Snapshot {
            subscription_id: item.id,
            epoch,
            version: u64::try_from(item.control_version).unwrap_or(0),
            remaining_bytes: if enabled {
                item.subscription.control_remaining_bytes()
            } else {
                0
            },
            acked_report_seq: self
                .acks
                .get(&(connection_id, item.id))
                .copied()
                .unwrap_or(0),
            enabled,
            request_id: request_id.map(str::to_owned),
        }
    }

    pub(super) fn lease_for(&self, item: &PersistedSubscription, node_id: NodeId) -> Lease {
        let now = self.last_now;
        let active_until = match item.subscription.active() {
            Some(active) => {
                let mut until = u64::MAX;
                if let Some(expires_at) = active.expires_at() {
                    if expires_at <= now {
                        until = now;
                    } else {
                        until = until.min(expires_at);
                    }
                }
                if let Some(schedule) = active.terms().schedule {
                    if !schedule.is_open(now) {
                        until = now;
                    } else if let Some(next) = schedule.next_transition(now) {
                        until = until.min(next);
                    }
                }
                until
            }
            None => 0,
        };
        Lease {
            node_id,
            subscription_id: item.id,
            version: u64::try_from(item.control_version).unwrap_or(0),
            active_until,
        }
    }

    fn assignment_messages(
        &self,
        connection_id: ConnectionId,
        session: &Session,
        item: &PersistedSubscription,
        request_id: Option<&str>,
    ) -> Vec<(ConnectionId, Message)> {
        let mut out = vec![
            (
                connection_id,
                Message::Assign(Assign {
                    subscription_id: item.id,
                    request_id: request_id.map(str::to_owned),
                }),
            ),
            (
                connection_id,
                Message::Snapshot(self.snapshot_for(
                    item,
                    connection_id,
                    session.epoch,
                    request_id,
                )),
            ),
        ];
        if session.lease_ready {
            out.push((
                connection_id,
                Message::Lease(self.lease_for(item, session.node_id)),
            ));
        }
        out
    }

    pub(super) async fn policy_message(
        &self,
        node_id: NodeId,
        epoch: SessionEpoch,
    ) -> Result<Message, ServiceError> {
        let (message, _) = self.policy_with_data(node_id, epoch).await?;
        self.record_policy_expectation(node_id, &message);
        Ok(message)
    }

    pub(super) fn record_policy_expectation(&self, node_id: NodeId, message: &Message) {
        if let Message::Policy(policy) = message {
            self.live.expect_policy(
                node_id,
                policy.generation,
                crate::control::policy_checksum(policy),
            );
        }
    }

    /// Build the node policy and return the same transaction's assignment and
    /// subscription dispatch data. Listener reconciliation and policy data
    /// therefore observe one node-locked repeatable-read revision.
    pub(super) async fn policy_with_data(
        &self,
        node_id: NodeId,
        epoch: SessionEpoch,
    ) -> Result<(Message, PolicyDispatchData), ServiceError> {
        let mut policy_tx = self.store.node_policy_transaction(node_id).await?;
        let loaded = policy_tx.load_data().await?;
        let dispatch = PolicyDispatchData {
            assigned_marks: loaded.assigned_marks.clone(),
            persisted: loaded.persisted.clone(),
        };
        let draft = self.policy_draft(node_id, loaded);
        let group_records = policy_tx
            .reconcile_listener_groups(&draft.group_inputs, self.now())
            .await?;
        let mut policy = self.policy_from_draft(node_id, epoch, draft, group_records);
        let mut content = policy.clone();
        content.epoch = 0;
        content.generation = 0;
        let content_hash = crate::control::policy_checksum(&content);
        policy.generation = policy_tx.assign_policy_generation(content_hash).await?;
        policy_tx.finish().await?;
        Ok((Message::Policy(Box::new(policy)), dispatch))
    }

    fn policy_draft(&self, node_id: NodeId, data: crate::store::NodePolicyData) -> PolicyDraft {
        let crate::store::NodePolicyData {
            inbound_records,
            outbound_records,
            entitlements,
            assigned_marks,
            persisted,
            node_capabilities,
        } = data;
        let node_id_key = node_id.to_string();
        // Never send an inbound the node reported it cannot run: the node
        // rejects an unsupported protocol as a whole-policy failure, and
        // public rendering already filters the same capability report.
        let inbounds: Vec<InboundSpec> = inbound_records
            .into_iter()
            .filter(|inbound| {
                crate::store::capabilities_support_inbound_protocol(
                    node_capabilities.as_ref(),
                    &inbound.protocol,
                    &inbound.settings,
                )
            })
            .map(|inbound| {
                let inbound_id = inbound.id.clone();
                InboundSpec {
                    id: inbound.id,
                    name: inbound.name,
                    protocol: inbound.protocol,
                    enabled: inbound.enabled,
                    settings: inbound.settings.to_string(),
                    users: inbound
                        .users
                        .into_iter()
                        .filter(|user| {
                            entitlements
                                .get(&user.subscription_id)
                                .is_some_and(|entitlement| {
                                    entitlement.assigned_to_node(&node_id_key)
                                        && entitlement
                                            .allows_user_on(&inbound_id, user.subscription_id)
                                })
                        })
                        .map(|user| InboundUser {
                            subscription_id: user.subscription_id,
                            enabled: user.enabled,
                            credentials: user.credentials.to_string(),
                        })
                        .collect(),
                }
            })
            .collect();
        let outbounds: Vec<OutboundSpec> = outbound_records
            .into_iter()
            .filter(|outbound| {
                crate::store::capabilities_support_outbound_protocol(
                    node_capabilities.as_ref(),
                    &outbound.protocol,
                )
            })
            .map(|outbound| OutboundSpec {
                id: outbound.id,
                name: outbound.name,
                protocol: outbound.protocol,
                enabled: outbound.enabled,
                settings: outbound.settings.to_string(),
            })
            .collect();
        // Derive route validation from the filtered outbounds the node will
        // actually receive. Using the pre-filter records leaves routes
        // non-blackholed while referencing an outbound absent from the policy,
        // which fails protocol validation on the node.
        let outbound_ids: BTreeSet<String> = outbounds
            .iter()
            .map(|outbound| outbound.id.clone())
            .collect();
        let remaining = persisted
            .iter()
            .map(|item| (item.id, item.subscription.estimated_remaining_bytes()))
            .collect::<BTreeMap<_, _>>();
        let mut inbound_ids_by_sub: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        for inbound in &inbounds {
            for user in inbound.users.iter().filter(|user| user.enabled) {
                let entry = inbound_ids_by_sub.entry(user.subscription_id).or_default();
                if !entry.contains(&inbound.id) {
                    entry.push(inbound.id.clone());
                }
            }
        }
        let node_inbound_ids: BTreeSet<&str> =
            inbounds.iter().map(|inbound| inbound.id.as_str()).collect();
        let mut routes = Vec::new();
        for assigned in assigned_marks {
            let Some(entitlement) = entitlements.get(&assigned.subscription_id) else {
                continue;
            };
            let exhausted = match remaining.get(&assigned.subscription_id) {
                Some(Some(bytes)) => *bytes == 0,
                Some(None) => false,
                None => true,
            };
            let blackhole = |inbound_id: Option<&str>, outbound_id: &str| {
                exhausted
                    || !entitlement.allows_outbound(outbound_id)
                    || !outbound_ids.contains(outbound_id)
                    || inbound_id
                        .and_then(|id| inbounds.iter().find(|inbound| inbound.id == id))
                        .is_some_and(|inbound| {
                            !group_egress_supported(&inbound.protocol, outbound_id, &outbounds)
                        })
            };
            let specific_ids: BTreeSet<&str> = entitlement
                .routes
                .iter()
                .filter_map(|route| route.inbound_id.as_deref())
                .filter(|inbound_id| node_inbound_ids.contains(inbound_id))
                .collect();
            let default = entitlement
                .routes
                .iter()
                .find(|route| route.inbound_id.is_none());
            let inbounds_for_sub = inbound_ids_by_sub
                .get(&assigned.subscription_id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            for route in &entitlement.routes {
                let Some(inbound_id) = route.inbound_id.as_deref() else {
                    continue;
                };
                if !node_inbound_ids.contains(inbound_id) {
                    continue;
                }
                routes.push(PolicyRoute {
                    subscription_id: assigned.subscription_id,
                    fwmark: route.fwmark,
                    inbound_id: route.inbound_id.clone(),
                    blackhole: blackhole(Some(inbound_id), &route.outbound_id),
                    outbound_id: route.outbound_id.clone(),
                });
            }

            // Expand the default (or synthetic blackhole) route only onto
            // inbounds without an explicit override. The resulting keys stay
            // unique, and an explicit per-inbound route always wins.
            let missing: Vec<&String> = inbounds_for_sub
                .iter()
                .filter(|inbound_id| !specific_ids.contains(inbound_id.as_str()))
                .collect();
            match (default, missing.is_empty()) {
                (Some(route), false) => {
                    for inbound_id in missing {
                        routes.push(PolicyRoute {
                            subscription_id: assigned.subscription_id,
                            fwmark: route.fwmark,
                            inbound_id: Some(inbound_id.clone()),
                            blackhole: blackhole(Some(inbound_id.as_str()), &route.outbound_id),
                            outbound_id: route.outbound_id.clone(),
                        });
                    }
                }
                (Some(route), true) => {
                    routes.push(PolicyRoute {
                        subscription_id: assigned.subscription_id,
                        fwmark: route.fwmark,
                        inbound_id: None,
                        blackhole: blackhole(None, &route.outbound_id),
                        outbound_id: route.outbound_id.clone(),
                    });
                }
                (None, true) if inbounds_for_sub.is_empty() => {
                    routes.push(PolicyRoute {
                        subscription_id: assigned.subscription_id,
                        fwmark: assigned.fwmark,
                        inbound_id: None,
                        outbound_id: "blackhole".into(),
                        blackhole: true,
                    });
                }
                (None, false) => {
                    for inbound_id in missing {
                        routes.push(PolicyRoute {
                            subscription_id: assigned.subscription_id,
                            fwmark: assigned.fwmark,
                            inbound_id: Some(inbound_id.clone()),
                            outbound_id: "blackhole".into(),
                            blackhole: true,
                        });
                    }
                }
                (None, true) => {}
            }
        }
        // Guard the node-facing invariant: one route per (subscription,
        // inbound) key. A conflicting duplicate would make the data-plane and
        // kernel planners pick different routes.
        debug_assert!({
            let mut keys = BTreeSet::new();
            routes
                .iter()
                .all(|route| keys.insert((route.subscription_id, route.inbound_id.clone())))
        });
        // One shared listener per (inbound, outbound) egress group. The panel
        // allocates stable ports and tunnel subnets so links and listeners
        // agree across reconnects.
        let mut group_inputs: BTreeMap<(String, String), ListenerGroupInput> = BTreeMap::new();
        for inbound in &inbounds {
            if !inbound.enabled {
                continue;
            }
            let Some(base_port) = listener_base_port(inbound) else {
                continue;
            };
            let base_address = listener_base_address(inbound);
            for user in inbound.users.iter().filter(|user| user.enabled) {
                let route = routes
                    .iter()
                    .find(|route| {
                        route.subscription_id == user.subscription_id
                            && route.inbound_id.as_deref() == Some(inbound.id.as_str())
                    })
                    .or_else(|| {
                        routes.iter().find(|route| {
                            route.subscription_id == user.subscription_id
                                && route.inbound_id.is_none()
                        })
                    });
                let Some(route) = route else {
                    continue;
                };
                if route.blackhole {
                    continue;
                }
                if !group_egress_supported(&inbound.protocol, &route.outbound_id, &outbounds) {
                    // Hysteria 2 has no dialer mark support: keep non-direct
                    // egress groups fail-closed instead of leaking direct.
                    continue;
                }
                group_inputs
                    .entry((inbound.id.clone(), route.outbound_id.clone()))
                    .or_insert_with(|| ListenerGroupInput {
                        inbound_id: inbound.id.clone(),
                        outbound_id: route.outbound_id.clone(),
                        base_port,
                        base_address: base_address.clone(),
                    });
            }
        }
        PolicyDraft {
            inbounds,
            outbounds,
            routes,
            group_inputs: group_inputs.into_values().collect(),
        }
    }

    fn policy_from_draft(
        &self,
        node_id: NodeId,
        epoch: SessionEpoch,
        draft: PolicyDraft,
        group_records: Vec<crate::store::ListenerGroupRecord>,
    ) -> NodePolicy {
        let groups = group_records
            .into_iter()
            .map(|group| {
                let marked = draft.inbounds.iter().any(|inbound| {
                    inbound.id == group.inbound_id
                        && matches!(
                            inbound.protocol.as_str(),
                            "wireguard"
                                | "openvpn"
                                | "shadowsocks"
                                | "socks"
                                | "http"
                                | "mixed"
                                | "trojan"
                        )
                });
                ListenerGroup {
                    fwmark: if marked { group_fwmark(group.port) } else { 0 },
                    inbound_id: group.inbound_id,
                    outbound_id: group.outbound_id,
                    port: group.port,
                    address: group.address,
                }
            })
            .collect();
        NodePolicy {
            node_id,
            epoch,
            // Replaced by the durable content-versioned generation before
            // the policy is committed/sent.
            generation: 0,
            inbounds: draft.inbounds,
            outbounds: draft.outbounds,
            routes: draft.routes,
            groups,
        }
    }

    pub(super) async fn on_assignments_changed(
        &mut self,
        node_id: NodeId,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(connection_id) = self.node_connections.get(&node_id).copied() else {
            return Ok(Vec::new());
        };
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(Vec::new());
        };

        let (policy_message, data) = self.policy_with_data(node_id, session.epoch).await?;
        let latest: BTreeSet<SubscriptionId> = data
            .assigned_marks
            .iter()
            .map(|assigned| assigned.subscription_id)
            .collect();
        let added: Vec<_> = latest.difference(&session.assignments).copied().collect();
        let removed: Vec<_> = session.assignments.difference(&latest).copied().collect();

        if added.is_empty() && removed.is_empty() {
            return Ok(Vec::new());
        }

        let mut changed = added.clone();
        changed.extend(removed.iter().copied());
        let requests = self
            .store
            .latest_assignment_requests(node_id, &changed)
            .await?;

        self.audit(
            "system",
            "info",
            "Node assignments changed",
            Some(node_id.to_string()),
            None,
            None,
            "success",
            serde_json::json!({
                "added": added,
                "removed": removed,
                "total": latest.len(),
            }),
            self.last_now,
        )
        .await;

        let mut out = Vec::new();
        if !added.is_empty() {
            let subscriptions: Vec<_> = data
                .persisted
                .iter()
                .filter(|item| added.contains(&item.id))
                .cloned()
                .collect();
            for item in subscriptions {
                let request_id = requests.get(&item.id).cloned().flatten();
                let attribution = match request_id.as_deref() {
                    Some(id) => self.store.request_context(id).await?.unwrap_or_default(),
                    None => RequestContext::default(),
                };
                self.audit_attributed(
                    "system",
                    "info",
                    "Control dispatch",
                    Some(node_id.to_string()),
                    request_id.as_deref(),
                    "success",
                    serde_json::json!({
                        "kind": "assign",
                        "node_id": node_id.to_string(),
                        "subscription_id": item.id,
                        "request_id": request_id,
                    }),
                    &attribution,
                    self.last_now,
                )
                .await;
                out.extend(self.assignment_messages(
                    connection_id,
                    &session,
                    &item,
                    request_id.as_deref(),
                ));
                if let Some(current) = self.sessions.get_mut(&connection_id) {
                    current
                        .sent_versions
                        .insert(item.id, u64::try_from(item.control_version).unwrap_or(0));
                }
            }
        }
        for subscription_id in removed {
            let request_id = requests.get(&subscription_id).cloned().flatten();
            let attribution = match request_id.as_deref() {
                Some(id) => self.store.request_context(id).await?.unwrap_or_default(),
                None => RequestContext::default(),
            };
            self.audit_attributed(
                "system",
                "info",
                "Control dispatch",
                Some(node_id.to_string()),
                request_id.as_deref(),
                "success",
                serde_json::json!({
                    "kind": "unassign",
                    "node_id": node_id.to_string(),
                    "subscription_id": subscription_id,
                    "request_id": request_id,
                }),
                &attribution,
                self.last_now,
            )
            .await;
            self.acks.remove(&(connection_id, subscription_id));
            if let Some(current) = self.sessions.get_mut(&connection_id) {
                current.sent_versions.remove(&subscription_id);
            }
            out.push((
                connection_id,
                Message::Unassign(Unassign {
                    subscription_id,
                    reason: UnassignReason::Other,
                    request_id,
                }),
            ));
        }
        if let Some(session) = self.sessions.get_mut(&connection_id) {
            session.assignments = latest;
        }
        self.record_policy_expectation(node_id, &policy_message);
        out.push((connection_id, policy_message));
        Ok(out)
    }

    /// Replay the full assignment and snapshot set to one connected node.
    ///
    /// Unlike [`on_assignments_changed`], this does not diff against the
    /// session's known set for additions; it resends every current assignment
    /// so a node that missed a notification can recover.
    pub(super) async fn on_node_sync(
        &mut self,
        node_id: NodeId,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(connection_id) = self.node_connections.get(&node_id).copied() else {
            return Ok(Vec::new());
        };
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(Vec::new());
        };

        let (policy_message, data) = self.policy_with_data(node_id, session.epoch).await?;
        let latest: BTreeSet<SubscriptionId> = data
            .assigned_marks
            .iter()
            .map(|assigned| assigned.subscription_id)
            .collect();
        let subscriptions = data.persisted.clone();
        let request_id = self.store.latest_control_request(node_id, "sync").await?;
        let attribution = match request_id.as_deref() {
            Some(id) => self.store.request_context(id).await?.unwrap_or_default(),
            None => RequestContext::default(),
        };
        self.audit_attributed(
            "system",
            "info",
            "Node sync replayed",
            Some(node_id.to_string()),
            request_id.as_deref(),
            "success",
            serde_json::json!({
                "assignments": latest.len(),
                "node_id": node_id.to_string(),
                "request_id": request_id,
            }),
            &attribution,
            self.last_now,
        )
        .await;
        let mut out = Vec::new();
        for item in subscriptions {
            out.extend(self.assignment_messages(
                connection_id,
                &session,
                &item,
                request_id.as_deref(),
            ));
        }
        for subscription_id in session.assignments.difference(&latest).copied() {
            self.acks.remove(&(connection_id, subscription_id));
            if let Some(current) = self.sessions.get_mut(&connection_id) {
                current.sent_versions.remove(&subscription_id);
            }
            out.push((
                connection_id,
                Message::Unassign(Unassign {
                    subscription_id,
                    reason: UnassignReason::Other,
                    request_id: request_id.clone(),
                }),
            ));
        }
        if let Some(session) = self.sessions.get_mut(&connection_id) {
            session.assignments = latest.clone();
            session.sent_versions.retain(|id, _| latest.contains(id));
            for item in &data.persisted {
                session
                    .sent_versions
                    .insert(item.id, u64::try_from(item.control_version).unwrap_or(0));
            }
        }
        self.record_policy_expectation(node_id, &policy_message);
        out.push((connection_id, policy_message));
        Ok(out)
    }
}

/// Whether an egress group can be rendered for this protocol without leaking
/// bypass traffic. Hysteria 2 cannot pin dialer traffic to a kernel mark, so
/// only direct grouped egress is safe.
fn group_egress_supported(protocol: &str, outbound_id: &str, outbounds: &[OutboundSpec]) -> bool {
    let outbound_protocol = outbounds
        .iter()
        .find(|outbound| outbound.id == outbound_id)
        .map(|outbound| outbound.protocol.as_str());
    crate::panel::links::grouped_egress_supported(protocol, outbound_protocol)
}

fn listener_base_port(inbound: &InboundSpec) -> Option<u16> {
    let settings: serde_json::Value = serde_json::from_str(&inbound.settings).ok()?;
    // Only protocols whose node renderer understands groups are enabled here.
    let port = match inbound.protocol.as_str() {
        "wireguard" => settings.get("interface")?.get("listen_port")?.as_u64()?,
        "openvpn" => settings.get("port")?.as_u64()?,
        "hysteria2" => settings.get("port")?.as_u64()?,
        "shadowsocks" => settings.get("port")?.as_u64()?,
        "trojan" => settings.get("port")?.as_u64()?,
        "vless" | "vmess" => settings.get("port")?.as_u64()?,
        "socks" | "http" | "mixed" => settings.get("port")?.as_u64()?,
        _ => return None,
    };
    u16::try_from(port).ok()
}

/// Kernel mark for a process-global egress group (Shadowsocks).
fn group_fwmark(port: u16) -> u64 {
    10_000_000 + u64::from(port)
}

/// Tunnel subnet template for a shared listener group.
fn listener_base_address(inbound: &InboundSpec) -> Option<String> {
    let settings: serde_json::Value = serde_json::from_str(&inbound.settings).ok()?;
    match inbound.protocol.as_str() {
        "wireguard" => settings
            .get("interface")?
            .get("address")?
            .as_str()
            .map(str::to_owned),
        "openvpn" => settings
            .get("server")?
            .as_str()
            .and_then(openvpn_base_address),
        _ => None,
    }
}

/// Turn an OpenVPN `server` line (`10.8.0.0 255.255.255.0`) into a /24 base.
fn openvpn_base_address(server: &str) -> Option<String> {
    let network = server.split_whitespace().next()?;
    let ip: std::net::Ipv4Addr = network.parse().ok()?;
    let octets = ip.octets();
    Some(format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outbound(id: &str, protocol: &str) -> OutboundSpec {
        OutboundSpec {
            id: id.into(),
            name: id.into(),
            protocol: protocol.into(),
            enabled: true,
            settings: "{}".into(),
        }
    }

    #[test]
    fn hysteria2_group_egress_is_fail_closed_for_non_direct_routes() {
        let outbounds = vec![outbound("direct", "direct"), outbound("wg", "wireguard")];
        assert!(group_egress_supported("hysteria2", "direct", &outbounds));
        assert!(!group_egress_supported("hysteria2", "wg", &outbounds));
        assert!(!group_egress_supported("hysteria2", "missing", &outbounds));
        assert!(group_egress_supported("wireguard", "wg", &outbounds));
        assert!(group_egress_supported("openvpn", "wg", &outbounds));
    }
}
