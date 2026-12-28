use super::*;

impl MasterService {
    /// Re-check durable node credentials/revocation without depending on a
    /// best-effort LISTEN/NOTIFY delivery.
    pub(super) async fn revalidate_session(
        &mut self,
        connection_id: ConnectionId,
        now: u64,
    ) -> Result<Option<Vec<(ConnectionId, Message)>>, ServiceError> {
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(None);
        };
        let valid = if self.config.require_node_auth {
            self.store
                .node_credentials_match(
                    session.node_id,
                    &session.auth_token_hash,
                    session.auth_fingerprint.as_ref(),
                )
                .await?
        } else {
            self.store.node_revoked(session.node_id).await? != Some(true)
        };
        if valid {
            return Ok(None);
        }
        self.drop_session(connection_id);
        self.close_requests.insert(connection_id);
        self.audit(
            "security",
            "warn",
            "Node session invalidated",
            Some(session.node_id.to_string()),
            None,
            None,
            "denied",
            serde_json::json!({
                "node_id": session.node_id.to_string(),
                "connection_id": connection_id,
                "reason": "credentials no longer match",
            }),
            now,
        )
        .await;
        Ok(Some(vec![(
            connection_id,
            Message::error(
                ErrorCode::Unauthorized,
                "node credentials changed or revoked",
            ),
        )]))
    }
    pub(super) async fn on_node_metrics(
        &mut self,
        connection_id: ConnectionId,
        metrics: NodeMetrics,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        if self.node_connections.get(&metrics.node_id) != Some(&connection_id) {
            return Ok(Vec::new());
        }
        if let Some(invalidated) = self.revalidate_session(connection_id, now).await? {
            return Ok(invalidated);
        }
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(Vec::new());
        };
        if metrics.epoch != session.epoch {
            return Ok(vec![(
                connection_id,
                Message::error(
                    ErrorCode::StaleEpoch,
                    "metrics epoch does not match session",
                ),
            )]);
        }
        if self.live.publish(metrics.clone(), now) {
            self.node_metrics.insert(metrics.node_id, metrics);
        }
        Ok(Vec::new())
    }

    pub(super) async fn on_node_state(
        &mut self,
        connection_id: ConnectionId,
        state: NodeStateReport,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        if self.node_connections.get(&state.node_id) != Some(&connection_id) {
            return Ok(Vec::new());
        }
        if let Some(invalidated) = self.revalidate_session(connection_id, now).await? {
            return Ok(invalidated);
        }
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(Vec::new());
        };
        if state.epoch != session.epoch {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::StaleEpoch, "state epoch does not match session"),
            )]);
        }
        let node_id = state.node_id;
        let capabilities_changed = self
            .store
            .record_node_capabilities(node_id, &state.capabilities, now)
            .await?;
        self.live.publish_state(state.clone(), now);
        self.node_state.insert(node_id, state);
        if !capabilities_changed {
            return Ok(Vec::new());
        }
        // Capability changes change which inbounds/outbounds are policy-eligible.
        // Re-plan immediately instead of waiting for the next tick.
        let previous = self
            .live
            .expected_policy(node_id)
            .map(|(_, checksum)| checksum);
        let policy = self.policy_message(node_id, session.epoch).await?;
        let checksum = match &policy {
            Message::Policy(policy) => crate::control::policy_checksum(policy),
            _ => 0,
        };
        if previous != Some(checksum) {
            return Ok(vec![(connection_id, policy)]);
        }
        Ok(Vec::new())
    }

    pub(super) async fn on_metrics_batch(
        &mut self,
        connection_id: ConnectionId,
        batch: MetricsBatch,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        if self.node_connections.get(&batch.node_id) != Some(&connection_id) {
            return Ok(Vec::new());
        }
        if let Some(invalidated) = self.revalidate_session(connection_id, now).await? {
            return Ok(invalidated);
        }
        let max_minute = batch
            .samples
            .iter()
            .map(|sample| sample.minute)
            .max()
            .unwrap_or(0);
        // A full batch may have been cut mid-minute. Only acknowledge whole
        // minutes so the node re-sends the partial tail.
        let through_minute = if batch.samples.len() >= MAX_METRICS_BATCH {
            max_minute.saturating_sub(1)
        } else {
            max_minute
        };
        let payload = serde_json::to_vec(&batch)
            .map_err(|_| ServiceError::Corrupt("encoding metrics batch"))?;
        let input = NodeIngestInput {
            node_id: batch.node_id.to_string(),
            // An empty boot id disables sequence dedup; metric rolls are
            // idempotently upserted and only acked after the durable insert.
            boot_id: String::new(),
            first_seq: 0,
            last_seq: 0,
            kind: "metrics".to_owned(),
            payload,
            records: batch.samples.len(),
            received_at: now,
        };
        match self
            .store
            .enqueue_node_ingest(input, node_ingest_max_rows())
            .await
        {
            Ok(_) => Ok(vec![(
                connection_id,
                Message::MetricsAck(MetricsAck {
                    node_id: batch.node_id,
                    through_minute,
                }),
            )]),
            Err(StoreError::Backpressure(_)) => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) async fn on_access_observations(
        &mut self,
        connection_id: ConnectionId,
        batch: AccessObservationBatch,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        if self.node_connections.get(&batch.node_id) != Some(&connection_id) {
            return Ok(Vec::new());
        }
        if let Some(invalidated) = self.revalidate_session(connection_id, now).await? {
            return Ok(invalidated);
        }
        let payload = serde_json::to_vec(&batch)
            .map_err(|_| ServiceError::Corrupt("encoding access observation batch"))?;
        let input = NodeIngestInput {
            node_id: batch.node_id.to_string(),
            boot_id: String::new(),
            first_seq: 0,
            last_seq: 0,
            kind: "observations".to_owned(),
            payload,
            records: batch.rows.len(),
            received_at: now,
        };
        let ack = match self
            .store
            .enqueue_node_ingest(input, node_ingest_max_rows())
            .await
        {
            Ok(_) => crate::control::AccessObservationAck {
                node_id: batch.node_id,
                batch_id: batch.batch_id,
                accepted: true,
                retry_after_ms: 0,
            },
            Err(StoreError::Backpressure(_)) => crate::control::AccessObservationAck {
                node_id: batch.node_id,
                batch_id: batch.batch_id,
                accepted: false,
                retry_after_ms: 5_000,
            },
            Err(error) => return Err(error.into()),
        };
        Ok(vec![(connection_id, Message::AccessObservationAck(ack))])
    }

    pub(super) async fn on_node_update_progress(
        &mut self,
        connection_id: ConnectionId,
        progress: crate::control::NodeUpdateProgress,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
        };
        if session.node_id != progress.node_id
            || self.node_connections.get(&progress.node_id) != Some(&connection_id)
        {
            return Ok(Vec::new());
        }
        if let Some(invalidated) = self.revalidate_session(connection_id, now).await? {
            return Ok(invalidated);
        }
        let _ = self
            .store
            .apply_node_update_progress(crate::store::NodeUpdateProgressInput {
                node_id: progress.node_id,
                job_id: progress.job_id,
                status: &progress.status,
                progress: progress.progress,
                message: progress.message.as_deref(),
                error: progress.error.as_deref(),
                bytes_downloaded: progress.bytes_downloaded,
                bytes_total: progress.bytes_total,
                now,
            })
            .await?;
        Ok(Vec::new())
    }

    pub(super) async fn on_node_session_invalidated(
        &mut self,
        node_id: NodeId,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some((connection_id, token_hash, fingerprint)) = self
            .node_connections
            .get(&node_id)
            .copied()
            .and_then(|connection_id| {
                self.sessions.get(&connection_id).map(|session| {
                    (
                        connection_id,
                        session.auth_token_hash,
                        session.auth_fingerprint,
                    )
                })
            })
        else {
            return Ok(Vec::new());
        };
        if self
            .store
            .node_credentials_match(node_id, &token_hash, fingerprint.as_ref())
            .await?
        {
            // A newer session may already have reconnected with the rotated
            // credentials before this notification was processed.
            return Ok(Vec::new());
        }
        self.node_connections.remove(&node_id);
        self.drop_session(connection_id);
        self.close_requests.insert(connection_id);
        self.audit(
            "security",
            "warn",
            "Node session invalidated",
            Some(node_id.to_string()),
            None,
            None,
            "success",
            serde_json::json!({
                "node_id": node_id.to_string(),
                "connection_id": connection_id,
            }),
            self.last_now,
        )
        .await;
        Ok(vec![(
            connection_id,
            Message::error(
                ErrorCode::Unauthorized,
                "node credentials changed or revoked",
            ),
        )])
    }

    pub(super) async fn on_report(
        &mut self,
        connection_id: ConnectionId,
        report: Report,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
        };
        if let Some(invalidated) = self.revalidate_session(connection_id, now).await? {
            return Ok(invalidated);
        }
        if report.epoch != session.epoch {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::StaleEpoch, "report epoch does not match session"),
            )]);
        }
        self.store.touch_node(session.node_id, now).await?;
        if report.entries.len() > MAX_REPORTS_PER_MESSAGE {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::InvalidMessage, "too many report entries"),
            )]);
        }

        let mut pending: Vec<(ReportUpdate, u64)> = Vec::new();
        let mut expected = BTreeMap::new();
        let mut affected = BTreeSet::new();
        let mut gapped = BTreeSet::new();
        let mut resync_after_apply = Vec::new();
        let mut out = Vec::new();

        for entry in report.entries {
            if gapped.contains(&entry.subscription_id) {
                continue;
            }
            if !session.assignments.contains(&entry.subscription_id) {
                out.push((
                    connection_id,
                    Message::error(
                        ErrorCode::UnknownSubscription,
                        format!("node is not assigned to {}", entry.subscription_id),
                    ),
                ));
                continue;
            }
            let acked = *expected.entry(entry.subscription_id).or_insert_with(|| {
                self.acks
                    .get(&(connection_id, entry.subscription_id))
                    .copied()
                    .unwrap_or(0)
            });
            if entry.seq <= acked {
                affected.insert(entry.subscription_id);
                continue;
            }
            if entry.seq != acked.saturating_add(1) {
                gapped.insert(entry.subscription_id);
                resync_after_apply.push(entry.subscription_id);
                continue;
            }
            pending.push((
                ReportUpdate {
                    subscription_id: entry.subscription_id,
                    bytes: entry.bytes,
                },
                entry.seq,
            ));
            expected.insert(entry.subscription_id, entry.seq);
        }

        if !pending.is_empty() {
            let updates: Vec<ReportUpdate> = pending.iter().map(|(update, _)| *update).collect();
            let results = self.store.apply_reports(&updates, now).await?;
            for (result, (_, seq)) in results.into_iter().zip(pending) {
                match result {
                    ReportApply::Applied(applied) => {
                        self.acks
                            .insert((connection_id, applied.subscription_id), seq);
                        affected.insert(applied.subscription_id);
                    }
                    ReportApply::UnknownSubscription(subscription_id) => {
                        out.push((
                            connection_id,
                            Message::error(
                                ErrorCode::UnknownSubscription,
                                format!("unknown subscription {subscription_id}"),
                            ),
                        ));
                    }
                }
            }
        }

        for subscription_id in resync_after_apply {
            let acked = self
                .acks
                .get(&(connection_id, subscription_id))
                .copied()
                .unwrap_or(0);
            out.push((
                connection_id,
                Message::Resync(Resync {
                    subscription_id,
                    epoch: session.epoch,
                    acked_report_seq: acked,
                }),
            ));
        }

        if !affected.is_empty() {
            let ids: Vec<u64> = affected.into_iter().collect();
            out.extend(self.snapshots_for_ids(&ids, None).await?);
        }
        Ok(out)
    }

    pub(super) async fn on_node_log(
        &mut self,
        connection_id: ConnectionId,
        batch: crate::control::NodeLogBatch,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
        };
        if let Some(invalidated) = self.revalidate_session(connection_id, now).await? {
            return Ok(invalidated);
        }
        let entries = node_log_journal_entries(session.node_id, &batch.entries, now);
        let payload = serde_json::to_vec(&entries)
            .map_err(|_| ServiceError::Corrupt("encoding node log batch"))?;
        let input = NodeIngestInput {
            node_id: session.node_id.to_string(),
            boot_id: String::new(),
            first_seq: 0,
            last_seq: 0,
            kind: "log".to_owned(),
            payload,
            records: batch.entries.len(),
            received_at: now,
        };
        let _ = self
            .store
            .enqueue_node_ingest(input, node_ingest_max_rows())
            .await;
        Ok(Vec::new())
    }

    pub(super) async fn on_node_ingest(
        &mut self,
        connection_id: ConnectionId,
        batch: NodeIngestBatch,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
        };
        if session.node_id != batch.node_id {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::Unauthorized, "node id does not match session"),
            )]);
        }
        if let Some(invalidated) = self.revalidate_session(connection_id, now).await? {
            return Ok(invalidated);
        }
        let entries = node_log_journal_entries(session.node_id, &batch.entries, now);
        let payload = serde_json::to_vec(&entries)
            .map_err(|_| ServiceError::Corrupt("encoding node ingest batch"))?;
        let input = NodeIngestInput {
            node_id: session.node_id.to_string(),
            boot_id: batch.boot_id.clone(),
            first_seq: batch.first_seq,
            last_seq: batch.last_seq,
            kind: "log".to_owned(),
            payload,
            records: batch.entries.len(),
            received_at: now,
        };
        let ack = match self
            .store
            .enqueue_node_ingest(input, node_ingest_max_rows())
            .await
        {
            Ok(_) => NodeLogAck {
                node_id: session.node_id,
                boot_id: batch.boot_id,
                through_seq: batch.last_seq,
                accepted: true,
                retry_after_ms: 0,
            },
            Err(StoreError::Backpressure(_)) => NodeLogAck {
                node_id: session.node_id,
                boot_id: batch.boot_id,
                through_seq: batch.first_seq.saturating_sub(1),
                accepted: false,
                retry_after_ms: 1_000,
            },
            Err(error) => return Err(error.into()),
        };
        Ok(vec![(connection_id, Message::NodeLogAck(ack))])
    }

    pub(super) async fn on_heartbeat(
        &mut self,
        connection_id: ConnectionId,
        heartbeat: crate::control::Heartbeat,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(session) = self.sessions.get(&connection_id).cloned() else {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
        };
        if let Some(invalidated) = self.revalidate_session(connection_id, now).await? {
            return Ok(invalidated);
        }
        if heartbeat.epoch != session.epoch {
            return Ok(vec![(
                connection_id,
                Message::error(
                    ErrorCode::StaleEpoch,
                    "heartbeat epoch does not match session",
                ),
            )]);
        }
        self.store.touch_node(session.node_id, now).await?;
        Ok(vec![(
            connection_id,
            Message::HeartbeatAck(HeartbeatAck {
                nonce: heartbeat.nonce,
                master_time: now,
            }),
        )])
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn audit(
        &self,
        source: &str,
        level: &str,
        message: &str,
        source_id: Option<String>,
        auth_method: Option<&str>,
        request_id: Option<&str>,
        status: &str,
        context: serde_json::Value,
        now: u64,
    ) {
        let mut entry = JournalAppend::new(source, level, message, now);
        entry.source_id = source_id;
        entry.auth_method = auth_method.map(str::to_owned);
        entry.request_id = request_id.map(str::to_owned);
        entry.status = Some(status.to_owned());
        entry.context = Some(context);
        let _ = self.store.append_journal(entry).await;
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn audit_attributed(
        &self,
        source: &str,
        level: &str,
        message: &str,
        source_id: Option<String>,
        request_id: Option<&str>,
        status: &str,
        context: serde_json::Value,
        attribution: &RequestContext,
        now: u64,
    ) {
        let mut entry = JournalAppend::new(source, level, message, now);
        entry.source_id = source_id;
        entry.actor = attribution.actor.clone();
        entry.request_id = request_id
            .map(str::to_owned)
            .or_else(|| attribution.request_id.clone());
        entry.actor_ip = attribution.actor_ip.clone();
        entry.user_agent = attribution.user_agent.clone();
        entry.client_type = attribution.client_type.clone();
        entry.client_version = attribution.client_version.clone();
        entry.status = Some(status.to_owned());
        entry.context = Some(context);
        let _ = self.store.append_journal(entry).await;
    }
}

fn node_log_journal_entries(
    node_id: NodeId,
    entries: &[crate::control::NodeLogEntry],
    now: u64,
) -> Vec<JournalAppend> {
    entries
        .iter()
        .map(|entry| {
            let level = match entry.level.as_str() {
                "debug" | "warn" | "error" => entry.level.clone(),
                _ => "info".to_owned(),
            };
            let context = entry.context.as_ref().map(|raw| {
                serde_json::from_str::<serde_json::Value>(raw)
                    .unwrap_or_else(|_| serde_json::Value::String(raw.clone()))
            });
            let mut journal = JournalAppend::new("node", level, entry.message.clone(), now);
            journal.source_id = Some(node_id.to_string());
            journal.context = context;
            journal.status = Some("info".into());
            journal
        })
        .collect()
}
