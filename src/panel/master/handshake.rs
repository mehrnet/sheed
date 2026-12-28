use super::*;
use sha2::Digest;

fn session_version(sessions: &BTreeMap<ConnectionId, Session>, connection_id: ConnectionId) -> u32 {
    sessions
        .get(&connection_id)
        .map(|session| session.replica_version)
        .unwrap_or(0)
}

impl MasterService {
    fn replica_upstream_url(&self) -> Result<String, ServiceError> {
        crate::url_util::validate_public_url(&self.config.public_url)
            .map_err(|_| ServiceError::Corrupt("invalid master public URL"))
    }

    async fn record_node_software(
        &self,
        node_id: NodeId,
        software_version: &str,
        now: u64,
    ) -> Result<(), ServiceError> {
        let _ = self
            .store
            .record_node_software_version(node_id, software_version, now)
            .await?;
        if let Some(version) = crate::update::parse_software_version(software_version, "sheed-node")
        {
            let _ = self
                .store
                .complete_node_update_jobs_for_version(node_id, Some(&version), now)
                .await?;
        }
        Ok(())
    }

    pub(super) async fn on_hello(
        &mut self,
        connection_id: ConnectionId,
        hello: Hello,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        if hello.protocol_version != self.config.protocol_version {
            self.audit(
                "security",
                "warn",
                "Node handshake rejected",
                Some(hello.node_id.to_string()),
                Some("protocol"),
                None,
                "denied",
                serde_json::json!({
                    "reason": "unsupported protocol version",
                    "protocol_version": hello.protocol_version,
                    "expected": self.config.protocol_version,
                }),
                now,
            )
            .await;
            return Ok(vec![(
                connection_id,
                Message::error(
                    ErrorCode::ProtocolVersion,
                    format!("unsupported protocol version {}", hello.protocol_version),
                ),
            )]);
        }
        if hello.software_version.len() > MAX_STRING_BYTES {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::InvalidMessage, "software_version too long"),
            )]);
        }
        if self.store.node_revoked(hello.node_id).await? == Some(true) {
            self.audit(
                "security",
                "warn",
                "Node handshake rejected",
                Some(hello.node_id.to_string()),
                Some("node-token"),
                None,
                "denied",
                serde_json::json!({ "reason": "node revoked" }),
                now,
            )
            .await;
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::Unauthorized, "node revoked"),
            )]);
        }
        if self.config.require_node_auth {
            let peer = self
                .peers
                .get(&connection_id)
                .copied()
                .unwrap_or(PeerIdentity::Unverified);
            let Some(fingerprint) = peer.fingerprint() else {
                return Ok(vec![(
                    connection_id,
                    Message::error(ErrorCode::Unauthorized, "client certificate is required"),
                )]);
            };
            let authenticated = self
                .store
                .authenticate_node(hello.node_id, &hello.auth_token, &fingerprint)
                .await?;
            if !authenticated {
                self.audit(
                    "security",
                    "warn",
                    "Node authentication failed",
                    Some(hello.node_id.to_string()),
                    Some("node-token"),
                    None,
                    "failure",
                    serde_json::json!({
                        "reason": "token or certificate mismatch",
                        "fingerprint": peer.fingerprint().map(hex::encode),
                    }),
                    now,
                )
                .await;
                return Ok(vec![(
                    connection_id,
                    Message::error(ErrorCode::Unauthorized, "node authentication failed"),
                )]);
            }
            self.store.touch_node(hello.node_id, now).await?;
        }
        if self.sessions.contains_key(&connection_id) {
            return Ok(vec![(
                connection_id,
                Message::error(
                    ErrorCode::UnexpectedMessage,
                    "connection already registered",
                ),
            )]);
        }

        let mut out = Vec::new();
        if let Some(old_connection) = self.node_connections.remove(&hello.node_id) {
            self.drop_session(old_connection);
            if old_connection != connection_id {
                self.close_requests.insert(old_connection);
                self.audit(
                    "system",
                    "warn",
                    "Node session replaced",
                    Some(hello.node_id.to_string()),
                    None,
                    None,
                    "success",
                    serde_json::json!({ "old_connection": old_connection }),
                    now,
                )
                .await;
                out.push((
                    old_connection,
                    Message::error(ErrorCode::Internal, "replaced by a new session"),
                ));
            }
        }
        self.acks
            .retain(|(connection, _), _| *connection != connection_id);

        let auth_token_hash: [u8; 32] = sha2::Sha256::digest(hello.auth_token.as_bytes()).into();
        let auth_fingerprint = self
            .peers
            .get(&connection_id)
            .copied()
            .and_then(PeerIdentity::fingerprint);
        let lease_ready = hello.software_version.contains(LEASE_FEATURE);
        let replica_version = if hello.software_version.contains(REPLICA_FEATURE) {
            2
        } else if hello
            .software_version
            .contains(crate::replica::REPLICA_LEGACY_FEATURE)
        {
            1
        } else {
            0
        };
        let replica_ready = replica_version > 0;
        let ingest_ready = hello.software_version.contains(LOG_INGEST_FEATURE);
        let observation_ready = hello
            .software_version
            .contains(crate::control::OBSERVATION_FEATURE);
        let update_ready = hello
            .software_version
            .contains(crate::control::UPDATE_FEATURE);

        self.sessions.insert(
            connection_id,
            Session {
                node_id: hello.node_id,
                epoch: hello.epoch,
                assignments: BTreeSet::new(),
                sent_versions: BTreeMap::new(),
                lease_ready,
                update_ready,
                replica_ready,
                replica_version,
                replica_generation: 0,
                replica_stream: None,
                replica_job: None,
                auth_token_hash,
                auth_fingerprint,
            },
        );
        self.node_connections.insert(hello.node_id, connection_id);
        // Re-check credentials after registration so a concurrent rotation or
        // revocation cannot leave a stale session behind if the invalidation
        // notification races the handshake.
        let still_authenticated = if self.config.require_node_auth {
            self.store
                .node_credentials_match(hello.node_id, &auth_token_hash, auth_fingerprint.as_ref())
                .await?
        } else {
            self.store.node_revoked(hello.node_id).await? != Some(true)
        };
        if !still_authenticated {
            self.sessions.remove(&connection_id);
            self.node_connections.remove(&hello.node_id);
            self.acks
                .retain(|(connection, _), _| *connection != connection_id);
            self.close_requests.insert(connection_id);
            self.audit(
                "security",
                "warn",
                "Node session rejected",
                Some(hello.node_id.to_string()),
                Some("node-token"),
                None,
                "denied",
                serde_json::json!({ "reason": "credentials changed during handshake" }),
                now,
            )
            .await;
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::Unauthorized, "node credentials changed"),
            )]);
        }
        // Read assignments, subscriptions, and policy source data, and
        // reconcile listener groups, in one node-locked transaction.
        let (policy_message, data) = match self.policy_with_data(hello.node_id, hello.epoch).await {
            Ok(result) => result,
            Err(error) => {
                self.sessions.remove(&connection_id);
                if self.node_connections.get(&hello.node_id) == Some(&connection_id) {
                    self.node_connections.remove(&hello.node_id);
                }
                self.acks
                    .retain(|(connection, _), _| *connection != connection_id);
                return Err(error);
            }
        };
        self.record_node_software(hello.node_id, &hello.software_version, now)
            .await?;
        let assignments: BTreeSet<SubscriptionId> = data
            .assigned_marks
            .iter()
            .map(|assigned| assigned.subscription_id)
            .collect();
        if let Some(session) = self.sessions.get_mut(&connection_id) {
            session.assignments = assignments.clone();
        }
        let subscriptions = data.persisted;
        self.record_policy_expectation(hello.node_id, &policy_message);
        self.audit(
            "system",
            "info",
            "Node connected",
            Some(hello.node_id.to_string()),
            Some(if self.config.require_node_auth {
                "node-token"
            } else {
                "insecure"
            }),
            None,
            "success",
            serde_json::json!({
                "epoch": hello.epoch,
                "software_version": hello.software_version,
                "connection_id": connection_id,
                "assignments": assignments.len(),
            }),
            now,
        )
        .await;

        if ingest_ready {
            // Send capability before Welcome so the node switches to the
            // acknowledged path before its first log flush.
            out.push((connection_id, Message::IngestReady));
        }
        if replica_ready {
            out.push((connection_id, Message::ReplicaReady));
        }
        if observation_ready {
            out.push((connection_id, Message::ObservationReady));
        }
        if update_ready {
            out.push((connection_id, Message::UpdateReady));
        }
        out.push((
            connection_id,
            Message::Welcome(Welcome {
                protocol_version: PROTOCOL_VERSION,
                node_id: hello.node_id,
                epoch: hello.epoch,
                master_time: now,
                report_interval_ms: self.config.report_interval_ms,
                heartbeat_interval_ms: self.config.heartbeat_interval_ms,
            }),
        ));

        for item in &subscriptions {
            out.push((
                connection_id,
                Message::Assign(Assign {
                    subscription_id: item.id,
                    request_id: None,
                }),
            ));
            out.push((
                connection_id,
                Message::Snapshot(self.snapshot_for(item, connection_id, hello.epoch, None)),
            ));
            if lease_ready {
                out.push((
                    connection_id,
                    Message::Lease(self.lease_for(item, hello.node_id)),
                ));
            }
        }
        if let Some(session) = self.sessions.get_mut(&connection_id) {
            for item in &subscriptions {
                session
                    .sent_versions
                    .insert(item.id, u64::try_from(item.control_version).unwrap_or(0));
            }
        }
        out.push((connection_id, Message::AssignmentsComplete));
        out.push((connection_id, policy_message));
        Ok(out)
    }

    pub(super) async fn on_replica_hello(
        &mut self,
        connection_id: ConnectionId,
        hello: crate::replica::ReplicaHello,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some((replica_ready, previous_job)) = self
            .sessions
            .get(&connection_id)
            .map(|session| (session.replica_ready, session.replica_job))
        else {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
        };
        if !replica_ready {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::UnexpectedMessage, "replica role not negotiated"),
            )]);
        }
        if let Some(invalidated) = self.revalidate_session(connection_id, now).await? {
            return Ok(invalidated);
        }
        if let Some(session) = self.sessions.get_mut(&connection_id) {
            session.replica_job = None;
            // A new hello supersedes any in-flight snapshot stream or worker;
            // drop the partial stream and cancel the stale worker so repeated
            // hellos cannot accumulate background snapshot jobs.
            session.replica_stream = None;
        }
        if let Some(job) = previous_job
            && let Some(task) = self.replica_tasks.remove(&job)
        {
            task.abort();
        }
        let generation = self.store.replica_generation().await?;
        if hello.resume_generation == generation && hello.resume_offset > 0 {
            return Ok(self.start_replica_snapshot_job(
                connection_id,
                hello.resume_generation,
                hello.resume_offset,
            ));
        }
        if hello.have_generation == 0 || hello.have_generation > generation {
            return Ok(self.start_replica_snapshot_job(connection_id, 0, 0));
        }
        let update = self.store.replica_refresh(hello.have_generation).await?;
        let lease_until = now.saturating_add(REPLICA_LEASE_SECS);
        let upstream_url = self.replica_upstream_url()?;
        match update {
            ReplicaRefresh::Unchanged { generation } => {
                if let Some(session) = self.sessions.get_mut(&connection_id) {
                    session.replica_generation = generation;
                }
                Ok(vec![(
                    connection_id,
                    Message::ReplicaLease(crate::replica::ReplicaLease {
                        generation,
                        lease_until,
                        upstream_url,
                        min_generation: generation,
                    }),
                )])
            }
            ReplicaRefresh::Snapshot => Ok(self.start_replica_snapshot_job(connection_id, 0, 0)),
            ReplicaRefresh::Delta(delta) => {
                let version = session_version(&self.sessions, connection_id);
                if let Some(session) = self.sessions.get_mut(&connection_id) {
                    session.replica_generation = delta.generation;
                }
                let message = if version >= 2 {
                    Message::ReplicaDeltaV2(Box::new(crate::replica::ReplicaDeltaV2 {
                        from_generation: delta.from_generation,
                        generation: delta.generation,
                        templates: Vec::new(),
                        pages: delta.pages,
                        subscriptions: delta.subscriptions,
                        deletes: delta.deletes,
                        lease_until,
                        upstream_url,
                        min_generation: delta.generation,
                        contract: crate::replica::ReplicaContract::panel_only(),
                    }))
                } else {
                    Message::ReplicaDelta(Box::new(crate::replica::ReplicaDelta {
                        from_generation: delta.from_generation,
                        generation: delta.generation,
                        templates: Vec::new(),
                        pages: delta.pages,
                        subscriptions: delta.subscriptions,
                        deletes: delta.deletes,
                        lease_until,
                        upstream_url,
                        min_generation: delta.generation,
                    }))
                };
                Ok(vec![(connection_id, message)])
            }
        }
    }

    fn start_replica_snapshot_job(
        &mut self,
        connection_id: ConnectionId,
        resume_generation: u64,
        resume_offset: u64,
    ) -> Vec<(ConnectionId, Message)> {
        let Some(session) = self.sessions.get_mut(&connection_id) else {
            return Vec::new();
        };
        if let Some(previous) = session.replica_job.take()
            && let Some(task) = self.replica_tasks.remove(&previous)
        {
            task.abort();
        }
        let job_id = self.next_replica_snapshot_job;
        self.next_replica_snapshot_job = self.next_replica_snapshot_job.saturating_add(1);
        session.replica_job = Some(job_id);
        session.replica_stream = None;
        let version = session.replica_version;
        let store = self.store.clone();
        let limit = self.replica_snapshot_limit.clone();
        let sender = self.replica_snapshot_tx.clone();
        let handle = tokio::spawn(async move {
            let encoded = match limit.acquire_owned().await {
                Ok(permit) => {
                    let projection = match store.replica_projection().await {
                        Ok(projection) => projection,
                        Err(error) => {
                            let _ = sender
                                .send(ReplicaSnapshotJob {
                                    connection_id,
                                    job_id,
                                    resume_generation,
                                    resume_offset,
                                    version,
                                    encoded: Err(error.to_string()),
                                })
                                .await;
                            return;
                        }
                    };
                    let generation = projection.generation;
                    let contract = (version >= 2).then(crate::replica::ReplicaContract::panel_only);
                    let payload = encode_replica_payload_with_permit(permit, move || {
                        match contract {
                            Some(contract) => {
                                crate::replica::encode_snapshot_v2(&projection, contract)
                            }
                            None => crate::replica::encode_snapshot(&projection),
                        }
                        .map_err(|error| error.to_string())
                    })
                    .await;
                    match payload {
                        Ok(payload) => {
                            match crate::replica::validate_snapshot_size(payload.len() as u64) {
                                Ok(()) => {
                                    let sha256 = crate::replica::sha256_hex(&payload);
                                    Ok(EncodedReplicaSnapshot {
                                        generation,
                                        payload: Arc::new(payload),
                                        sha256,
                                        contract,
                                    })
                                }
                                Err(error) => Err(error.to_string()),
                            }
                        }
                        Err(error) => Err(error),
                    }
                }
                Err(error) => Err(format!("replica snapshot workers stopped: {error}")),
            };
            let _ = sender
                .send(ReplicaSnapshotJob {
                    connection_id,
                    job_id,
                    resume_generation,
                    resume_offset,
                    version,
                    encoded,
                })
                .await;
        });
        self.replica_tasks.insert(job_id, handle.abort_handle());
        Vec::new()
    }

    pub(super) fn poll_replica_jobs(&mut self, now: u64) -> Vec<(ConnectionId, Message)> {
        let mut out = Vec::new();
        loop {
            match self.replica_snapshot_rx.try_recv() {
                Ok(job) => {
                    self.replica_tasks.remove(&job.job_id);
                    out.extend(self.finish_replica_job(job, now));
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
            }
        }
        out
    }

    fn finish_replica_job(
        &mut self,
        job: ReplicaSnapshotJob,
        now: u64,
    ) -> Vec<(ConnectionId, Message)> {
        let Some(session) = self.sessions.get_mut(&job.connection_id) else {
            return Vec::new();
        };
        if session.replica_job != Some(job.job_id) {
            return Vec::new();
        }
        session.replica_job = None;
        let encoded = match job.encoded {
            Ok(encoded) => encoded,
            Err(error) => {
                session.replica_stream = None;
                return vec![(
                    job.connection_id,
                    Message::error(
                        ErrorCode::Internal,
                        format!("replica snapshot failed: {error}"),
                    ),
                )];
            }
        };
        let Ok(upstream_url) = crate::url_util::validate_public_url(&self.config.public_url) else {
            return vec![(
                job.connection_id,
                Message::error(ErrorCode::Internal, "invalid master public URL"),
            )];
        };
        let generation = encoded.generation;
        let total_bytes = encoded.payload.len() as u64;
        if let Err(error) = crate::replica::validate_snapshot_size(total_bytes) {
            return vec![(
                job.connection_id,
                Message::error(
                    ErrorCode::Internal,
                    format!("replica snapshot rejected: {error}"),
                ),
            )];
        }
        let resume_offset =
            if job.resume_generation == generation && job.resume_offset <= total_bytes {
                job.resume_offset
            } else {
                0
            };
        let lease_until = now.saturating_add(REPLICA_LEASE_SECS);
        let manifest_message = if job.version >= 2 {
            let contract = match encoded.contract {
                Some(contract) => contract,
                None => {
                    return vec![(
                        job.connection_id,
                        Message::error(ErrorCode::Internal, "replica contract missing"),
                    )];
                }
            };
            Message::ReplicaManifestV2(crate::replica::ReplicaManifestV2 {
                generation,
                total_bytes,
                sha256: encoded.sha256,
                lease_until,
                upstream_url: upstream_url.clone(),
                min_generation: generation,
                resume_offset,
                contract,
            })
        } else {
            Message::ReplicaManifest(crate::replica::ReplicaManifest {
                generation,
                total_bytes,
                sha256: encoded.sha256,
                lease_until,
                upstream_url: upstream_url.clone(),
                min_generation: generation,
                resume_offset,
            })
        };
        session.replica_stream = Some(ReplicaStream {
            generation,
            payload: encoded.payload,
            upstream_url,
            lease_until,
            next_offset: resume_offset as usize,
        });
        let mut out = vec![(job.connection_id, manifest_message)];
        out.extend(self.replica_next_chunk(job.connection_id));
        out
    }

    pub(super) async fn on_replica_ack(
        &mut self,
        connection_id: ConnectionId,
        ack: crate::replica::ReplicaAck,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        if !self.sessions.contains_key(&connection_id) {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
        }
        if let Some(invalidated) = self.revalidate_session(connection_id, now).await? {
            return Ok(invalidated);
        }
        let Some(session) = self.sessions.get_mut(&connection_id) else {
            return Ok(Vec::new());
        };
        let Some(stream) = &session.replica_stream else {
            return Ok(Vec::new());
        };
        if ack.generation != stream.generation || ack.next_offset != stream.next_offset as u64 {
            return Ok(vec![(
                connection_id,
                Message::error(
                    ErrorCode::InvalidMessage,
                    "replica chunk acknowledgement mismatch",
                ),
            )]);
        }
        if ack.next_offset as usize >= stream.payload.len() {
            let generation = stream.generation;
            let upstream_url = stream.upstream_url.clone();
            let lease_until = stream
                .lease_until
                .max(now.saturating_add(REPLICA_LEASE_SECS));
            session.replica_generation = generation;
            session.replica_stream = None;
            return Ok(vec![(
                connection_id,
                Message::ReplicaLease(crate::replica::ReplicaLease {
                    generation,
                    lease_until,
                    upstream_url,
                    min_generation: generation,
                }),
            )]);
        }
        Ok(self.replica_next_chunk(connection_id))
    }

    fn replica_next_chunk(&mut self, connection_id: ConnectionId) -> Vec<(ConnectionId, Message)> {
        let Some(session) = self.sessions.get_mut(&connection_id) else {
            return Vec::new();
        };
        let Some(stream) = &mut session.replica_stream else {
            return Vec::new();
        };
        if stream.next_offset >= stream.payload.len() {
            return Vec::new();
        }
        let end = (stream.next_offset + crate::replica::MAX_CHUNK_BYTES).min(stream.payload.len());
        let data = stream.payload[stream.next_offset..end].to_vec();
        let chunk = crate::replica::ReplicaChunk {
            generation: stream.generation,
            offset: stream.next_offset as u64,
            data,
        };
        stream.next_offset = end;
        vec![(connection_id, Message::ReplicaChunk(chunk))]
    }
}

/// Run snapshot encoding on the blocking pool while keeping the concurrency
/// permit inside the blocking closure. Cancelling the outer async task then
/// drops the result receiver, but the CPU-bound encode still owns the permit
/// until it actually finishes, so hello/disconnect churn stays bounded.
async fn encode_replica_payload_with_permit<F>(
    permit: tokio::sync::OwnedSemaphorePermit,
    encode: F,
) -> Result<Vec<u8>, String>
where
    F: FnOnce() -> Result<Vec<u8>, String> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        encode()
    })
    .await
    .map_err(|error| format!("replica snapshot worker failed: {error}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn snapshot_permit_stays_held_until_the_blocking_encode_finishes() {
        let limit = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = limit.clone().acquire_owned().await.unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let task = tokio::spawn(encode_replica_payload_with_permit(permit, move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv();
            Ok(vec![1, 2, 3])
        }));
        started_rx.await.unwrap();
        task.abort();
        let _ = task.await;
        assert_eq!(
            limit.available_permits(),
            0,
            "cancelled snapshot job released its encode permit early"
        );
        assert!(limit.clone().try_acquire_owned().is_err());
        release_tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while limit.available_permits() == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("blocking encode never released its permit");
    }
}
