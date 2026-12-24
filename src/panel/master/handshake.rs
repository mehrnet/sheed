use super::*;
use sha2::Digest;

impl MasterService {
    fn replica_upstream_url(&self) -> Result<String, ServiceError> {
        crate::url_util::validate_public_url(&self.config.public_url)
            .map_err(|_| ServiceError::Corrupt("invalid master public URL"))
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
            self.sessions.remove(&old_connection);
            self.acks
                .retain(|(connection, _), _| *connection != old_connection);
            if old_connection != connection_id {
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

        let assignments: BTreeSet<SubscriptionId> = self
            .store
            .assignments_for(hello.node_id)
            .await?
            .into_iter()
            .collect();
        let auth_token_hash: [u8; 32] = sha2::Sha256::digest(hello.auth_token.as_bytes()).into();
        let auth_fingerprint = self
            .peers
            .get(&connection_id)
            .copied()
            .and_then(PeerIdentity::fingerprint);
        let lease_ready = hello.software_version.contains(LEASE_FEATURE);
        let replica_ready = hello.software_version.contains(REPLICA_FEATURE);
        let ingest_ready = hello.software_version.contains(LOG_INGEST_FEATURE);

        self.sessions.insert(
            connection_id,
            Session {
                node_id: hello.node_id,
                epoch: hello.epoch,
                assignments: assignments.clone(),
                lease_ready,
                replica_ready,
                replica_generation: 0,
                replica_stream: None,
                auth_token_hash,
                auth_fingerprint,
            },
        );
        self.node_connections.insert(hello.node_id, connection_id);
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

        let ids: Vec<_> = assignments.into_iter().collect();
        let subscriptions = self.store.load_subscriptions(&ids).await?;
        for item in subscriptions {
            out.push((
                connection_id,
                Message::Assign(Assign {
                    subscription_id: item.id,
                    request_id: None,
                }),
            ));
            out.push((
                connection_id,
                Message::Snapshot(self.snapshot_for(&item, connection_id, hello.epoch, None)),
            ));
            if lease_ready {
                out.push((
                    connection_id,
                    Message::Lease(self.lease_for(&item, hello.node_id)),
                ));
            }
        }
        out.push((connection_id, Message::AssignmentsComplete));
        out.push((
            connection_id,
            self.policy_message(hello.node_id, hello.epoch).await?,
        ));
        Ok(out)
    }

    pub(super) async fn on_replica_hello(
        &mut self,
        connection_id: ConnectionId,
        hello: crate::replica::ReplicaHello,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(session) = self.sessions.get(&connection_id) else {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
        };
        if !session.replica_ready {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::UnexpectedMessage, "replica role not negotiated"),
            )]);
        }
        let generation = self.store.replica_generation().await?;
        if hello.resume_generation == generation && hello.resume_offset > 0 {
            let projection = self.store.replica_projection().await?;
            if projection.generation == generation {
                return self
                    .start_replica_snapshot_with(
                        connection_id,
                        projection,
                        now,
                        hello.resume_offset,
                    )
                    .await;
            }
        }
        if hello.have_generation == 0 || hello.have_generation > generation {
            return self.start_replica_snapshot(connection_id, now).await;
        }
        let update = self.store.replica_update(hello.have_generation).await?;
        let lease_until = now.saturating_add(REPLICA_LEASE_SECS);
        let upstream_url = self.replica_upstream_url()?;
        match update {
            ReplicaUpdate::Unchanged { generation } => {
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
            ReplicaUpdate::Snapshot(projection) => {
                self.start_replica_snapshot_with(connection_id, projection, now, 0)
                    .await
            }
            ReplicaUpdate::Delta(delta) => {
                if let Some(session) = self.sessions.get_mut(&connection_id) {
                    session.replica_generation = delta.generation;
                }
                Ok(vec![(
                    connection_id,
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
                    })),
                )])
            }
        }
    }

    async fn start_replica_snapshot(
        &mut self,
        connection_id: ConnectionId,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let projection = self.store.replica_projection().await?;
        self.start_replica_snapshot_with(connection_id, projection, now, 0)
            .await
    }

    async fn start_replica_snapshot_with(
        &mut self,
        connection_id: ConnectionId,
        projection: crate::replica::ReplicaProjection,
        now: u64,
        resume_offset: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let generation = projection.generation;
        let payload = crate::replica::encode_snapshot(&projection)
            .map_err(|_| ServiceError::Corrupt("encoding replica snapshot"))?;
        let sha256 = crate::replica::sha256_hex(&payload);
        let resume_offset = if resume_offset as usize <= payload.len() {
            resume_offset
        } else {
            0
        };
        let lease_until = now.saturating_add(REPLICA_LEASE_SECS);
        let upstream_url = self.replica_upstream_url()?;
        let Some(session) = self.sessions.get_mut(&connection_id) else {
            return Ok(Vec::new());
        };
        session.replica_stream = Some(ReplicaStream {
            generation,
            payload: Arc::new(payload),
            upstream_url: upstream_url.clone(),
            lease_until,
            next_offset: resume_offset as usize,
        });
        let Some(stream) = session.replica_stream.as_ref() else {
            return Ok(Vec::new());
        };
        let manifest = crate::replica::ReplicaManifest {
            generation,
            total_bytes: stream.payload.len() as u64,
            sha256,
            lease_until,
            upstream_url,
            min_generation: generation,
            resume_offset,
        };
        let mut out = vec![(connection_id, Message::ReplicaManifest(manifest))];
        out.extend(self.replica_next_chunk(connection_id));
        Ok(out)
    }

    pub(super) fn on_replica_ack(
        &mut self,
        connection_id: ConnectionId,
        ack: crate::replica::ReplicaAck,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let Some(session) = self.sessions.get_mut(&connection_id) else {
            return Ok(vec![(
                connection_id,
                Message::error(ErrorCode::NotRegistered, "send Hello first"),
            )]);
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
