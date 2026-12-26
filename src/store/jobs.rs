//! Jobs store methods.

use super::*;

impl PgStore {
    /// Queue a durable job. The payload is kind-specific and stored as JSON.
    pub async fn enqueue_job(
        &self,
        kind: &str,
        payload: serde_json::Value,
        requested_by: Option<&str>,
        request_id: Option<&str>,
        now: u64,
    ) -> Result<Job, StoreError> {
        let mut tx = self.pool.begin().await?;
        let context = current_request_context();
        let row = sqlx::query(
            "INSERT INTO jobs (
                 kind, payload, status, requested_by, request_id,
                 actor_ip, user_agent, client_type, client_version,
                 created_at, updated_at
             )
             VALUES ($1, $2, 'pending', $3, $4, $5, $6, $7, $8, $9, $9)
             RETURNING id, kind, payload, status, attempts, replay_count, error, result,
                       requested_by, request_id, actor_ip, user_agent, client_type,
                       client_version, created_at, started_at, finished_at, updated_at",
        )
        .bind(kind)
        .bind(&payload)
        .bind(requested_by)
        .bind(request_id)
        .bind(&context.actor_ip)
        .bind(&context.user_agent)
        .bind(&context.client_type)
        .bind(&context.client_version)
        .bind(now_i64(now)?)
        .fetch_one(&mut *tx)
        .await?;
        let job = decode_job(&row)?;
        insert_job_log(
            &mut tx,
            job.id,
            "info",
            "Job queued",
            Some(serde_json::json!({
                "kind": job.kind,
                "requested_by": job.requested_by,
                "request_id": job.request_id,
            })),
            &RequestContext {
                request_id: job.request_id.clone(),
                actor: job.requested_by.clone(),
                actor_ip: job.actor_ip.clone(),
                user_agent: job.user_agent.clone(),
                client_type: job.client_type.clone(),
                client_version: job.client_version.clone(),
            },
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(job)
    }
    pub async fn get_job(&self, job_id: u64) -> Result<Option<Job>, StoreError> {
        let row = sqlx::query(
            "SELECT id, kind, payload, status, attempts, replay_count, error, result,
                    requested_by, request_id, actor_ip, user_agent, client_type, client_version,
                    created_at, started_at, finished_at, updated_at
             FROM jobs WHERE id = $1",
        )
        .bind(id_i64(job_id)?)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_job).transpose()
    }
    pub async fn job_logs(&self, job_id: u64) -> Result<Vec<JobLog>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at
             FROM journal WHERE source = 'job' AND source_id = $1 ORDER BY id",
        )
        .bind(job_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_journal_entry).collect()
    }
    pub async fn oldest_pending_job_age(&self, now: u64) -> Result<Option<u64>, StoreError> {
        let oldest: Option<i64> =
            sqlx::query_scalar("SELECT MIN(created_at) FROM jobs WHERE status = 'pending'")
                .fetch_one(&self.pool)
                .await?;
        Ok(oldest
            .and_then(|value| u64::try_from(value).ok())
            .map(|value| now.saturating_sub(value)))
    }
    pub async fn failed_jobs_since(&self, since: u64) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM jobs WHERE status = 'failed' AND updated_at >= $1",
        )
        .bind(now_i64(since)?)
        .fetch_one(&self.pool)
        .await?;
        u64::try_from(count).map_err(|_| StoreError::Corrupt("negative job count"))
    }
    pub async fn stuck_jobs_since(&self, since: u64) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM jobs WHERE status = 'pending' AND created_at < $1",
        )
        .bind(now_i64(since)?)
        .fetch_one(&self.pool)
        .await?;
        u64::try_from(count).map_err(|_| StoreError::Corrupt("negative job count"))
    }
    pub async fn list_jobs(
        &self,
        status: Option<&str>,
        limit: usize,
        cursor: Option<u64>,
    ) -> Result<(Vec<Job>, Option<u64>), StoreError> {
        let limit = limit.clamp(1, 200);
        let cursor = cursor.map(id_i64).transpose()?;
        let rows = sqlx::query(
            "SELECT id, kind, payload, status, attempts, replay_count, error, result,
                    requested_by, request_id, actor_ip, user_agent, client_type, client_version,
                    created_at, started_at, finished_at, updated_at
             FROM jobs
             WHERE ($1::text IS NULL OR status = $1)
               AND ($2::bigint IS NULL OR id < $2)
             ORDER BY id DESC LIMIT $3",
        )
        .bind(status)
        .bind(cursor)
        .bind((limit + 1) as i64)
        .fetch_all(&self.pool)
        .await?;
        let mut jobs = rows.iter().map(decode_job).collect::<Result<Vec<_>, _>>()?;
        let next_cursor = if jobs.len() > limit {
            jobs.truncate(limit);
            jobs.last().map(|job| job.id)
        } else {
            None
        };
        Ok((jobs, next_cursor))
    }
    pub async fn job_counts(&self) -> Result<std::collections::BTreeMap<String, u64>, StoreError> {
        let rows = sqlx::query("SELECT status, COUNT(*) AS count FROM jobs GROUP BY status")
            .fetch_all(&self.pool)
            .await?;
        let mut counts = std::collections::BTreeMap::new();
        for row in rows {
            let status: String = row.try_get("status")?;
            let count: i64 = row.try_get("count")?;
            counts.insert(
                status,
                u64::try_from(count).map_err(|_| StoreError::Corrupt("negative job count"))?,
            );
        }
        Ok(counts)
    }
    /// Reset a finished job to pending so the worker replays it.
    pub async fn replay_job(
        &self,
        job_id: u64,
        requested_by: &str,
        now: u64,
    ) -> Result<Option<Job>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "UPDATE jobs
             SET status = 'pending', error = NULL, result = NULL,
                 started_at = NULL, finished_at = NULL,
                 replay_count = replay_count + 1, updated_at = $2
             WHERE id = $1 AND status IN ('applied', 'failed')
             RETURNING id, kind, payload, status, attempts, replay_count, error, result,
                       requested_by, request_id, actor_ip, user_agent, client_type, client_version,
                    created_at, started_at, finished_at, updated_at",
        )
        .bind(id_i64(job_id)?)
        .bind(now_i64(now)?)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            tx.commit().await?;
            return Ok(None);
        };
        let job = decode_job(&row)?;
        insert_job_log(
            &mut tx,
            job.id,
            "info",
            "Job replayed",
            Some(serde_json::json!({ "requested_by": requested_by })),
            &{
                let mut attribution = current_request_context();
                attribution.actor = Some(requested_by.to_owned());
                if attribution.request_id.is_none() {
                    attribution.request_id = job.request_id.clone();
                }
                attribution
            },
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(Some(job))
    }
    /// Drain pending jobs in id order. Each job kind is dispatched here.
    pub async fn process_jobs(&self, now: u64) -> Result<usize, StoreError> {
        let mut processed = 0;
        while processed < 64 {
            let mut tx = self.pool.begin().await?;
            let row = sqlx::query(
                "SELECT id, kind, payload, requested_by, request_id, actor_ip,
                        user_agent, client_type, client_version FROM jobs
                 WHERE status = 'pending' ORDER BY id LIMIT 1
                 FOR UPDATE SKIP LOCKED",
            )
            .fetch_optional(&mut *tx)
            .await?;
            let Some(row) = row else {
                tx.commit().await?;
                break;
            };
            let job_id: i64 = row.try_get("id")?;
            let kind: String = row.try_get("kind")?;
            let payload: serde_json::Value = row.try_get("payload")?;
            let requested_by: Option<String> = row.try_get("requested_by")?;
            let request_id: Option<String> = row.try_get("request_id")?;
            let actor_ip: Option<String> = row.try_get("actor_ip")?;
            let user_agent: Option<String> = row.try_get("user_agent")?;
            let client_type: Option<String> = row.try_get("client_type")?;
            let client_version: Option<String> = row.try_get("client_version")?;
            let attribution = RequestContext {
                request_id: request_id.clone(),
                actor: requested_by.clone(),
                actor_ip,
                user_agent,
                client_type,
                client_version,
            };

            sqlx::query(
                "UPDATE jobs SET attempts = attempts + 1, started_at = $2, updated_at = $2
                 WHERE id = $1",
            )
            .bind(job_id)
            .bind(now_i64(now)?)
            .execute(&mut *tx)
            .await?;
            insert_job_log(
                &mut tx,
                u64_from_i64(job_id)?,
                "info",
                "Job started",
                None,
                &attribution,
                now,
            )
            .await?;

            let outcome: Result<Option<serde_json::Value>, StoreError> = match kind.as_str() {
                "assignment.set" => match parse_assignment_payload(&payload) {
                    Ok((subscription_id, desired)) => {
                        match apply_assignment_diff(
                            &mut tx,
                            subscription_id,
                            &desired,
                            requested_by.as_deref(),
                            request_id.as_deref(),
                            now,
                        )
                        .await
                        {
                            Ok(result) => Ok(Some(result)),
                            Err(
                                error @ (StoreError::UnknownSubscription(_)
                                | StoreError::Conflict(_)),
                            ) => {
                                finish_job_failed(&mut tx, job_id, &error.to_string(), now).await?;
                                Ok(None)
                            }
                            Err(error) => Err(error),
                        }
                    }
                    Err(error) => {
                        finish_job_failed(&mut tx, job_id, &error, now).await?;
                        Ok(None)
                    }
                },
                "node.sync" => match parse_node_sync_payload(&payload) {
                    Ok(node_id) => {
                        record_control_request(
                            &mut tx,
                            node_id,
                            None,
                            "sync",
                            requested_by.as_deref(),
                            request_id.as_deref(),
                            now,
                        )
                        .await?;
                        notify(&mut tx, NODE_SYNC_CHANNEL, &node_id.to_string()).await?;
                        Ok(Some(serde_json::json!({
                            "node_id": node_id.to_string(),
                            "notified": true,
                        })))
                    }
                    Err(error) => {
                        finish_job_failed(&mut tx, job_id, &error, now).await?;
                        Ok(None)
                    }
                },
                _ => {
                    let error = format!("unsupported job kind `{kind}`");
                    finish_job_failed(&mut tx, job_id, &error, now).await?;
                    Ok(None)
                }
            };

            if let Some(result) = outcome? {
                finish_job_applied(&mut tx, job_id, &result, now).await?;
            }
            tx.commit().await?;
            processed += 1;
        }
        Ok(processed)
    }
}
