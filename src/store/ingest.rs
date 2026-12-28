//! Durable staging for node diagnostics.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::*;

#[derive(Debug, Clone, Default)]
pub struct NodeIngestProcessed {
    pub batches: usize,
    pub metrics_nodes: BTreeSet<crate::id::Id>,
}

#[derive(Debug, Serialize, Deserialize)]
struct IngestMetricsBatch {
    node_id: crate::id::Id,
    boot_id: String,
    samples: Vec<IngestMetric>,
}

#[derive(Debug, Serialize, Deserialize)]
struct IngestMetric {
    minute: u64,
    scope: String,
    key: String,
    metric: String,
    value: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct IngestObservationBatch {
    node_id: crate::id::Id,
    batch_id: u64,
    rows: Vec<IngestObservationRow>,
}

#[derive(Debug, Serialize, Deserialize)]
struct IngestObservationRow {
    subscription_id: u64,
    protocol: String,
    ip: crate::control::CompactIp,
    started_at: u64,
    ended_at: u64,
    bytes: u64,
}

/// Maximum pending queue rows before the panel asks nodes to slow down.
pub fn node_ingest_max_rows() -> i64 {
    std::env::var("SHEED_NODE_INGEST_MAX_ROWS")
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(50_000)
}

#[derive(Debug, Clone)]
pub struct NodeIngestInput {
    pub node_id: String,
    pub boot_id: String,
    pub first_seq: u64,
    pub last_seq: u64,
    pub kind: String,
    pub payload: Vec<u8>,
    pub records: usize,
    pub received_at: u64,
}

impl PgStore {
    /// Persist one ingest batch. Returns whether it was newly inserted; a retry
    /// for the same `(node_id, boot_id, first_seq)` is acknowledged without a
    /// duplicate row.
    pub async fn enqueue_node_ingest(
        &self,
        input: NodeIngestInput,
        max_rows: i64,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('sheed_node_ingest')::bigint)")
            .execute(&mut *tx)
            .await?;
        if !input.boot_id.is_empty() {
            let duplicate: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                    SELECT 1 FROM node_ingest
                    WHERE node_id = $1 AND boot_id = $2 AND first_seq = $3
                 )",
            )
            .bind(&input.node_id)
            .bind(&input.boot_id)
            .bind(id_i64(input.first_seq)?)
            .fetch_one(&mut *tx)
            .await?;
            if duplicate {
                tx.commit().await?;
                return Ok(false);
            }
        }
        let pending: i64 =
            sqlx::query_scalar("SELECT count(*) FROM node_ingest WHERE processed_at IS NULL")
                .fetch_one(&mut *tx)
                .await?;
        if pending >= max_rows {
            return Err(StoreError::Backpressure("node ingest queue is full".into()));
        }
        let result = sqlx::query(
            "INSERT INTO node_ingest
                (node_id, boot_id, first_seq, last_seq, kind, payload, records, received_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (node_id, boot_id, first_seq) WHERE boot_id <> '' DO NOTHING",
        )
        .bind(&input.node_id)
        .bind(&input.boot_id)
        .bind(id_i64(input.first_seq)?)
        .bind(id_i64(input.last_seq)?)
        .bind(&input.kind)
        .bind(&input.payload)
        .bind(i64::try_from(input.records).unwrap_or(i64::MAX))
        .bind(now_i64(input.received_at)?)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict("node ingest batch already exists"))?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn node_ingest_backlog(&self) -> Result<i64, StoreError> {
        Ok(
            sqlx::query_scalar("SELECT count(*) FROM node_ingest WHERE processed_at IS NULL")
                .fetch_one(&self.pool)
                .await?,
        )
    }

    /// Drain a bounded number of queued batches into the journal. Runs under
    /// `FOR UPDATE SKIP LOCKED` so multiple processors can overlap.
    pub async fn process_node_ingest(
        &self,
        max_batches: i64,
        now: u64,
    ) -> Result<NodeIngestProcessed, StoreError> {
        let max_batches = max_batches.clamp(1, 256);
        let mut tx = self.pool.begin().await?;
        // Processed batches are kept for a bounded dedup window then pruned
        // so the queue table cannot grow without limit.
        let prune_before = i64::try_from(now.saturating_sub(86_400)).unwrap_or(i64::MIN);
        sqlx::query("DELETE FROM node_ingest WHERE processed_at IS NOT NULL AND processed_at < $1")
            .bind(prune_before)
            .execute(&mut *tx)
            .await?;
        let rows = sqlx::query(
            "SELECT id, kind, payload, records
             FROM node_ingest
             WHERE processed_at IS NULL
             ORDER BY id
             LIMIT $1
             FOR UPDATE SKIP LOCKED",
        )
        .bind(max_batches)
        .fetch_all(&mut *tx)
        .await?;
        if rows.is_empty() {
            tx.commit().await?;
            return Ok(NodeIngestProcessed::default());
        }

        let mut ids = Vec::with_capacity(rows.len());
        let mut entries = Vec::new();
        let mut metrics = Vec::new();
        let mut metrics_nodes = BTreeSet::new();
        let mut observation_batches = Vec::new();
        for row in &rows {
            ids.push(row.try_get::<i64, _>("id")?);
            let kind: String = row.try_get("kind")?;
            let payload: Vec<u8> = row.try_get("payload")?;
            match kind.as_str() {
                "log" => match serde_json::from_slice::<Vec<JournalAppend>>(&payload) {
                    Ok(mut batch) => entries.append(&mut batch),
                    Err(error) => {
                        let mut entry =
                            JournalAppend::new("node", "error", "Invalid node ingest payload", now);
                        entry.status = Some("error".into());
                        entry.error_code = Some("ingest_decode".into());
                        entry.context = Some(serde_json::json!({
                            "error": error.to_string(),
                            "bytes": payload.len(),
                        }));
                        entries.push(entry);
                    }
                },
                "metrics" => match serde_json::from_slice::<IngestMetricsBatch>(&payload) {
                    Ok(batch) => {
                        metrics_nodes.insert(batch.node_id);
                        metrics.extend(batch.samples.into_iter().map(|sample| MetricRollupRow {
                            node_id: batch.node_id,
                            boot_id: batch.boot_id.clone(),
                            minute: sample.minute,
                            scope: sample.scope,
                            key: sample.key,
                            metric: sample.metric,
                            value: sample.value,
                        }));
                    }
                    Err(error) => {
                        let mut entry = JournalAppend::new(
                            "node",
                            "error",
                            "Invalid node metrics payload",
                            now,
                        );
                        entry.status = Some("error".into());
                        entry.error_code = Some("ingest_metrics_decode".into());
                        entry.context = Some(serde_json::json!({
                            "error": error.to_string(),
                            "bytes": payload.len(),
                        }));
                        entries.push(entry);
                    }
                },
                "observations" => {
                    match serde_json::from_slice::<IngestObservationBatch>(&payload) {
                        Ok(batch) => {
                            let node_id = batch.node_id.to_string();
                            let rows = batch
                                .rows
                                .into_iter()
                                .map(|row| IpAccessWindowInput {
                                    subscription_id: row.subscription_id,
                                    protocol: row.protocol,
                                    ip: row.ip.to_ip(),
                                    started_at: row.started_at,
                                    ended_at: row.ended_at,
                                    bytes: row.bytes,
                                })
                                .collect::<Vec<_>>();
                            if !rows.is_empty() {
                                observation_batches.push((node_id, rows));
                            }
                        }
                        Err(error) => {
                            let mut entry = JournalAppend::new(
                                "node",
                                "error",
                                "Invalid node observation payload",
                                now,
                            );
                            entry.status = Some("error".into());
                            entry.error_code = Some("ingest_observations_decode".into());
                            entry.context = Some(serde_json::json!({
                                "error": error.to_string(),
                                "bytes": payload.len(),
                            }));
                            entries.push(entry);
                        }
                    }
                }
                _ => {
                    let mut entry =
                        JournalAppend::new("node", "warn", "Unsupported node ingest payload", now);
                    entry.status = Some("error".into());
                    entry.context = Some(serde_json::json!({ "kind": kind }));
                    entries.push(entry);
                }
            }
        }

        if !metrics.is_empty() {
            crate::store::metrics::insert_node_metrics_tx(&mut tx, &metrics, now).await?;
        }
        for (node_id, rows) in &observation_batches {
            super::observations::upsert_ip_windows_tx(&mut tx, node_id, rows).await?;
        }
        crate::store::journal::insert_batch(&mut tx, &entries).await?;
        sqlx::query(
            "UPDATE node_ingest SET processed_at = $2
             WHERE id = ANY($1)",
        )
        .bind(&ids)
        .bind(now_i64(now)?)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(NodeIngestProcessed {
            batches: rows.len(),
            metrics_nodes,
        })
    }
}
