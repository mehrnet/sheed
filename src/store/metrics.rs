//! Node metric rollup persistence and downsampling.

use crate::id::Id;

use crate::store::{PgStore, StoreError};

/// One cumulative counter sample at minute resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricRollupRow {
    pub node_id: Id,
    pub boot_id: String,
    pub minute: u64,
    pub scope: String,
    pub key: String,
    pub metric: String,
    pub value: u64,
}

impl PgStore {
    /// Insert or replace a batch of minute rollups.
    ///
    /// The primary key includes `boot_id`, so replaying a batch after a
    /// reconnect is idempotent.
    pub async fn insert_node_metrics(
        &self,
        rows: &[MetricRollupRow],
        now: u64,
    ) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool().begin().await?;
        insert_node_metrics_tx(&mut tx, rows, now).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Downsample completed 1-minute buckets into 5-minute buckets.
    ///
    /// The last cumulative sample in each bucket is kept, so a consumer can
    /// derive an average rate across the bucket boundary.
    pub async fn rollup_node_metrics_5m(
        &self,
        from_minute: u64,
        to_minute: u64,
        now: u64,
    ) -> Result<u64, StoreError> {
        let result = sqlx::query(
            "INSERT INTO node_metrics_5m
                 (node_id, boot_id, bucket, scope, key, metric, value, updated_at)
             SELECT node_id, boot_id, (minute / 5) * 5, scope, key, metric, value, $1
             FROM (
                 SELECT DISTINCT ON (node_id, boot_id, minute / 5, scope, key, metric)
                     node_id, boot_id, minute, scope, key, metric, value
                 FROM node_metrics_1m
                 WHERE minute >= $2 AND minute < $3
                 ORDER BY node_id, boot_id, minute / 5, scope, key, metric, minute DESC
             ) latest
             ON CONFLICT (node_id, boot_id, bucket, scope, key, metric)
             DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )
        .bind(i64::try_from(now).unwrap_or(i64::MAX))
        .bind(i64::try_from(from_minute).unwrap_or(0))
        .bind(i64::try_from(to_minute).unwrap_or(i64::MAX))
        .execute(self.pool())
        .await?;
        Ok(result.rows_affected())
    }

    /// Downsample completed 1-minute buckets into 1-hour buckets.
    pub async fn rollup_node_metrics_1h(
        &self,
        from_minute: u64,
        to_minute: u64,
        now: u64,
    ) -> Result<u64, StoreError> {
        let result = sqlx::query(
            "INSERT INTO node_metrics_1h
                 (node_id, boot_id, bucket, scope, key, metric, value, updated_at)
             SELECT node_id, boot_id, (minute / 60) * 60, scope, key, metric, value, $1
             FROM (
                 SELECT DISTINCT ON (node_id, boot_id, minute / 60, scope, key, metric)
                     node_id, boot_id, minute, scope, key, metric, value
                 FROM node_metrics_1m
                 WHERE minute >= $2 AND minute < $3
                 ORDER BY node_id, boot_id, minute / 60, scope, key, metric, minute DESC
             ) latest
             ON CONFLICT (node_id, boot_id, bucket, scope, key, metric)
             DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )
        .bind(i64::try_from(now).unwrap_or(i64::MAX))
        .bind(i64::try_from(from_minute).unwrap_or(0))
        .bind(i64::try_from(to_minute).unwrap_or(i64::MAX))
        .execute(self.pool())
        .await?;
        Ok(result.rows_affected())
    }

    /// Latest persisted 5-minute bucket, used to resume downsampling after a
    /// panel restart instead of replaying the whole catch-up window.
    pub async fn latest_node_metrics_5m_bucket(&self) -> Result<Option<u64>, StoreError> {
        let value: Option<i64> = sqlx::query_scalar("SELECT MAX(bucket) FROM node_metrics_5m")
            .fetch_one(self.pool())
            .await?;
        value.map(crate::store::u64_from_i64).transpose()
    }

    /// Latest persisted 1-hour bucket.
    pub async fn latest_node_metrics_1h_bucket(&self) -> Result<Option<u64>, StoreError> {
        let value: Option<i64> = sqlx::query_scalar("SELECT MAX(bucket) FROM node_metrics_1h")
            .fetch_one(self.pool())
            .await?;
        value.map(crate::store::u64_from_i64).transpose()
    }

    /// Delete rollups older than the given minute boundaries.
    pub async fn prune_node_metrics(
        &self,
        before_1m: u64,
        before_5m: u64,
        before_1h: u64,
    ) -> Result<u64, StoreError> {
        let mut tx = self.pool().begin().await?;
        let mut deleted = 0;
        deleted += sqlx::query("DELETE FROM node_metrics_1m WHERE minute < $1")
            .bind(i64::try_from(before_1m).unwrap_or(0))
            .execute(&mut *tx)
            .await?
            .rows_affected();
        deleted += sqlx::query("DELETE FROM node_metrics_5m WHERE bucket < $1")
            .bind(i64::try_from(before_5m).unwrap_or(0))
            .execute(&mut *tx)
            .await?
            .rows_affected();
        deleted += sqlx::query("DELETE FROM node_metrics_1h WHERE bucket < $1")
            .bind(i64::try_from(before_1h).unwrap_or(0))
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok(deleted)
    }
}

pub(crate) async fn insert_node_metrics_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    rows: &[MetricRollupRow],
    now: u64,
) -> Result<(), StoreError> {
    for row in rows {
        sqlx::query(
            "INSERT INTO node_metrics_1m
                 (node_id, boot_id, minute, scope, key, metric, value, received_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (node_id, boot_id, minute, scope, key, metric)
             DO UPDATE SET value = excluded.value, received_at = excluded.received_at",
        )
        .bind(row.node_id.to_string())
        .bind(&row.boot_id)
        .bind(i64::try_from(row.minute).unwrap_or(i64::MAX))
        .bind(&row.scope)
        .bind(&row.key)
        .bind(&row.metric)
        .bind(i64::try_from(row.value).unwrap_or(i64::MAX))
        .bind(i64::try_from(now).unwrap_or(i64::MAX))
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}
