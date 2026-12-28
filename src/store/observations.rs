//! Durable subscription usage and source-IP observation windows.

use std::net::IpAddr;

use super::*;

/// Quota usage is aggregated into fixed hourly windows so thousands of
/// subscriptions stay bounded without writing one row per node report.
pub const USAGE_WINDOW_SECS: u64 = 3600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageWindowRow {
    pub started_at: u64,
    pub ended_at: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpAccessWindowRow {
    pub node_id: String,
    pub protocol: String,
    pub ip: IpAddr,
    pub started_at: u64,
    pub ended_at: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone)]
pub struct IpAccessWindowInput {
    pub subscription_id: u64,
    pub protocol: String,
    pub ip: IpAddr,
    pub started_at: u64,
    pub ended_at: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ObservationSummary {
    pub usage_windows: Vec<UsageWindowRow>,
    pub ip_access_windows: Vec<IpAccessWindowRow>,
}

pub(super) async fn record_usage_window_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
    at: u64,
    bytes: u64,
) -> Result<(), StoreError> {
    if bytes == 0 {
        return Ok(());
    }
    let started_at = (at / USAGE_WINDOW_SECS) * USAGE_WINDOW_SECS;
    sqlx::query(
        "INSERT INTO subscription_usage_windows
             (subscription_id, started_at, ended_at, bytes)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (subscription_id, started_at) DO UPDATE SET
             ended_at = GREATEST(subscription_usage_windows.ended_at, EXCLUDED.ended_at),
             bytes = subscription_usage_windows.bytes + EXCLUDED.bytes",
    )
    .bind(id_i64(subscription_id)?)
    .bind(i64::try_from(started_at).unwrap_or(i64::MAX))
    .bind(now_i64(at)?)
    .bind(i64::try_from(bytes).unwrap_or(i64::MAX))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(super) async fn upsert_ip_windows_tx(
    tx: &mut Transaction<'_, Postgres>,
    node_id: &str,
    rows: &[IpAccessWindowInput],
) -> Result<(), StoreError> {
    for row in rows {
        if row.protocol.is_empty() || row.protocol.len() > MAX_OBSERVATION_PROTOCOL_BYTES {
            continue;
        }
        if row.ended_at < row.started_at {
            continue;
        }
        sqlx::query(
            "INSERT INTO subscription_ip_windows
                 (node_id, subscription_id, protocol, ip, started_at, ended_at, bytes)
             VALUES ($1, $2, $3, $4::inet, $5, $6, $7)
             ON CONFLICT (node_id, subscription_id, protocol, ip, started_at)
             DO UPDATE SET
                 ended_at = GREATEST(subscription_ip_windows.ended_at, EXCLUDED.ended_at),
                 bytes = EXCLUDED.bytes",
        )
        .bind(node_id)
        .bind(id_i64(row.subscription_id)?)
        .bind(&row.protocol)
        .bind(row.ip.to_string())
        .bind(i64::try_from(row.started_at).unwrap_or(0))
        .bind(i64::try_from(row.ended_at).unwrap_or(i64::MAX))
        .bind(i64::try_from(row.bytes).unwrap_or(i64::MAX))
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

pub(crate) const MAX_OBSERVATION_PROTOCOL_BYTES: usize = 64;

pub(super) async fn list_usage_windows_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
    since: u64,
    limit: usize,
) -> Result<Vec<UsageWindowRow>, StoreError> {
    let rows = sqlx::query(
        "SELECT started_at, ended_at, bytes
         FROM subscription_usage_windows
         WHERE subscription_id = $1 AND ended_at >= $2
         ORDER BY started_at DESC
         LIMIT $3",
    )
    .bind(id_i64(subscription_id)?)
    .bind(i64::try_from(since).unwrap_or(0))
    .bind(limit.clamp(1, 1000) as i64)
    .fetch_all(&mut **tx)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(UsageWindowRow {
                started_at: u64_from_i64(row.try_get("started_at")?)?,
                ended_at: u64_from_i64(row.try_get("ended_at")?)?,
                bytes: u64_from_i64(row.try_get("bytes")?)?,
            })
        })
        .collect()
}

pub(super) async fn list_ip_windows_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
    since: u64,
    limit: usize,
) -> Result<Vec<IpAccessWindowRow>, StoreError> {
    let rows = sqlx::query(
        "SELECT node_id, protocol, host(ip) AS ip, started_at, ended_at, bytes
         FROM subscription_ip_windows
         WHERE subscription_id = $1 AND ended_at >= $2
         ORDER BY ended_at DESC, started_at DESC
         LIMIT $3",
    )
    .bind(id_i64(subscription_id)?)
    .bind(i64::try_from(since).unwrap_or(0))
    .bind(limit.clamp(1, 1000) as i64)
    .fetch_all(&mut **tx)
    .await?;
    rows.iter()
        .map(|row| {
            let ip: String = row.try_get("ip")?;
            Ok(IpAccessWindowRow {
                node_id: row.try_get("node_id")?,
                protocol: row.try_get("protocol")?,
                ip: ip
                    .parse()
                    .map_err(|_| StoreError::Corrupt("invalid observed ip"))?,
                started_at: u64_from_i64(row.try_get("started_at")?)?,
                ended_at: u64_from_i64(row.try_get("ended_at")?)?,
                bytes: u64_from_i64(row.try_get("bytes")?)?,
            })
        })
        .collect()
}

pub(super) async fn load_observation_summary_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
    since: u64,
    usage_limit: usize,
    ip_limit: usize,
) -> Result<ObservationSummary, StoreError> {
    Ok(ObservationSummary {
        usage_windows: list_usage_windows_tx(tx, subscription_id, since, usage_limit).await?,
        ip_access_windows: list_ip_windows_tx(tx, subscription_id, since, ip_limit).await?,
    })
}

impl PgStore {
    pub async fn subscription_observations(
        &self,
        subscription_id: u64,
        since: u64,
        usage_limit: usize,
        ip_limit: usize,
    ) -> Result<ObservationSummary, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let summary = snapshot
            .subscription_observations(subscription_id, since, usage_limit, ip_limit)
            .await?;
        snapshot.finish().await?;
        Ok(summary)
    }

    pub async fn prune_subscription_observations(
        &self,
        usage_before: u64,
        ip_before: u64,
    ) -> Result<u64, StoreError> {
        let mut tx = self.pool.begin().await?;
        let mut deleted = 0;
        deleted += sqlx::query("DELETE FROM subscription_usage_windows WHERE ended_at < $1")
            .bind(i64::try_from(usage_before).unwrap_or(0))
            .execute(&mut *tx)
            .await?
            .rows_affected();
        deleted += sqlx::query("DELETE FROM subscription_ip_windows WHERE ended_at < $1")
            .bind(i64::try_from(ip_before).unwrap_or(0))
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok(deleted)
    }
}
