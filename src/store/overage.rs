//! Persisted overusage beyond a quota's allowance.

use sqlx::{Postgres, Transaction};

use super::*;

impl PgStore {
    /// Overusage bytes keyed by quota id. A missing entry means zero.
    pub async fn quota_overage(
        &self,
        subscription_id: u64,
    ) -> Result<BTreeMap<u64, u64>, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let overage = snapshot.quota_overage(subscription_id).await?;
        snapshot.finish().await?;
        Ok(overage)
    }
}

/// Attribute bytes that could not be charged to the quota that exhausted.
pub(crate) async fn record(
    tx: &mut Transaction<'_, Postgres>,
    item: &PersistedSubscription,
    charge: &crate::billing::ChargeReport,
    now: u64,
) -> Result<(), StoreError> {
    if charge.unconsumed == 0 {
        return Ok(());
    }
    let quota_id = charge
        .entries
        .last()
        .map(|entry| entry.quota_id)
        .or_else(|| {
            item.subscription
                .quotas()
                .iter()
                .filter(|quota| quota.exhausted() && !quota.burned())
                .max_by_key(|quota| quota.activation_seq())
                .map(|quota| quota.id())
        });
    let Some(quota_id) = quota_id else {
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO subscription_quota_overage (subscription_id, quota_id, bytes, updated_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (subscription_id, quota_id) DO UPDATE SET
             bytes = subscription_quota_overage.bytes + EXCLUDED.bytes,
             updated_at = EXCLUDED.updated_at",
    )
    .bind(id_i64(item.id)?)
    .bind(id_i64(quota_id)?)
    .bind(now_i64(charge.unconsumed)?)
    .bind(now_i64(now)?)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(super) async fn quota_overage_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
) -> Result<BTreeMap<u64, u64>, StoreError> {
    let rows = sqlx::query(
        "SELECT quota_id, bytes FROM subscription_quota_overage
         WHERE subscription_id = $1",
    )
    .bind(id_i64(subscription_id)?)
    .fetch_all(&mut **tx)
    .await?;
    let mut overage = BTreeMap::new();
    for row in rows {
        let quota_id = u64_from_i64(row.try_get("quota_id")?)?;
        let bytes = u64_from_i64(row.try_get("bytes")?)?;
        overage.insert(quota_id, bytes);
    }
    Ok(overage)
}
