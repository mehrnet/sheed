//! Devices observed from subscription requests.

use super::{PgStore, StoreError, id_i64, u64_from_i64};
use sqlx::Row;

#[derive(Debug, Clone)]
pub struct SubscriptionDeviceRecord {
    pub subscription_id: u64,
    pub hwid: String,
    pub device_os: String,
    pub ver_os: String,
    pub device_model: String,
    pub user_agent: String,
    pub first_seen_at: u64,
    pub last_seen_at: u64,
}

#[derive(Debug, Clone)]
pub struct SubscriptionDeviceInput {
    pub hwid: String,
    pub device_os: String,
    pub ver_os: String,
    pub device_model: String,
    pub user_agent: String,
}

impl PgStore {
    pub async fn upsert_subscription_device(
        &self,
        subscription_id: u64,
        device: SubscriptionDeviceInput,
        now: u64,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let exists: Option<i64> =
            sqlx::query_scalar("SELECT id FROM subscriptions WHERE id = $1 FOR UPDATE")
                .bind(id_i64(subscription_id)?)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            return Err(StoreError::UnknownSubscription(subscription_id));
        }
        sqlx::query(
            "INSERT INTO subscription_devices
                 (subscription_id, hwid, device_os, ver_os, device_model, user_agent,
                  first_seen_at, last_seen_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
             ON CONFLICT (subscription_id, hwid) DO UPDATE SET
                 device_os = COALESCE(NULLIF(EXCLUDED.device_os, ''), subscription_devices.device_os),
                 ver_os = COALESCE(NULLIF(EXCLUDED.ver_os, ''), subscription_devices.ver_os),
                 device_model = COALESCE(NULLIF(EXCLUDED.device_model, ''), subscription_devices.device_model),
                 user_agent = COALESCE(NULLIF(EXCLUDED.user_agent, ''), subscription_devices.user_agent),
                 last_seen_at = GREATEST(subscription_devices.last_seen_at, EXCLUDED.last_seen_at)",
        )
        .bind(id_i64(subscription_id)?)
        .bind(device.hwid)
        .bind(device.device_os)
        .bind(device.ver_os)
        .bind(device.device_model)
        .bind(device.user_agent)
        .bind(id_i64(now)?)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Atomically enforce the device limit and record the device.
    ///
    /// The subscription row lock serializes concurrent first-seen devices so a
    /// burst of requests cannot all pass the count check at once.
    pub async fn admit_subscription_device(
        &self,
        subscription_id: u64,
        device_limit: u64,
        since: u64,
        device: SubscriptionDeviceInput,
        now: u64,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let exists: Option<i64> =
            sqlx::query_scalar("SELECT id FROM subscriptions WHERE id = $1 FOR UPDATE")
                .bind(id_i64(subscription_id)?)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            return Err(StoreError::Conflict("subscription not found"));
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM subscription_devices
             WHERE subscription_id = $1 AND last_seen_at >= $2
               AND hwid <> $3",
        )
        .bind(id_i64(subscription_id)?)
        .bind(id_i64(since)?)
        .bind(&device.hwid)
        .fetch_one(&mut *tx)
        .await?;
        if device_limit > 0 && count >= i64::try_from(device_limit).unwrap_or(i64::MAX) {
            tx.rollback().await?;
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO subscription_devices
                 (subscription_id, hwid, device_os, ver_os, device_model, user_agent,
                  first_seen_at, last_seen_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
             ON CONFLICT (subscription_id, hwid) DO UPDATE SET
                 device_os = COALESCE(NULLIF(EXCLUDED.device_os, ''), subscription_devices.device_os),
                 ver_os = COALESCE(NULLIF(EXCLUDED.ver_os, ''), subscription_devices.ver_os),
                 device_model = COALESCE(NULLIF(EXCLUDED.device_model, ''), subscription_devices.device_model),
                 user_agent = COALESCE(NULLIF(EXCLUDED.user_agent, ''), subscription_devices.user_agent),
                 last_seen_at = EXCLUDED.last_seen_at",
        )
        .bind(id_i64(subscription_id)?)
        .bind(&device.hwid)
        .bind(&device.device_os)
        .bind(&device.ver_os)
        .bind(&device.device_model)
        .bind(&device.user_agent)
        .bind(id_i64(now)?)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    pub async fn list_subscription_devices(
        &self,
        subscription_id: u64,
    ) -> Result<Vec<SubscriptionDeviceRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT subscription_id, hwid, device_os, ver_os, device_model, user_agent,
                    first_seen_at, last_seen_at
             FROM subscription_devices
             WHERE subscription_id = $1
             ORDER BY last_seen_at DESC, hwid",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(SubscriptionDeviceRecord {
                    subscription_id: u64_from_i64(row.try_get("subscription_id")?)?,
                    hwid: row.try_get("hwid")?,
                    device_os: row.try_get("device_os")?,
                    ver_os: row.try_get("ver_os")?,
                    device_model: row.try_get("device_model")?,
                    user_agent: row.try_get("user_agent")?,
                    first_seen_at: u64_from_i64(row.try_get("first_seen_at")?)?,
                    last_seen_at: u64_from_i64(row.try_get("last_seen_at")?)?,
                })
            })
            .collect()
    }

    pub async fn count_recent_subscription_devices(
        &self,
        subscription_id: u64,
        since: u64,
        exclude_hwid: Option<&str>,
    ) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM subscription_devices
             WHERE subscription_id = $1 AND last_seen_at >= $2
               AND ($3::text IS NULL OR hwid <> $3)",
        )
        .bind(id_i64(subscription_id)?)
        .bind(id_i64(since)?)
        .bind(exclude_hwid)
        .fetch_one(&self.pool)
        .await?;
        u64_from_i64(count)
    }
}
