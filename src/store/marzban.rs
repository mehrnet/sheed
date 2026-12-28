//! Frozen Marzban v0.8.4 compatibility mapping store methods.

use serde_json::Value;

use super::overage::quota_overage_tx;
use super::*;
use crate::billing::{BillingMode, Subscription};

#[derive(Debug, Clone)]
pub struct NewMarzbanUser {
    pub username: String,
    pub subscription: Subscription,
    pub subscription_token: String,
    pub manager_id: u64,
    pub status: String,
    pub data_limit_reset_strategy: String,
    pub note: Option<String>,
    pub proxies: Value,
    pub inbounds: Value,
    pub on_hold_timeout: Option<u64>,
    pub on_hold_expire_duration: Option<u64>,
    pub next_plan: Option<Value>,
    pub auto_delete_in_days: Option<i32>,
    pub created_at: u64,
}

#[derive(Debug, Clone)]
pub struct MarzbanUserRecord {
    pub username: String,
    pub persisted: PersistedSubscription,
    pub status: String,
    pub data_limit_reset_strategy: String,
    pub note: Option<String>,
    pub proxies: Value,
    pub inbounds: Value,
    pub on_hold_timeout: Option<u64>,
    pub on_hold_expire_duration: Option<u64>,
    pub next_plan: Option<Value>,
    pub auto_delete_in_days: Option<i32>,
    pub reset_used_traffic: u64,
    pub created_at: u64,
    pub updated_at: u64,
    pub subscription_token: Option<String>,
    pub access_group_id: Option<String>,
    pub managed_by: Option<u64>,
    pub manager_username: Option<String>,
    pub manager_is_sudo: bool,
    pub overage_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct MarzbanUserUpdate {
    pub status: String,
    pub data_limit_reset_strategy: String,
    pub note: Option<String>,
    pub proxies: Value,
    pub inbounds: Value,
    pub on_hold_timeout: Option<u64>,
    pub on_hold_expire_duration: Option<u64>,
    pub next_plan: Option<Value>,
    pub auto_delete_in_days: Option<i32>,
    /// `None` leaves the quota byte limit unchanged; `Some(None)` makes it
    /// unlimited; `Some(Some(n))` sets a byte limit.
    pub quota_bytes: Option<Option<u64>>,
    /// `None` leaves expiry unchanged; `Some(None)` means never; `Some(Some(t))`
    /// sets an absolute Unix expiry.
    pub quota_expires_at: Option<Option<u64>>,
}

macro_rules! marzban_user_select {
    ($suffix:literal) => {
        concat!(
            "
    SELECT m.username, m.status, m.data_limit_reset_strategy, m.note, m.proxies, m.inbounds,
           m.on_hold_timeout, m.on_hold_expire_duration, m.next_plan, m.auto_delete_in_days,
           m.reset_used_traffic, m.created_at, m.updated_at,
           s.id, s.control_version, s.state, s.next_event_at, s.subscription_token,
           s.access_group_id, s.managed_by,
           u.username AS manager_username,
           CASE
               WHEN u.id IS NULL THEN FALSE
               WHEN u.role = 'owner' OR (u.permissions @> '[\"*\"]'::jsonb) THEN TRUE
               ELSE FALSE
           END AS manager_is_sudo,
           COALESCE((
               SELECT SUM(o.bytes) FROM subscription_quota_overage o
               WHERE o.subscription_id = s.id
           ), 0)::bigint AS overage_bytes
    FROM marzban_users m
    JOIN subscriptions s ON s.id = m.subscription_id
    LEFT JOIN panel_users u ON u.id = s.managed_by
",
            $suffix
        )
    };
}

fn optional_u64(value: Option<i64>, label: &'static str) -> Result<Option<u64>, StoreError> {
    value
        .map(|value| u64_from_i64(value).map_err(|_| StoreError::Corrupt(label)))
        .transpose()
}

fn to_i64(value: u64, label: &'static str) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::Corrupt(label))
}

fn optional_i64(value: Option<u64>, label: &'static str) -> Result<Option<i64>, StoreError> {
    value.map(|value| to_i64(value, label)).transpose()
}

fn decode_marzban_user(row: &PgRow) -> Result<MarzbanUserRecord, StoreError> {
    let persisted = decode_subscription(row)?;
    let on_hold_timeout: Option<i64> = row.try_get("on_hold_timeout")?;
    let on_hold_expire_duration: Option<i64> = row.try_get("on_hold_expire_duration")?;
    let managed_by: Option<i64> = row.try_get("managed_by")?;
    Ok(MarzbanUserRecord {
        username: row.try_get("username")?,
        persisted,
        status: row.try_get("status")?,
        data_limit_reset_strategy: row.try_get("data_limit_reset_strategy")?,
        note: row.try_get("note")?,
        proxies: row.try_get("proxies")?,
        inbounds: row.try_get("inbounds")?,
        on_hold_timeout: optional_u64(on_hold_timeout, "marzban on_hold_timeout out of range")?,
        on_hold_expire_duration: optional_u64(
            on_hold_expire_duration,
            "marzban on_hold_expire_duration out of range",
        )?,
        next_plan: row.try_get("next_plan")?,
        auto_delete_in_days: row.try_get("auto_delete_in_days")?,
        reset_used_traffic: u64_from_i64(row.try_get("reset_used_traffic")?)?,
        created_at: u64_from_i64(row.try_get("created_at")?)?,
        updated_at: u64_from_i64(row.try_get("updated_at")?)?,
        subscription_token: row.try_get("subscription_token")?,
        access_group_id: row.try_get("access_group_id")?,
        managed_by: managed_by.map(u64_from_i64).transpose()?,
        manager_username: row.try_get("manager_username")?,
        manager_is_sudo: row.try_get("manager_is_sudo")?,
        overage_bytes: u64_from_i64(row.try_get("overage_bytes")?)?,
    })
}

async fn marzban_user_tx(
    tx: &mut Transaction<'_, Postgres>,
    username: &str,
) -> Result<Option<MarzbanUserRecord>, StoreError> {
    let row = sqlx::query(marzban_user_select!(" WHERE m.username = $1"))
        .bind(username)
        .fetch_optional(&mut **tx)
        .await?;
    row.as_ref().map(decode_marzban_user).transpose()
}

async fn lock_marzban_subscription_tx(
    tx: &mut Transaction<'_, Postgres>,
    username: &str,
) -> Result<Option<(u64, i64)>, StoreError> {
    let subscription_id: Option<i64> = sqlx::query_scalar(
        "SELECT subscription_id FROM marzban_users WHERE username = $1 FOR UPDATE",
    )
    .bind(username)
    .fetch_optional(&mut **tx)
    .await?;
    subscription_id
        .map(|id| Ok((u64_from_i64(id)?, id)))
        .transpose()
}

impl PgStore {
    pub async fn marzban_user(
        &self,
        username: &str,
    ) -> Result<Option<MarzbanUserRecord>, StoreError> {
        let row = sqlx::query(marzban_user_select!(" WHERE m.username = $1"))
            .bind(username)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(decode_marzban_user).transpose()
    }

    pub async fn list_marzban_users(&self) -> Result<Vec<MarzbanUserRecord>, StoreError> {
        let rows = sqlx::query(marzban_user_select!(" ORDER BY m.username"))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(decode_marzban_user).collect()
    }

    pub async fn create_marzban_user(
        &self,
        input: NewMarzbanUser,
    ) -> Result<MarzbanUserRecord, StoreError> {
        let mut tx = self.pool.begin().await?;
        let subscription_id = input.subscription.id();
        let blob = postcard::to_stdvec(&input.subscription.snapshot())?;
        sqlx::query(
            "INSERT INTO subscriptions
                (id, user_id, name, billing_mode, subscription_token, managed_by,
                 control_version, state, next_event_at, updated_at)
             VALUES ($1, $1, $2, 'fixed', $3, $4, 1, $5, $6, $7)",
        )
        .bind(id_i64(subscription_id)?)
        .bind(&input.username)
        .bind(&input.subscription_token)
        .bind(id_i64(input.manager_id)?)
        .bind(blob)
        .bind(next_event_at(&input.subscription)?)
        .bind(now_i64(input.created_at)?)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict("subscription already exists"))?;
        sqlx::query(
            "INSERT INTO marzban_users
                (username, subscription_id, status, data_limit_reset_strategy, note,
                 proxies, inbounds, on_hold_timeout, on_hold_expire_duration, next_plan,
                 auto_delete_in_days, reset_used_traffic, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 0, $12, $12)",
        )
        .bind(&input.username)
        .bind(id_i64(subscription_id)?)
        .bind(&input.status)
        .bind(&input.data_limit_reset_strategy)
        .bind(&input.note)
        .bind(&input.proxies)
        .bind(&input.inbounds)
        .bind(optional_i64(
            input.on_hold_timeout,
            "marzban on_hold_timeout out of range",
        )?)
        .bind(optional_i64(
            input.on_hold_expire_duration,
            "marzban on_hold_expire_duration out of range",
        )?)
        .bind(&input.next_plan)
        .bind(input.auto_delete_in_days)
        .bind(now_i64(input.created_at)?)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict("User already exists"))?;
        let record = marzban_user_tx(&mut tx, &input.username)
            .await?
            .ok_or(StoreError::Corrupt("created marzban user disappeared"))?;
        tx.commit().await?;
        Ok(record)
    }

    pub async fn update_marzban_user(
        &self,
        username: &str,
        update: MarzbanUserUpdate,
        now: u64,
    ) -> Result<Option<MarzbanUserRecord>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let Some((subscription_id, subscription_row_id)) =
            lock_marzban_subscription_tx(&mut tx, username).await?
        else {
            tx.commit().await?;
            return Ok(None);
        };
        let mut effective = now;
        if update.quota_bytes.is_some() || update.quota_expires_at.is_some() {
            let mode = billing_mode_tx(&mut tx, subscription_id)
                .await?
                .ok_or(StoreError::UnknownSubscription(subscription_id))?;
            if mode != BillingMode::Fixed {
                return Err(StoreError::Conflict(
                    "quota updates require fixed billing mode",
                ));
            }
            let mut persisted = load_subscription_tx(&mut tx, subscription_id, true)
                .await?
                .ok_or(StoreError::UnknownSubscription(subscription_id))?;
            effective = effective.max(persisted.subscription.last_event_at());
            persisted.subscription.set_fixed_quota(
                update.quota_bytes,
                update.quota_expires_at,
                effective,
            )?;
            persisted.control_version = persisted.control_version.saturating_add(1);
            persisted.next_event_at = next_event_at(&persisted.subscription)?;
            upsert_subscription(&mut tx, &persisted, now_i64(effective)?, true).await?;
        }
        sqlx::query(
            "UPDATE marzban_users
             SET status = $2,
                 data_limit_reset_strategy = $3,
                 note = $4,
                 proxies = $5,
                 inbounds = $6,
                 on_hold_timeout = $7,
                 on_hold_expire_duration = $8,
                 next_plan = $9,
                 auto_delete_in_days = $10,
                 updated_at = $11
             WHERE subscription_id = $1",
        )
        .bind(subscription_row_id)
        .bind(&update.status)
        .bind(&update.data_limit_reset_strategy)
        .bind(&update.note)
        .bind(&update.proxies)
        .bind(&update.inbounds)
        .bind(optional_i64(
            update.on_hold_timeout,
            "marzban on_hold_timeout out of range",
        )?)
        .bind(optional_i64(
            update.on_hold_expire_duration,
            "marzban on_hold_expire_duration out of range",
        )?)
        .bind(&update.next_plan)
        .bind(update.auto_delete_in_days)
        .bind(now_i64(effective)?)
        .execute(&mut *tx)
        .await?;
        let record = marzban_user_tx(&mut tx, username)
            .await?
            .ok_or(StoreError::Corrupt("updated marzban user disappeared"))?;
        tx.commit().await?;
        Ok(Some(record))
    }

    pub async fn reset_marzban_user_usage(
        &self,
        username: &str,
        now: u64,
    ) -> Result<Option<MarzbanUserRecord>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let Some((subscription_id, subscription_row_id)) =
            lock_marzban_subscription_tx(&mut tx, username).await?
        else {
            tx.commit().await?;
            return Ok(None);
        };
        let mut persisted = load_subscription_tx(&mut tx, subscription_id, true)
            .await?
            .ok_or(StoreError::UnknownSubscription(subscription_id))?;
        let overage = quota_overage_tx(&mut tx, subscription_id)
            .await?
            .values()
            .copied()
            .fold(0u64, u64::saturating_add);
        let effective = now.max(persisted.subscription.last_event_at());
        let used = persisted.subscription.reset_quota_usage(0, effective)?;
        let total_reset = used.saturating_add(overage);
        sqlx::query("DELETE FROM subscription_quota_overage WHERE subscription_id = $1")
            .bind(subscription_row_id)
            .execute(&mut *tx)
            .await?;
        persisted.control_version = persisted.control_version.saturating_add(1);
        persisted.next_event_at = next_event_at(&persisted.subscription)?;
        upsert_subscription(&mut tx, &persisted, now_i64(effective)?, true).await?;
        sqlx::query(
            "UPDATE marzban_users
             SET reset_used_traffic = reset_used_traffic + $2,
                 status = CASE
                     WHEN status IN ('disabled', 'on_hold') THEN status
                     ELSE 'active'
                 END,
                 next_plan = NULL,
                 updated_at = $3
             WHERE subscription_id = $1",
        )
        .bind(subscription_row_id)
        .bind(to_i64(total_reset, "marzban usage out of range")?)
        .bind(now_i64(effective)?)
        .execute(&mut *tx)
        .await?;
        let record = marzban_user_tx(&mut tx, username)
            .await?
            .ok_or(StoreError::Corrupt("reset marzban user disappeared"))?;
        tx.commit().await?;
        Ok(Some(record))
    }

    pub async fn set_marzban_user_owner(
        &self,
        username: &str,
        manager_id: u64,
        now: u64,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let Some((subscription_id, _)) = lock_marzban_subscription_tx(&mut tx, username).await?
        else {
            tx.commit().await?;
            return Ok(false);
        };
        sqlx::query("UPDATE subscriptions SET managed_by = $2, updated_at = $3 WHERE id = $1")
            .bind(id_i64(subscription_id)?)
            .bind(id_i64(manager_id)?)
            .bind(now_i64(now)?)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE marzban_users SET updated_at = $2 WHERE username = $1")
            .bind(username)
            .bind(now_i64(now)?)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }
}
