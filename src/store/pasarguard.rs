//! Frozen PasarGuard v5.6.0 compatibility mapping store methods.

use serde_json::Value;

use super::overage::quota_overage_tx;
use super::*;
use crate::billing::{BillingMode, Subscription};

#[derive(Debug, Clone)]
pub struct NewPasarguardUser {
    pub username: String,
    pub subscription: Subscription,
    pub subscription_token: String,
    pub manager_id: u64,
    pub status: String,
    pub data_limit_reset_strategy: String,
    pub note: Option<String>,
    pub proxy_settings: Value,
    /// Per-protocol Marzban inbound tag lists stored for the /mb facade.
    pub marzban_inbounds: Option<Value>,
    pub on_hold_timeout: Option<u64>,
    pub on_hold_expire_duration: Option<u64>,
    pub next_plan: Option<Value>,
    pub auto_delete_in_days: Option<i32>,
    pub hwid_limit: Option<i32>,
    pub created_at: u64,
}

#[derive(Debug, Clone)]
pub struct PasarguardUserRecord {
    pub username: String,
    pub persisted: PersistedSubscription,
    pub status: String,
    pub data_limit_reset_strategy: String,
    pub note: Option<String>,
    pub proxy_settings: Value,
    /// Per-protocol Marzban inbound tag lists stored for the /mb facade.
    pub marzban_inbounds: Option<Value>,
    pub on_hold_timeout: Option<u64>,
    pub on_hold_expire_duration: Option<u64>,
    pub next_plan: Option<Value>,
    pub auto_delete_in_days: Option<i32>,
    pub hwid_limit: Option<i32>,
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
pub struct PasarguardUserUpdate {
    pub status: String,
    pub data_limit_reset_strategy: String,
    pub note: Option<String>,
    pub proxy_settings: Value,
    /// Per-protocol Marzban inbound tag lists stored for the /mb facade.
    pub marzban_inbounds: Option<Value>,
    pub on_hold_timeout: Option<u64>,
    pub on_hold_expire_duration: Option<u64>,
    pub next_plan: Option<Value>,
    pub auto_delete_in_days: Option<i32>,
    pub hwid_limit: Option<i32>,
    /// `None` leaves the quota byte limit unchanged; `Some(None)` makes it
    /// unlimited; `Some(Some(n))` sets a byte limit.
    pub quota_bytes: Option<Option<u64>>,
    /// `None` leaves expiry unchanged; `Some(None)` means never; `Some(Some(t))`
    /// sets an absolute Unix expiry.
    pub quota_expires_at: Option<Option<u64>>,
}

#[derive(Debug, Clone)]
pub struct PasarguardGroupRecord {
    pub group_id: i64,
    pub access_group_id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub inbound_ids: Vec<String>,
    pub outbound_ids: Vec<String>,
    pub total_users: u64,
}

#[derive(Debug, Clone)]
pub struct SubscriptionUpdateRecord {
    pub created_at: u64,
    pub user_agent: String,
    pub ip: Option<String>,
    pub hwid: Option<String>,
}

macro_rules! pasarguard_user_select {
    ($suffix:literal) => {
        concat!(
            "
    SELECT m.username, m.status, m.data_limit_reset_strategy, m.note, m.proxy_settings,
           m.marzban_inbounds, m.on_hold_timeout, m.on_hold_expire_duration, m.next_plan,
           m.auto_delete_in_days,
           m.hwid_limit, m.reset_used_traffic, m.created_at, m.updated_at,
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
    FROM pasarguard_users m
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

fn decode_pasarguard_user(row: &PgRow) -> Result<PasarguardUserRecord, StoreError> {
    let persisted = decode_subscription(row)?;
    let on_hold_timeout: Option<i64> = row.try_get("on_hold_timeout")?;
    let on_hold_expire_duration: Option<i64> = row.try_get("on_hold_expire_duration")?;
    let managed_by: Option<i64> = row.try_get("managed_by")?;
    let hwid_limit: Option<i32> = row.try_get("hwid_limit")?;
    Ok(PasarguardUserRecord {
        username: row.try_get("username")?,
        persisted,
        status: row.try_get("status")?,
        data_limit_reset_strategy: row.try_get("data_limit_reset_strategy")?,
        note: row.try_get("note")?,
        proxy_settings: row.try_get("proxy_settings")?,
        marzban_inbounds: row.try_get("marzban_inbounds")?,
        on_hold_timeout: optional_u64(on_hold_timeout, "pasarguard on_hold_timeout out of range")?,
        on_hold_expire_duration: optional_u64(
            on_hold_expire_duration,
            "pasarguard on_hold_expire_duration out of range",
        )?,
        next_plan: row.try_get("next_plan")?,
        auto_delete_in_days: row.try_get("auto_delete_in_days")?,
        hwid_limit,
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

async fn pasarguard_user_tx(
    tx: &mut Transaction<'_, Postgres>,
    username: &str,
) -> Result<Option<PasarguardUserRecord>, StoreError> {
    let row = sqlx::query(pasarguard_user_select!(" WHERE m.username = $1"))
        .bind(username)
        .fetch_optional(&mut **tx)
        .await?;
    row.as_ref().map(decode_pasarguard_user).transpose()
}

async fn lock_pasarguard_subscription_tx(
    tx: &mut Transaction<'_, Postgres>,
    username: &str,
) -> Result<Option<(u64, i64)>, StoreError> {
    let subscription_id: Option<i64> = sqlx::query_scalar(
        "SELECT subscription_id FROM pasarguard_users WHERE username = $1 FOR UPDATE",
    )
    .bind(username)
    .fetch_optional(&mut **tx)
    .await?;
    subscription_id
        .map(|id| Ok((u64_from_i64(id)?, id)))
        .transpose()
}

impl PgStore {
    pub async fn pasarguard_user(
        &self,
        username: &str,
    ) -> Result<Option<PasarguardUserRecord>, StoreError> {
        let row = sqlx::query(pasarguard_user_select!(" WHERE m.username = $1"))
            .bind(username)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(decode_pasarguard_user).transpose()
    }

    pub async fn pasarguard_user_by_id(
        &self,
        subscription_id: u64,
    ) -> Result<Option<PasarguardUserRecord>, StoreError> {
        let row = sqlx::query(pasarguard_user_select!(" WHERE m.subscription_id = $1"))
            .bind(id_i64(subscription_id)?)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(decode_pasarguard_user).transpose()
    }

    pub async fn list_pasarguard_users(&self) -> Result<Vec<PasarguardUserRecord>, StoreError> {
        let rows = sqlx::query(pasarguard_user_select!(" ORDER BY m.username"))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(decode_pasarguard_user).collect()
    }

    pub async fn create_pasarguard_user(
        &self,
        input: NewPasarguardUser,
    ) -> Result<PasarguardUserRecord, StoreError> {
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
            "INSERT INTO pasarguard_users
                (username, subscription_id, status, data_limit_reset_strategy, note,
                 proxy_settings, marzban_inbounds, on_hold_timeout, on_hold_expire_duration,
                 next_plan, auto_delete_in_days, hwid_limit, reset_used_traffic, created_at,
                 updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 0, $13, $13)",
        )
        .bind(&input.username)
        .bind(id_i64(subscription_id)?)
        .bind(&input.status)
        .bind(&input.data_limit_reset_strategy)
        .bind(&input.note)
        .bind(&input.proxy_settings)
        .bind(&input.marzban_inbounds)
        .bind(optional_i64(
            input.on_hold_timeout,
            "pasarguard on_hold_timeout out of range",
        )?)
        .bind(optional_i64(
            input.on_hold_expire_duration,
            "pasarguard on_hold_expire_duration out of range",
        )?)
        .bind(&input.next_plan)
        .bind(input.auto_delete_in_days)
        .bind(input.hwid_limit)
        .bind(now_i64(input.created_at)?)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict("User already exists"))?;
        let record = pasarguard_user_tx(&mut tx, &input.username)
            .await?
            .ok_or(StoreError::Corrupt("created pasarguard user disappeared"))?;
        tx.commit().await?;
        Ok(record)
    }

    pub async fn clear_pasarguard_marzban_inbounds(
        &self,
        username: &str,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE pasarguard_users SET marzban_inbounds = NULL WHERE username = $1")
            .bind(username)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn update_pasarguard_user(
        &self,
        username: &str,
        update: PasarguardUserUpdate,
        now: u64,
    ) -> Result<Option<PasarguardUserRecord>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let Some((subscription_id, subscription_row_id)) =
            lock_pasarguard_subscription_tx(&mut tx, username).await?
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
            "UPDATE pasarguard_users
             SET status = $2,
                 data_limit_reset_strategy = $3,
                 note = $4,
                 proxy_settings = $5,
                 marzban_inbounds = $6,
                 on_hold_timeout = $7,
                 on_hold_expire_duration = $8,
                 next_plan = $9,
                 auto_delete_in_days = $10,
                 hwid_limit = $11,
                 updated_at = $12
             WHERE subscription_id = $1",
        )
        .bind(subscription_row_id)
        .bind(&update.status)
        .bind(&update.data_limit_reset_strategy)
        .bind(&update.note)
        .bind(&update.proxy_settings)
        .bind(&update.marzban_inbounds)
        .bind(optional_i64(
            update.on_hold_timeout,
            "pasarguard on_hold_timeout out of range",
        )?)
        .bind(optional_i64(
            update.on_hold_expire_duration,
            "pasarguard on_hold_expire_duration out of range",
        )?)
        .bind(&update.next_plan)
        .bind(update.auto_delete_in_days)
        .bind(update.hwid_limit)
        .bind(now_i64(effective)?)
        .execute(&mut *tx)
        .await?;
        let record = pasarguard_user_tx(&mut tx, username)
            .await?
            .ok_or(StoreError::Corrupt("updated pasarguard user disappeared"))?;
        tx.commit().await?;
        Ok(Some(record))
    }

    pub async fn reset_pasarguard_user_usage(
        &self,
        username: &str,
        now: u64,
    ) -> Result<Option<PasarguardUserRecord>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let Some((subscription_id, subscription_row_id)) =
            lock_pasarguard_subscription_tx(&mut tx, username).await?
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
            "UPDATE pasarguard_users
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
        .bind(to_i64(total_reset, "pasarguard usage out of range")?)
        .bind(now_i64(effective)?)
        .execute(&mut *tx)
        .await?;
        let record = pasarguard_user_tx(&mut tx, username)
            .await?
            .ok_or(StoreError::Corrupt("reset pasarguard user disappeared"))?;
        tx.commit().await?;
        Ok(Some(record))
    }

    pub async fn set_pasarguard_user_owner(
        &self,
        username: &str,
        manager_id: u64,
        now: u64,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let Some((subscription_id, _)) = lock_pasarguard_subscription_tx(&mut tx, username).await?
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
        sqlx::query("UPDATE pasarguard_users SET updated_at = $2 WHERE username = $1")
            .bind(username)
            .bind(now_i64(now)?)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// List sheed Access Groups mapped onto stable numeric PasarGuard group IDs.
    /// Missing mappings are allocated transactionally when first observed.
    pub async fn list_pasarguard_groups(
        &self,
        now: u64,
    ) -> Result<Vec<PasarguardGroupRecord>, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO pasarguard_groups (access_group_id, created_at)
             SELECT access_group_id, $1 FROM access_groups
             ORDER BY created_at, access_group_id
             ON CONFLICT (access_group_id) DO NOTHING",
        )
        .bind(now_i64(now)?)
        .execute(&mut *tx)
        .await?;
        let access_groups = access_groups::list_access_groups_tx(&mut tx).await?;
        let rows = sqlx::query(
            "SELECT g.group_id, g.access_group_id,
                    (SELECT COUNT(*)
                     FROM pasarguard_users m
                     JOIN subscriptions s ON s.id = m.subscription_id
                     WHERE s.access_group_id = g.access_group_id)::bigint AS total_users
             FROM pasarguard_groups g
             ORDER BY g.group_id",
        )
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let by_id: BTreeMap<String, AccessGroupRecord> = access_groups
            .into_iter()
            .map(|group| (group.access_group_id.clone(), group))
            .collect();
        let mut groups = Vec::with_capacity(rows.len());
        for row in &rows {
            let group_id: i64 = row.try_get("group_id")?;
            let access_group_id: String = row.try_get("access_group_id")?;
            let total_users: i64 = row.try_get("total_users")?;
            let Some(access) = by_id.get(&access_group_id) else {
                continue;
            };
            groups.push(PasarguardGroupRecord {
                group_id,
                access_group_id: access.access_group_id.clone(),
                name: access.name.clone(),
                description: access.description.clone(),
                enabled: access.enabled,
                inbound_ids: access.inbound_ids.clone(),
                outbound_ids: access.outbound_ids.clone(),
                total_users: u64_from_i64(total_users)?,
            });
        }
        Ok(groups)
    }

    pub async fn record_subscription_update(
        &self,
        subscription_id: u64,
        user_agent: &str,
        ip: Option<&str>,
        hwid: Option<&str>,
        now: u64,
    ) -> Result<(), StoreError> {
        let user_agent: String = user_agent.chars().take(512).collect();
        sqlx::query(
            "INSERT INTO subscription_update_log
                (subscription_id, user_agent, created_at, ip, hwid)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (subscription_id, user_agent) DO UPDATE SET
                created_at = GREATEST(subscription_update_log.created_at, EXCLUDED.created_at),
                ip = COALESCE(EXCLUDED.ip, subscription_update_log.ip),
                hwid = COALESCE(EXCLUDED.hwid, subscription_update_log.hwid)",
        )
        .bind(id_i64(subscription_id)?)
        .bind(user_agent)
        .bind(now_i64(now)?)
        .bind(ip)
        .bind(hwid)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_subscription_updates(
        &self,
        subscription_id: u64,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<SubscriptionUpdateRecord>, u64), StoreError> {
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM subscription_update_log WHERE subscription_id = $1",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_one(&self.pool)
        .await?;
        let rows = sqlx::query(
            "SELECT created_at, user_agent, ip, hwid
             FROM subscription_update_log
             WHERE subscription_id = $1
             ORDER BY created_at DESC, user_agent
             LIMIT $2 OFFSET $3",
        )
        .bind(id_i64(subscription_id)?)
        .bind(limit.clamp(1, 200) as i64)
        .bind(offset as i64)
        .fetch_all(&self.pool)
        .await?;
        let mut updates = Vec::with_capacity(rows.len());
        for row in &rows {
            updates.push(SubscriptionUpdateRecord {
                created_at: u64_from_i64(row.try_get("created_at")?)?,
                user_agent: row.try_get("user_agent")?,
                ip: row.try_get("ip")?,
                hwid: row.try_get("hwid")?,
            });
        }
        Ok((updates, u64_from_i64(total)?))
    }
}
