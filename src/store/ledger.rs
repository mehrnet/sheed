//! Ledger store methods.

use super::*;

impl PgStore {
    pub async fn load_subscription(
        &self,
        subscription_id: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        let row = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions WHERE id = $1",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_subscription).transpose()
    }
    pub async fn load_subscriptions(
        &self,
        subscription_ids: &[u64],
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        if subscription_ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids = subscription_ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;
        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions
             WHERE id = ANY($1) ORDER BY id",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(decode_subscription)
            .collect::<Result<Vec<_>, _>>()
    }
    /// Atomically activate a quota on a locked subscription row.
    pub async fn activate(
        &self,
        subscription_id: u64,
        quota: crate::billing::Quota,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let Some(mut item) = load_subscription_tx(&mut tx, subscription_id, true).await? else {
            tx.commit().await?;
            return Ok(None);
        };
        if billing_mode_tx(&mut tx, subscription_id).await?
            == Some(crate::billing::BillingMode::Fixed)
        {
            return Err(crate::billing::BillingError::FixedBillingNoStacking.into());
        }
        let effective = now.max(item.subscription.last_event_at());
        item.subscription.activate(quota, effective)?;
        item.control_version = item.control_version.saturating_add(1);
        item.next_event_at = next_event_at(&item.subscription)?;
        upsert_subscription(&mut tx, &item, now_i64(effective)?, true).await?;
        tx.commit().await?;
        Ok(Some(item))
    }

    /// Update the single fixed-billing quota (#0) in place.
    pub async fn set_fixed_quota(
        &self,
        subscription_id: u64,
        bytes: Option<Option<u64>>,
        expires_at: Option<Option<u64>>,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let Some(mut item) = load_subscription_tx(&mut tx, subscription_id, true).await? else {
            tx.commit().await?;
            return Ok(None);
        };
        if billing_mode_tx(&mut tx, subscription_id).await?
            != Some(crate::billing::BillingMode::Fixed)
        {
            return Err(StoreError::Conflict(
                "quota updates require fixed billing mode",
            ));
        }
        let effective = now.max(item.subscription.last_event_at());
        item.subscription
            .set_fixed_quota(bytes, expires_at, effective)?;
        item.control_version = item.control_version.saturating_add(1);
        item.next_event_at = next_event_at(&item.subscription)?;
        upsert_subscription(&mut tx, &item, now_i64(effective)?, true).await?;
        tx.commit().await?;
        Ok(Some(item))
    }

    /// Switch a subscription between stacked and fixed billing modes.
    pub async fn set_billing_mode(
        &self,
        subscription_id: u64,
        mode: crate::billing::BillingMode,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let Some(mut item) = load_subscription_tx(&mut tx, subscription_id, true).await? else {
            tx.commit().await?;
            return Ok(None);
        };
        let current_mode = billing_mode_tx(&mut tx, subscription_id)
            .await?
            .ok_or(StoreError::UnknownSubscription(subscription_id))?;
        if current_mode == mode {
            tx.commit().await?;
            return Ok(Some(item));
        }
        if mode == crate::billing::BillingMode::Fixed {
            let quotas = item.subscription.quotas();
            if !(quotas.is_empty() || (quotas.len() == 1 && quotas[0].id() == 0)) {
                return Err(StoreError::Conflict(
                    "fixed billing requires an empty quota set or only quota #0",
                ));
            }
        }
        sqlx::query("UPDATE subscriptions SET billing_mode = $2 WHERE id = $1")
            .bind(id_i64(subscription_id)?)
            .bind(mode.as_str())
            .execute(&mut *tx)
            .await?;
        let effective = now.max(item.subscription.last_event_at());
        item.control_version = item.control_version.saturating_add(1);
        item.next_event_at = next_event_at(&item.subscription)?;
        upsert_subscription(&mut tx, &item, now_i64(effective)?, true).await?;
        tx.commit().await?;
        Ok(Some(item))
    }
    pub async fn burn_quota(
        &self,
        subscription_id: u64,
        quota_id: u64,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        self.update(subscription_id, now, |subscription, effective| {
            subscription.burn(quota_id, effective)
        })
        .await
    }
    pub async fn void_quota(
        &self,
        subscription_id: u64,
        quota_id: u64,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        self.update(subscription_id, now, |subscription, effective| {
            subscription.void_quota(quota_id, effective)
        })
        .await
    }
    pub async fn batch_activate(
        &self,
        subscription_ids: &[u64],
        quota: crate::billing::Quota,
        now: u64,
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        self.batch_update(subscription_ids, now, |subscription, effective, mode| {
            if mode == crate::billing::BillingMode::Fixed {
                return Err(crate::billing::BillingError::FixedBillingNoStacking);
            }
            subscription.activate(quota, effective)?;
            Ok(true)
        })
        .await
    }
    /// Apply one billing mutation to every selected subscription in a single
    /// transaction. Any error rolls the whole batch back.
    pub async fn batch_update<F>(
        &self,
        subscription_ids: &[u64],
        now: u64,
        mut change: F,
    ) -> Result<Vec<PersistedSubscription>, StoreError>
    where
        F: FnMut(&mut Subscription, u64, crate::billing::BillingMode) -> Result<bool, BillingError>,
    {
        let mut ids = subscription_ids.to_vec();
        ids.sort_unstable();
        ids.dedup();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql_ids = ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;

        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at, billing_mode
             FROM subscriptions
             WHERE id = ANY($1)
             ORDER BY id
             FOR UPDATE",
        )
        .bind(&sql_ids)
        .fetch_all(&mut *tx)
        .await?;
        let mut items = rows
            .iter()
            .map(decode_subscription)
            .collect::<Result<Vec<_>, StoreError>>()?;
        let mut modes = BTreeMap::new();
        for row in &rows {
            let id = u64_from_i64(row.try_get("id")?)?;
            let mode: String = row.try_get("billing_mode")?;
            modes.insert(id, parse_billing_mode(&mode)?);
        }
        if items.len() != ids.len() {
            let existing: std::collections::BTreeSet<u64> =
                items.iter().map(|item| item.id).collect();
            let missing = ids
                .into_iter()
                .find(|id| !existing.contains(id))
                .unwrap_or_default();
            return Err(StoreError::UnknownSubscription(missing));
        }

        let mut changed = Vec::with_capacity(items.len());
        for item in &mut items {
            let effective = now.max(item.subscription.last_event_at());
            let mode = modes
                .get(&item.id)
                .copied()
                .ok_or(StoreError::UnknownSubscription(item.id))?;
            if change(&mut item.subscription, effective, mode)? {
                item.control_version = item.control_version.saturating_add(1);
                item.next_event_at = next_event_at(&item.subscription)?;
                upsert_subscription(&mut tx, item, now_i64(effective)?, true).await?;
                changed.push(item.clone());
            }
        }
        tx.commit().await?;
        Ok(changed)
    }
    async fn update<F>(
        &self,
        subscription_id: u64,
        now: u64,
        change: F,
    ) -> Result<Option<PersistedSubscription>, StoreError>
    where
        F: FnOnce(&mut Subscription, u64) -> Result<bool, BillingError>,
    {
        let mut tx = self.pool.begin().await?;
        let Some(mut item) = load_subscription_tx(&mut tx, subscription_id, true).await? else {
            tx.commit().await?;
            return Ok(None);
        };
        let effective = now.max(item.subscription.last_event_at());
        if !change(&mut item.subscription, effective)? {
            tx.commit().await?;
            return Ok(None);
        }
        item.control_version = item.control_version.saturating_add(1);
        item.next_event_at = next_event_at(&item.subscription)?;
        upsert_subscription(&mut tx, &item, now_i64(effective)?, true).await?;
        tx.commit().await?;
        Ok(Some(item))
    }
    pub async fn save_subscription(
        &self,
        subscription: &Subscription,
        control_version: i64,
        now: u64,
    ) -> Result<(), StoreError> {
        self.save_subscriptions(&[(subscription.id(), subscription, control_version)], now)
            .await
    }
    pub async fn save_subscriptions(
        &self,
        states: &[(u64, &Subscription, i64)],
        now: u64,
    ) -> Result<(), StoreError> {
        if states.is_empty() {
            return Ok(());
        }
        let mut ids: Vec<u64> = states.iter().map(|(id, _, _)| *id).collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() != states.len() {
            return Err(StoreError::Conflict(
                "a subscription appears more than once in the save",
            ));
        }
        let sql_ids = ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query(
            "SELECT id, control_version FROM subscriptions
             WHERE id = ANY($1) ORDER BY id FOR UPDATE",
        )
        .bind(&sql_ids)
        .fetch_all(&mut *tx)
        .await?;
        let stored: BTreeMap<u64, i64> = rows
            .iter()
            .map(|row| {
                Ok((
                    u64_from_i64(row.try_get("id")?)?,
                    row.try_get("control_version")?,
                ))
            })
            .collect::<Result<_, StoreError>>()?;
        for (id, subscription, control_version) in states {
            if let Some(current) = stored.get(id)
                && *current > *control_version
            {
                return Err(StoreError::Conflict(
                    "refusing to overwrite a newer subscription control version",
                ));
            }
            let persisted = PersistedSubscription {
                id: *id,
                subscription: (*subscription).clone(),
                control_version: *control_version,
                next_event_at: next_event_at(subscription)?,
            };
            upsert_subscription(&mut tx, &persisted, now_i64(now)?, true).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

pub(super) async fn load_subscriptions_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_ids: &[u64],
) -> Result<Vec<PersistedSubscription>, StoreError> {
    if subscription_ids.is_empty() {
        return Ok(Vec::new());
    }
    let ids = subscription_ids
        .iter()
        .map(|id| id_i64(*id))
        .collect::<Result<Vec<_>, _>>()?;
    let rows = sqlx::query(
        "SELECT id, control_version, state, next_event_at FROM subscriptions
         WHERE id = ANY($1) ORDER BY id",
    )
    .bind(&ids)
    .fetch_all(&mut **tx)
    .await?;
    rows.iter()
        .map(decode_subscription)
        .collect::<Result<Vec<_>, _>>()
}
