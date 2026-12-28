//! Subscriptions store methods.

use super::*;

async fn insert_subscription_row(
    tx: &mut Transaction<'_, Postgres>,
    subscription: &Subscription,
    name: Option<&str>,
    user_id: u64,
    billing_mode: BillingMode,
    control_version: i64,
    now: u64,
) -> Result<(), StoreError> {
    let blob = postcard::to_stdvec(&subscription.snapshot())?;
    sqlx::query(
        "INSERT INTO subscriptions
            (id, user_id, name, billing_mode, control_version, state, next_event_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(id_i64(subscription.id())?)
    .bind(id_i64(user_id)?)
    .bind(name)
    .bind(billing_mode.as_str())
    .bind(control_version)
    .bind(blob)
    .bind(next_event_at(subscription)?)
    .bind(now_i64(now)?)
    .execute(&mut **tx)
    .await
    .map_err(map_conflict("subscription already exists"))?;
    Ok(())
}

fn decode_subscription_summary_row(
    row: &sqlx::postgres::PgRow,
) -> Result<SubscriptionSummary, StoreError> {
    let item = decode_subscription(row)?;
    let name: Option<String> = row.try_get("name")?;
    let user_id: i64 = row.try_get("user_id")?;
    let billing_mode: String = row.try_get("billing_mode")?;
    let remaining_bytes = item.subscription.estimated_remaining_bytes();
    let overage_bytes = u64_from_i64(row.try_get("overage_bytes")?)?;
    let net_remaining_bytes = remaining_bytes.map(|remaining| {
        i64::try_from(remaining)
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::try_from(overage_bytes).unwrap_or(i64::MAX))
    });
    Ok(SubscriptionSummary {
        id: item.id,
        user_id: u64_from_i64(user_id)?,
        name,
        billing_mode: parse_billing_mode(&billing_mode)?,
        control_version: item.control_version,
        access_group_id: row.try_get("access_group_id")?,
        active_quota_id: item.subscription.active().map(|quota| quota.id()),
        remaining_bytes,
        overage_bytes,
        net_remaining_bytes,
        quotas: item.subscription.quotas().len(),
        last_event_at: item.subscription.last_event_at(),
        last_usage_at: row
            .try_get::<Option<i64>, _>("last_usage_at")?
            .map(u64_from_i64)
            .transpose()?,
    })
}

pub(super) async fn list_subscription_summaries_tx(
    tx: &mut Transaction<'_, Postgres>,
    limit: usize,
) -> Result<Vec<SubscriptionSummary>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, user_id, name, billing_mode, control_version, state, next_event_at,
                last_usage_at, access_group_id,
                COALESCE((SELECT SUM(bytes) FROM subscription_quota_overage o
                          WHERE o.subscription_id = subscriptions.id), 0)::bigint AS overage_bytes
         FROM subscriptions ORDER BY id LIMIT $1",
    )
    .bind(limit.clamp(1, 1000) as i64)
    .fetch_all(&mut **tx)
    .await?;
    rows.iter().map(decode_subscription_summary_row).collect()
}

pub(super) async fn channel_summaries_for_user_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: u64,
) -> Result<Vec<SubscriptionSummary>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, user_id, name, billing_mode, control_version, state, next_event_at,
                last_usage_at, access_group_id,
                COALESCE((SELECT SUM(bytes) FROM subscription_quota_overage o
                          WHERE o.subscription_id = subscriptions.id), 0)::bigint AS overage_bytes
         FROM subscriptions
         WHERE user_id = $1 ORDER BY id",
    )
    .bind(id_i64(user_id)?)
    .fetch_all(&mut **tx)
    .await?;
    rows.iter().map(decode_subscription_summary_row).collect()
}

pub(super) async fn subscription_token_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: u64,
) -> Result<Option<String>, StoreError> {
    let row = sqlx::query("SELECT subscription_token FROM subscriptions WHERE id = $1")
        .bind(id_i64(id)?)
        .fetch_optional(&mut **tx)
        .await?;
    match row {
        Some(row) => row.try_get("subscription_token").map_err(Into::into),
        None => Ok(None),
    }
}

pub(super) async fn subscription_manager_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: u64,
) -> Result<Option<Option<u64>>, StoreError> {
    let row = sqlx::query("SELECT managed_by FROM subscriptions WHERE id = $1")
        .bind(id_i64(id)?)
        .fetch_optional(&mut **tx)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let manager: Option<i64> = row.try_get("managed_by")?;
    Ok(Some(manager.map(u64_from_i64).transpose()?))
}

pub(super) async fn list_subscriptions_page_scoped_tx(
    tx: &mut Transaction<'_, Postgres>,
    query: Option<&str>,
    after: Option<u64>,
    limit: usize,
    managed_by: Option<u64>,
) -> Result<SubscriptionPage, StoreError> {
    let limit = limit.clamp(1, 1000) as i64;
    let pattern = query
        .filter(|value| !value.is_empty())
        .map(|value| format!("%{}%", escape_like(value)));
    let rows = sqlx::query(
        "SELECT id, user_id, name, billing_mode, control_version, state, next_event_at,
                last_usage_at, access_group_id,
                COALESCE((SELECT SUM(bytes) FROM subscription_quota_overage o
                          WHERE o.subscription_id = subscriptions.id), 0)::bigint
                    AS overage_bytes
         FROM subscriptions
         WHERE ($1::text IS NULL OR id::text ILIKE $1 ESCAPE '\\' OR name ILIKE $1 ESCAPE '\\')
           AND ($2::bigint IS NULL OR id > $2)
           AND ($4::bigint IS NULL OR managed_by = $4)
         ORDER BY id
         LIMIT $3",
    )
    .bind(pattern.as_deref())
    .bind(after.map(id_i64).transpose()?)
    .bind(limit + 1)
    .bind(managed_by.map(id_i64).transpose()?)
    .fetch_all(&mut **tx)
    .await?;

    let mut items = rows
        .iter()
        .map(decode_subscription_summary_row)
        .collect::<Result<Vec<_>, StoreError>>()?;
    let has_more = items.len() as i64 > limit;
    if has_more {
        items.truncate(limit as usize);
    }
    let next_cursor = if has_more {
        items.last().map(|item| item.id)
    } else {
        None
    };
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM subscriptions
         WHERE ($1::text IS NULL OR id::text ILIKE $1 ESCAPE '\\' OR name ILIKE $1 ESCAPE '\\')
           AND ($2::bigint IS NULL OR managed_by = $2)",
    )
    .bind(pattern.as_deref())
    .bind(managed_by.map(id_i64).transpose()?)
    .fetch_one(&mut **tx)
    .await?;
    Ok(SubscriptionPage {
        items,
        total: u64_from_i64(total)?,
        next_cursor,
    })
}

impl PgStore {
    pub async fn count_subscriptions(&self) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM subscriptions")
            .fetch_one(&self.pool)
            .await?;
        u64_from_i64(count)
    }
    pub async fn list_subscriptions(
        &self,
        limit: usize,
    ) -> Result<Vec<SubscriptionSummary>, StoreError> {
        Ok(self.list_subscriptions_page(None, None, limit).await?.items)
    }
    /// Search and keyset-paginate subscriptions by id.
    pub async fn list_subscriptions_page(
        &self,
        query: Option<&str>,
        after: Option<u64>,
        limit: usize,
    ) -> Result<SubscriptionPage, StoreError> {
        self.list_subscriptions_page_scoped(query, after, limit, None)
            .await
    }
    /// Search and keyset-paginate subscriptions, optionally restricted to one
    /// managing admin.
    pub async fn list_subscriptions_page_scoped(
        &self,
        query: Option<&str>,
        after: Option<u64>,
        limit: usize,
        managed_by: Option<u64>,
    ) -> Result<SubscriptionPage, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let page = snapshot
            .list_subscriptions_page_scoped(query, after, limit, managed_by)
            .await?;
        snapshot.finish().await?;
        Ok(page)
    }
    /// Allocate the next machine-appointed subscription id.
    pub async fn next_subscription_id(&self) -> Result<u64, StoreError> {
        let id: i64 = sqlx::query_scalar("SELECT nextval('subscription_id_seq')")
            .fetch_one(&self.pool)
            .await?;
        u64_from_i64(id)
    }
    /// Billing mode for one subscription. `None` means it does not exist.
    pub async fn subscription_billing_mode(
        &self,
        id: u64,
    ) -> Result<Option<BillingMode>, StoreError> {
        let value: Option<String> =
            sqlx::query_scalar("SELECT billing_mode FROM subscriptions WHERE id = $1")
                .bind(id_i64(id)?)
                .fetch_optional(&self.pool)
                .await?;
        value.as_deref().map(parse_billing_mode).transpose()
    }

    /// Insert a subscription using an explicitly supplied id.
    ///
    /// The generated-id sequence is advanced in the same transaction so later
    /// machine-allocated ids cannot collide with the imported row.
    pub async fn insert_imported_subscription(
        &self,
        subscription: &Subscription,
        name: Option<&str>,
        user_id: u64,
        billing_mode: BillingMode,
        manager_id: u64,
        control_version: i64,
        now: u64,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        insert_subscription_row(
            &mut tx,
            subscription,
            name,
            user_id,
            billing_mode,
            control_version,
            now,
        )
        .await?;
        sqlx::query(
            "SELECT setval(
                 'subscription_id_seq',
                 GREATEST($1::bigint, COALESCE((SELECT last_value FROM subscription_id_seq), 0)),
                 TRUE
             )",
        )
        .bind(id_i64(subscription.id())?)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE subscriptions SET managed_by = $2 WHERE id = $1")
            .bind(id_i64(subscription.id())?)
            .bind(id_i64(manager_id)?)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Insert a new subscription without overwriting an existing row.
    pub async fn insert_subscription(
        &self,
        subscription: &Subscription,
        control_version: i64,
        now: u64,
    ) -> Result<(), StoreError> {
        self.insert_subscription_named(subscription, None, control_version, now)
            .await
    }
    /// Insert a new subscription as its own user.
    pub async fn insert_subscription_for_user(
        &self,
        subscription: &Subscription,
        user_id: u64,
        control_version: i64,
        now: u64,
    ) -> Result<(), StoreError> {
        self.insert_subscription_named_for_user(subscription, None, user_id, control_version, now)
            .await
    }
    /// Insert a new subscription with an optional display name.
    pub async fn insert_subscription_named(
        &self,
        subscription: &Subscription,
        name: Option<&str>,
        control_version: i64,
        now: u64,
    ) -> Result<(), StoreError> {
        self.insert_subscription_named_for_user(
            subscription,
            name,
            subscription.id(),
            control_version,
            now,
        )
        .await
    }
    /// Insert a new subscription as a channel of `user_id`.
    pub async fn insert_subscription_named_for_user(
        &self,
        subscription: &Subscription,
        name: Option<&str>,
        user_id: u64,
        control_version: i64,
        now: u64,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        insert_subscription_row(
            &mut tx,
            subscription,
            name,
            user_id,
            BillingMode::Stacked,
            control_version,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Managing panel admin for a subscription. `None` means the subscription
    /// does not exist; `Some(None)` means it is unowned.
    pub async fn subscription_manager(&self, id: u64) -> Result<Option<Option<u64>>, StoreError> {
        let row = sqlx::query("SELECT managed_by FROM subscriptions WHERE id = $1")
            .bind(id_i64(id)?)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let manager: Option<i64> = row.try_get("managed_by")?;
        Ok(Some(manager.map(u64_from_i64).transpose()?))
    }
    pub async fn set_subscription_manager(
        &self,
        id: u64,
        manager_id: u64,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query("UPDATE subscriptions SET managed_by = $2 WHERE id = $1")
            .bind(id_i64(id)?)
            .bind(id_i64(manager_id)?)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
    /// The public user that owns a channel subscription.
    pub async fn user_id_for_subscription(&self, id: u64) -> Result<Option<u64>, StoreError> {
        let row = sqlx::query("SELECT user_id FROM subscriptions WHERE id = $1")
            .bind(id_i64(id)?)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|row| {
            let user_id: i64 = row.try_get("user_id")?;
            u64_from_i64(user_id)
        })
        .transpose()
    }
    /// All channel subscription ids for a user, oldest first.
    pub async fn subscription_ids_for_user(&self, user_id: u64) -> Result<Vec<u64>, StoreError> {
        let rows = sqlx::query_scalar::<_, i64>(
            "SELECT id FROM subscriptions WHERE user_id = $1 ORDER BY id",
        )
        .bind(id_i64(user_id)?)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(u64_from_i64).collect()
    }
    /// Channel summaries for a public user, oldest first.
    pub async fn channel_summaries_for_user(
        &self,
        user_id: u64,
    ) -> Result<Vec<SubscriptionSummary>, StoreError> {
        let ids = self.subscription_ids_for_user(user_id).await?;
        let mut summaries = Vec::with_capacity(ids.len());
        for id in ids {
            let Some(item) = self.load_subscription(id).await? else {
                continue;
            };
            let name = self.subscription_name(id).await?;
            let remaining_bytes = item.subscription.estimated_remaining_bytes();
            let overage_bytes = self
                .quota_overage(id)
                .await?
                .values()
                .copied()
                .fold(0u64, u64::saturating_add);
            let net_remaining_bytes = remaining_bytes.map(|remaining| {
                i64::try_from(remaining)
                    .unwrap_or(i64::MAX)
                    .saturating_sub(i64::try_from(overage_bytes).unwrap_or(i64::MAX))
            });
            let billing_mode: String =
                sqlx::query_scalar("SELECT billing_mode FROM subscriptions WHERE id = $1")
                    .bind(id_i64(id)?)
                    .fetch_one(&self.pool)
                    .await?;
            summaries.push(SubscriptionSummary {
                id,
                user_id,
                name,
                billing_mode: parse_billing_mode(&billing_mode)?,
                control_version: item.control_version,
                access_group_id: self.subscription_access_group(id).await?,
                active_quota_id: item.subscription.active().map(|quota| quota.id()),
                remaining_bytes,
                overage_bytes,
                net_remaining_bytes,
                quotas: item.subscription.quotas().len(),
                last_event_at: item.subscription.last_event_at(),
                last_usage_at: self.subscription_last_usage(id).await?,
            });
        }
        Ok(summaries)
    }
    pub async fn subscription_access_group(&self, id: u64) -> Result<Option<String>, StoreError> {
        sqlx::query_scalar("SELECT access_group_id FROM subscriptions WHERE id = $1")
            .bind(id_i64(id)?)
            .fetch_optional(&self.pool)
            .await?
            .flatten()
            .map(Ok)
            .transpose()
    }

    pub async fn subscription_token(&self, id: u64) -> Result<Option<String>, StoreError> {
        sqlx::query_scalar("SELECT subscription_token FROM subscriptions WHERE id = $1")
            .bind(id_i64(id)?)
            .fetch_optional(&self.pool)
            .await?
            .flatten()
            .map(Ok)
            .transpose()
    }

    pub async fn subscription_last_usage(&self, id: u64) -> Result<Option<u64>, StoreError> {
        let value: Option<i64> =
            sqlx::query_scalar("SELECT last_usage_at FROM subscriptions WHERE id = $1")
                .bind(id_i64(id)?)
                .fetch_optional(&self.pool)
                .await?
                .flatten();
        value.map(u64_from_i64).transpose()
    }
    /// Move a subscription under a public user.
    pub async fn set_subscription_user(&self, id: u64, user_id: u64) -> Result<bool, StoreError> {
        let updated = sqlx::query("UPDATE subscriptions SET user_id = $2 WHERE id = $1")
            .bind(id_i64(id)?)
            .bind(id_i64(user_id)?)
            .execute(&self.pool)
            .await?
            .rows_affected()
            > 0;
        Ok(updated)
    }
    /// Read the display name for an existing subscription.
    pub async fn subscription_name(&self, id: u64) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT name FROM subscriptions WHERE id = $1")
            .bind(id_i64(id)?)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(row) => Ok(row.try_get("name")?),
            None => Ok(None),
        }
    }
    pub async fn load_all(&self) -> Result<PersistedMaster, StoreError> {
        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;
        let subscriptions = rows
            .iter()
            .map(decode_subscription)
            .collect::<Result<Vec<_>, _>>()?;

        let rows = sqlx::query(
            "SELECT node_id, subscription_id FROM assignments ORDER BY node_id, subscription_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let assignments = rows
            .iter()
            .map(|row| {
                let node: String = row.try_get("node_id")?;
                let subscription: i64 = row.try_get("subscription_id")?;
                Ok((parse_id(&node)?, u64_from_i64(subscription)?))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;

        Ok(PersistedMaster {
            subscriptions,
            assignments,
        })
    }
}
