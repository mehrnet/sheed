//! Reports store methods.

use super::*;

impl PgStore {
    /// Apply usage to one or more subscriptions in a single transaction.
    ///
    /// Rows are locked in ascending id order to avoid deadlocks between
    /// concurrent report batches.
    pub async fn apply_reports(
        &self,
        updates: &[ReportUpdate],
        now: u64,
    ) -> Result<Vec<ReportApply>, StoreError> {
        if updates.is_empty() {
            return Ok(Vec::new());
        }
        let mut ids = updates
            .iter()
            .map(|update| id_i64(update.subscription_id))
            .collect::<Result<Vec<_>, _>>()?;
        ids.sort_unstable();
        ids.dedup();

        let mut tx = self.pool.begin().await?;
        for id in &ids {
            sqlx::query("SELECT id FROM subscriptions WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        }

        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions
             WHERE id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;
        let mut persisted: BTreeMap<u64, PersistedSubscription> = BTreeMap::new();
        for row in &rows {
            let item = decode_subscription(row)?;
            persisted.insert(item.id, item);
        }

        let mut results = Vec::with_capacity(updates.len());
        for update in updates {
            let Some(item) = persisted.get_mut(&update.subscription_id) else {
                results.push(ReportApply::UnknownSubscription(update.subscription_id));
                continue;
            };
            let effective = now.max(item.subscription.last_event_at());
            let charge = item.subscription.advance(effective, update.bytes)?;
            crate::store::overage::record(&mut tx, item, &charge, now).await?;
            item.control_version = item.control_version.saturating_add(1);
            item.next_event_at = next_event_at(&item.subscription)?;
            upsert_subscription(&mut tx, item, now_i64(effective)?, true).await?;
            if update.bytes > 0 {
                sqlx::query(
                    "UPDATE subscriptions
                     SET last_usage_at = GREATEST(COALESCE(last_usage_at, 0), $2)
                     WHERE id = $1",
                )
                .bind(id_i64(update.subscription_id)?)
                .bind(now_i64(effective)?)
                .execute(&mut *tx)
                .await?;
                observations::record_usage_window_tx(
                    &mut tx,
                    update.subscription_id,
                    effective,
                    update.bytes,
                )
                .await?;
            }
            results.push(ReportApply::Applied(AppliedReport {
                subscription_id: update.subscription_id,
                subscription: item.subscription.clone(),
                control_version: item.control_version,
                charge,
            }));
        }

        tx.commit().await?;
        Ok(results)
    }
    /// Process subscriptions whose next time event is due.
    ///
    /// `FOR UPDATE SKIP LOCKED` makes two master processes safe: each row is
    /// advanced by exactly one ticker. Only visible changes bump the control
    /// version and emit a notification.
    pub async fn tick_due(
        &self,
        now: u64,
        limit: usize,
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now_i = now_i64(now)?;
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query(
            "SELECT id FROM subscriptions
             WHERE next_event_at IS NOT NULL AND next_event_at <= $1
             ORDER BY next_event_at, id
             LIMIT $2
             FOR UPDATE SKIP LOCKED",
        )
        .bind(now_i)
        .bind(limit as i64)
        .fetch_all(&mut *tx)
        .await?;
        let ids: Vec<i64> = rows.iter().map(|row| row.get("id")).collect();
        if ids.is_empty() {
            tx.commit().await?;
            return Ok(Vec::new());
        }

        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions
             WHERE id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;

        let mut changed = Vec::new();
        for row in &rows {
            let mut item = decode_subscription(row)?;
            let effective = now.max(item.subscription.last_event_at());
            let before = fingerprint(&item.subscription);
            item.subscription.advance(effective, 0)?;
            let visible = before != fingerprint(&item.subscription);
            if visible {
                item.control_version = item.control_version.saturating_add(1);
            }
            item.next_event_at = next_event_at(&item.subscription)?;
            upsert_subscription(&mut tx, &item, now_i64(effective)?, visible).await?;
            if visible {
                changed.push(item);
            }
        }

        tx.commit().await?;
        Ok(changed)
    }
}
