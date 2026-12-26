//! Assignments store methods.

use super::*;

impl PgStore {
    pub async fn assignments_for(&self, node_id: Id) -> Result<Vec<u64>, StoreError> {
        let rows = sqlx::query(
            "SELECT subscription_id FROM assignments WHERE node_id = $1 ORDER BY subscription_id",
        )
        .bind(node_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: i64 = row.try_get("subscription_id")?;
                u64_from_i64(id)
            })
            .collect()
    }
    pub async fn nodes_for(&self, subscription_id: u64) -> Result<Vec<Id>, StoreError> {
        let rows = sqlx::query(
            "SELECT node_id FROM assignments WHERE subscription_id = $1 ORDER BY node_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: String = row.try_get("node_id")?;
                parse_id(&id)
            })
            .collect()
    }
    pub async fn is_assigned(&self, node_id: Id, subscription_id: u64) -> Result<bool, StoreError> {
        let row =
            sqlx::query("SELECT 1 FROM assignments WHERE node_id = $1 AND subscription_id = $2")
                .bind(node_id.to_string())
                .bind(id_i64(subscription_id)?)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.is_some())
    }
    pub async fn save_assignment(
        &self,
        node_id: Id,
        subscription_id: u64,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        guards::lock_subscriptions_tx(&mut tx, &[subscription_id]).await?;
        guards::lock_nodes_tx(&mut tx, &[node_id.to_string()], true).await?;
        let inserted = sqlx::query(
            "INSERT INTO assignments (node_id, subscription_id, provisioned_by)
             VALUES ($1, $2, NULL)
             ON CONFLICT (node_id, subscription_id) DO UPDATE
             SET provisioned_by = NULL
             WHERE assignments.provisioned_by IS NOT NULL",
        )
        .bind(node_id.to_string())
        .bind(id_i64(subscription_id)?)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() > 0 {
            let context = current_request_context();
            record_control_request(
                &mut tx,
                node_id,
                Some(subscription_id),
                "assign",
                context.actor.as_deref(),
                context.request_id.as_deref(),
                unix_now(),
            )
            .await?;
            notify(&mut tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
        }
        tx.commit().await?;
        Ok(())
    }
    pub async fn save_assignments(
        &self,
        node_id: Id,
        subscription_ids: &[u64],
    ) -> Result<usize, StoreError> {
        let ids = sorted_ids(subscription_ids)?;
        if ids.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        guards::lock_subscriptions_tx(&mut tx, &ids).await?;
        guards::lock_nodes_tx(&mut tx, &[node_id.to_string()], true).await?;
        let mut applied = 0usize;
        for subscription_id in ids {
            let result = sqlx::query(
                "INSERT INTO assignments (node_id, subscription_id, provisioned_by)
                 VALUES ($1, $2, NULL)
                 ON CONFLICT (node_id, subscription_id) DO UPDATE
                 SET provisioned_by = NULL
                 WHERE assignments.provisioned_by IS NOT NULL",
            )
            .bind(node_id.to_string())
            .bind(id_i64(subscription_id)?)
            .execute(&mut *tx)
            .await?;
            if result.rows_affected() > 0 {
                applied += 1;
                let context = current_request_context();
                record_control_request(
                    &mut tx,
                    node_id,
                    Some(subscription_id),
                    "assign",
                    context.actor.as_deref(),
                    context.request_id.as_deref(),
                    unix_now(),
                )
                .await?;
            }
        }
        if applied > 0 {
            notify(&mut tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
        }
        tx.commit().await?;
        Ok(applied)
    }
    pub async fn remove_assignments(
        &self,
        node_id: Id,
        subscription_ids: &[u64],
    ) -> Result<usize, StoreError> {
        let ids = sorted_ids(subscription_ids)?;
        if ids.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        let mut removed = 0usize;
        for subscription_id in ids {
            let result =
                sqlx::query("DELETE FROM assignments WHERE node_id = $1 AND subscription_id = $2")
                    .bind(node_id.to_string())
                    .bind(id_i64(subscription_id)?)
                    .execute(&mut *tx)
                    .await?;
            if result.rows_affected() > 0 {
                removed += 1;
                let context = current_request_context();
                record_control_request(
                    &mut tx,
                    node_id,
                    Some(subscription_id),
                    "unassign",
                    context.actor.as_deref(),
                    context.request_id.as_deref(),
                    unix_now(),
                )
                .await?;
            }
        }
        if removed > 0 {
            notify(&mut tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
        }
        tx.commit().await?;
        Ok(removed)
    }
    pub async fn remove_assignment(
        &self,
        node_id: Id,
        subscription_id: u64,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let removed =
            sqlx::query("DELETE FROM assignments WHERE node_id = $1 AND subscription_id = $2")
                .bind(node_id.to_string())
                .bind(id_i64(subscription_id)?)
                .execute(&mut *tx)
                .await?;
        let removed = removed.rows_affected() > 0;
        if removed {
            let context = current_request_context();
            record_control_request(
                &mut tx,
                node_id,
                Some(subscription_id),
                "unassign",
                context.actor.as_deref(),
                context.request_id.as_deref(),
                unix_now(),
            )
            .await?;
            notify(&mut tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
        }
        tx.commit().await?;
        Ok(removed)
    }
}
