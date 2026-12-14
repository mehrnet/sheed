//! Access group store methods.

use super::*;

impl PgStore {
    pub async fn list_access_groups(&self) -> Result<Vec<AccessGroupRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT access_group_id, name, description, enabled, created_at, updated_at
             FROM access_groups ORDER BY created_at, access_group_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let inbound_rows = sqlx::query(
            "SELECT access_group_id, inbound_id FROM access_group_inbounds ORDER BY inbound_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let outbound_rows = sqlx::query(
            "SELECT access_group_id, outbound_id FROM access_group_outbounds ORDER BY outbound_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut inbounds: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in inbound_rows {
            inbounds
                .entry(row.try_get("access_group_id")?)
                .or_default()
                .push(row.try_get("inbound_id")?);
        }
        let mut outbounds: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in outbound_rows {
            outbounds
                .entry(row.try_get("access_group_id")?)
                .or_default()
                .push(row.try_get("outbound_id")?);
        }
        rows.iter()
            .map(|row| {
                let id: String = row.try_get("access_group_id")?;
                Ok(AccessGroupRecord {
                    inbound_ids: inbounds.remove(&id).unwrap_or_default(),
                    outbound_ids: outbounds.remove(&id).unwrap_or_default(),
                    access_group_id: id,
                    name: row.try_get("name")?,
                    description: row.try_get("description")?,
                    enabled: row.try_get("enabled")?,
                    created_at: u64_from_i64(row.try_get("created_at")?)?,
                    updated_at: u64_from_i64(row.try_get("updated_at")?)?,
                })
            })
            .collect()
    }

    pub async fn upsert_access_group(
        &self,
        input: AccessGroupInput,
        now: u64,
    ) -> Result<AccessGroupRecord, StoreError> {
        let id = input
            .access_group_id
            .clone()
            .unwrap_or_else(|| crate::id::new().to_string());
        let mut tx = self.pool.begin().await?;
        let now_u64 = now;
        let now = i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?;
        let row = sqlx::query(
            "INSERT INTO access_groups (access_group_id, name, description, enabled, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $5)
             ON CONFLICT (access_group_id) DO UPDATE SET
                name = EXCLUDED.name,
                description = EXCLUDED.description,
                enabled = EXCLUDED.enabled,
                updated_at = EXCLUDED.updated_at
             RETURNING created_at, updated_at",
        )
        .bind(&id)
        .bind(&input.name)
        .bind(&input.description)
        .bind(input.enabled)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM access_group_inbounds WHERE access_group_id = $1")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        for inbound in &input.inbound_ids {
            sqlx::query(
                "INSERT INTO access_group_inbounds (access_group_id, inbound_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(&id)
            .bind(inbound)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("DELETE FROM access_group_outbounds WHERE access_group_id = $1")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        for outbound in &input.outbound_ids {
            sqlx::query(
                "INSERT INTO access_group_outbounds (access_group_id, outbound_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(&id)
            .bind(outbound)
            .execute(&mut *tx)
            .await?;
        }
        sync_access_group_tx(&mut tx, &id, now_u64).await?;
        tx.commit().await?;
        Ok(AccessGroupRecord {
            access_group_id: id,
            name: input.name,
            description: input.description,
            enabled: input.enabled,
            inbound_ids: input.inbound_ids,
            outbound_ids: input.outbound_ids,
            created_at: u64_from_i64(row.try_get("created_at")?)?,
            updated_at: u64_from_i64(row.try_get("updated_at")?)?,
        })
    }

    pub async fn delete_access_group(&self, access_group_id: &str) -> Result<(), StoreError> {
        let referenced: i64 = sqlx::query_scalar(
            "SELECT
                (SELECT COUNT(*) FROM provisioning_templates WHERE access_group_id = $1)
              + (SELECT COUNT(*) FROM subscriptions WHERE access_group_id = $1)
              + (SELECT COUNT(*) FROM voucher_products WHERE access_group_id = $1)",
        )
        .bind(access_group_id)
        .fetch_one(&self.pool)
        .await?;
        if referenced > 0 {
            return Err(StoreError::Conflict(
                "access group is used by provisioning templates, subscriptions, or vouchers",
            ));
        }
        sqlx::query("DELETE FROM access_groups WHERE access_group_id = $1")
            .bind(access_group_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
    pub async fn set_access_group_access(
        &self,
        access_group_id: &str,
        inbound_ids: &[String],
        outbound_ids: &[String],
        now: u64,
    ) -> Result<AccessGroupRecord, StoreError> {
        let mut tx = self.pool.begin().await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM access_groups WHERE access_group_id = $1)",
        )
        .bind(access_group_id)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            return Err(StoreError::Conflict("access group not found"));
        }
        sqlx::query("DELETE FROM access_group_inbounds WHERE access_group_id = $1")
            .bind(access_group_id)
            .execute(&mut *tx)
            .await?;
        for inbound in inbound_ids {
            sqlx::query(
                "INSERT INTO access_group_inbounds (access_group_id, inbound_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(access_group_id)
            .bind(inbound)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("DELETE FROM access_group_outbounds WHERE access_group_id = $1")
            .bind(access_group_id)
            .execute(&mut *tx)
            .await?;
        for outbound in outbound_ids {
            sqlx::query(
                "INSERT INTO access_group_outbounds (access_group_id, outbound_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(access_group_id)
            .bind(outbound)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("UPDATE access_groups SET updated_at = $2 WHERE access_group_id = $1")
            .bind(access_group_id)
            .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
            .execute(&mut *tx)
            .await?;
        sync_access_group_tx(&mut tx, access_group_id, now).await?;
        tx.commit().await?;
        self.list_access_groups()
            .await?
            .into_iter()
            .find(|group| group.access_group_id == access_group_id)
            .ok_or(StoreError::Conflict("access group not found"))
    }
}
async fn sync_access_group_tx(
    tx: &mut Transaction<'_, Postgres>,
    access_group_id: &str,
    now: u64,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO assignments (node_id, subscription_id)
         SELECT DISTINCT n.id, s.id
         FROM subscriptions s
         JOIN access_group_inbounds agi ON agi.access_group_id = s.access_group_id
         JOIN inbound_nodes inb ON inb.inbound_id = agi.inbound_id
         JOIN nodes n ON n.id = inb.node_id AND n.revoked = FALSE
         WHERE s.access_group_id = $1
         ON CONFLICT DO NOTHING",
    )
    .bind(access_group_id)
    .execute(&mut **tx)
    .await?;
    let subscription_ids: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM subscriptions WHERE access_group_id = $1 ORDER BY id")
            .bind(access_group_id)
            .fetch_all(&mut **tx)
            .await?;
    for subscription_id in subscription_ids {
        let subscription_id = u64_from_i64(subscription_id)?;
        prune_provisioned_inbound_users_tx(tx, subscription_id, now).await?;
        prune_subscription_routes(tx, subscription_id).await?;
        notify_subscription_nodes(tx, subscription_id).await?;
    }
    Ok(())
}
