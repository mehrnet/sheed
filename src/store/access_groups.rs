//! Access group store methods.

use super::*;

pub(super) async fn list_access_groups_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<AccessGroupRecord>, StoreError> {
    let rows = sqlx::query(
        "SELECT access_group_id, name, description, enabled, created_at, updated_at
         FROM access_groups ORDER BY created_at, access_group_id",
    )
    .fetch_all(&mut **tx)
    .await?;
    let inbound_rows = sqlx::query(
        "SELECT access_group_id, inbound_id FROM access_group_inbounds ORDER BY inbound_id",
    )
    .fetch_all(&mut **tx)
    .await?;
    let outbound_rows = sqlx::query(
        "SELECT access_group_id, outbound_id FROM access_group_outbounds ORDER BY outbound_id",
    )
    .fetch_all(&mut **tx)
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

impl PgStore {
    /// Whether an access group exists and is enabled.
    pub async fn access_group_enabled(
        &self,
        access_group_id: &str,
    ) -> Result<Option<bool>, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let enabled = snapshot.access_group_enabled(access_group_id).await?;
        snapshot.finish().await?;
        Ok(enabled)
    }

    pub async fn list_access_groups(&self) -> Result<Vec<AccessGroupRecord>, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let groups = snapshot.list_access_groups().await?;
        snapshot.finish().await?;
        Ok(groups)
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
        crate::id::validate_storage_ident(&id)
            .map_err(|_| StoreError::Conflict("invalid access group id"))?;
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "SELECT access_group_id FROM access_groups
             WHERE access_group_id = $1 FOR UPDATE",
        )
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?;
        let old_inbound_ids: Vec<String> = sqlx::query_scalar(
            "SELECT inbound_id FROM access_group_inbounds
             WHERE access_group_id = $1 ORDER BY inbound_id",
        )
        .bind(&id)
        .fetch_all(&mut *tx)
        .await?;
        let mut all_inbound_ids = old_inbound_ids;
        all_inbound_ids.extend(input.inbound_ids.iter().cloned());
        guards::lock_inbounds_update_tx(&mut tx, &all_inbound_ids).await?;
        guards::lock_outbounds_exist_tx(&mut tx, &input.outbound_ids).await?;
        lock_inbound_nodes_tx(&mut tx, &all_inbound_ids).await?;
        let now_u64 = now;
        let now_sql = now_i64(now)?;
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
        .bind(now_sql)
        .fetch_one(&mut *tx)
        .await?;
        replace_access_group_links_tx(&mut tx, &id, &input.inbound_ids, &input.outbound_ids)
            .await?;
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
        let mut tx = self.pool.begin().await?;
        let exists: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM access_groups WHERE access_group_id = $1 FOR UPDATE")
                .bind(access_group_id)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            tx.commit().await?;
            return Ok(());
        }
        let referenced: i64 = sqlx::query_scalar(
            "SELECT
                (SELECT COUNT(*) FROM provisioning_templates WHERE access_group_id = $1)
              + (SELECT COUNT(*) FROM subscriptions WHERE access_group_id = $1)
              + (SELECT COUNT(*) FROM voucher_products WHERE access_group_id = $1)",
        )
        .bind(access_group_id)
        .fetch_one(&mut *tx)
        .await?;
        if referenced > 0 {
            return Err(StoreError::Conflict(
                "access group is used by provisioning templates, subscriptions, or vouchers",
            ));
        }
        sqlx::query("DELETE FROM access_groups WHERE access_group_id = $1")
            .bind(access_group_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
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
        if lock_access_group_tx(&mut tx, access_group_id)
            .await?
            .is_none()
        {
            return Err(StoreError::Conflict("access group not found"));
        }
        let old_inbound_ids: Vec<String> = sqlx::query_scalar(
            "SELECT inbound_id FROM access_group_inbounds
             WHERE access_group_id = $1 ORDER BY inbound_id",
        )
        .bind(access_group_id)
        .fetch_all(&mut *tx)
        .await?;
        let mut all_inbound_ids = old_inbound_ids;
        all_inbound_ids.extend(inbound_ids.iter().cloned());
        guards::lock_inbounds_update_tx(&mut tx, &all_inbound_ids).await?;
        guards::lock_outbounds_exist_tx(&mut tx, outbound_ids).await?;
        lock_inbound_nodes_tx(&mut tx, &all_inbound_ids).await?;
        replace_access_group_links_tx(&mut tx, access_group_id, inbound_ids, outbound_ids).await?;
        sqlx::query("UPDATE access_groups SET updated_at = $2 WHERE access_group_id = $1")
            .bind(access_group_id)
            .bind(now_i64(now)?)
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
    let subscription_ids: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM subscriptions WHERE access_group_id = $1 ORDER BY id")
            .bind(access_group_id)
            .fetch_all(&mut **tx)
            .await?;
    let mut ids = Vec::with_capacity(subscription_ids.len());
    for id in subscription_ids {
        ids.push(u64_from_i64(id)?);
    }
    guards::lock_subscriptions_tx(tx, &ids).await?;
    for subscription_id in ids {
        sync_subscription_access_group_tx(tx, subscription_id, access_group_id, now).await?;
    }
    Ok(())
}

/// Lock every Access Group inbound (plus optional extras such as a
/// subscription's previous group), its assigned nodes, and optional
/// subscriptions in the canonical `group -> inbound -> node -> subscription`
/// order.
pub(super) async fn lock_access_group_scope_tx(
    tx: &mut Transaction<'_, Postgres>,
    access_group_id: &str,
    extra_inbound_ids: &[String],
    subscription_ids: &[u64],
) -> Result<(), StoreError> {
    let mut inbound_ids: Vec<String> = sqlx::query_scalar(
        "SELECT inbound_id FROM access_group_inbounds
         WHERE access_group_id = $1 ORDER BY inbound_id",
    )
    .bind(access_group_id)
    .fetch_all(&mut **tx)
    .await?;
    inbound_ids.extend(extra_inbound_ids.iter().cloned());
    inbound_ids.sort();
    inbound_ids.dedup();
    guards::lock_inbounds_update_tx(tx, &inbound_ids).await?;
    lock_inbound_nodes_tx(tx, &inbound_ids).await?;
    guards::lock_subscriptions_tx(tx, subscription_ids).await?;
    Ok(())
}

async fn lock_inbound_nodes_tx(
    tx: &mut Transaction<'_, Postgres>,
    inbound_ids: &[String],
) -> Result<(), StoreError> {
    if inbound_ids.is_empty() {
        return Ok(());
    }
    let node_ids: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT node_id FROM inbound_nodes
         WHERE inbound_id = ANY($1) ORDER BY node_id",
    )
    .bind(inbound_ids)
    .fetch_all(&mut **tx)
    .await?;
    guards::lock_nodes_tx(tx, &node_ids, false).await?;
    Ok(())
}

/// Resolve the inbound IDs currently referenced by an Access Group.
pub(super) async fn access_group_inbound_ids_tx(
    tx: &mut Transaction<'_, Postgres>,
    access_group_id: &str,
) -> Result<Vec<String>, StoreError> {
    sqlx::query_scalar(
        "SELECT inbound_id FROM access_group_inbounds
         WHERE access_group_id = $1 ORDER BY inbound_id",
    )
    .bind(access_group_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(Into::into)
}

async fn replace_access_group_links_tx(
    tx: &mut Transaction<'_, Postgres>,
    access_group_id: &str,
    inbound_ids: &[String],
    outbound_ids: &[String],
) -> Result<(), StoreError> {
    replace_link_rows_tx(
        tx,
        "DELETE FROM access_group_inbounds WHERE access_group_id = $1",
        "INSERT INTO access_group_inbounds (access_group_id, inbound_id)
         SELECT $1, unnest($2::text[])
         ON CONFLICT DO NOTHING",
        access_group_id,
        inbound_ids,
    )
    .await?;
    replace_link_rows_tx(
        tx,
        "DELETE FROM access_group_outbounds WHERE access_group_id = $1",
        "INSERT INTO access_group_outbounds (access_group_id, outbound_id)
         SELECT $1, unnest($2::text[])
         ON CONFLICT DO NOTHING",
        access_group_id,
        outbound_ids,
    )
    .await
}

pub(super) async fn access_group_enabled_tx(
    tx: &mut Transaction<'_, Postgres>,
    access_group_id: &str,
) -> Result<Option<bool>, StoreError> {
    let enabled: Option<bool> =
        sqlx::query_scalar("SELECT enabled FROM access_groups WHERE access_group_id = $1")
            .bind(access_group_id)
            .fetch_optional(&mut **tx)
            .await?;
    Ok(enabled)
}

/// Lock an Access Group row so membership reads and dependent subscription
/// provisioning observe one stable revision.
pub(super) async fn lock_access_group_tx(
    tx: &mut Transaction<'_, Postgres>,
    access_group_id: &str,
) -> Result<Option<bool>, StoreError> {
    let enabled: Option<bool> = sqlx::query_scalar(
        "SELECT enabled FROM access_groups WHERE access_group_id = $1 FOR UPDATE",
    )
    .bind(access_group_id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(enabled)
}
