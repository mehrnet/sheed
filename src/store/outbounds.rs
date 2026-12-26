//! Outbounds store methods.

use super::*;

impl PgStore {
    pub async fn list_outbounds(&self) -> Result<Vec<OutboundRecord>, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let outbounds = snapshot.list_outbounds().await?;
        snapshot.finish().await?;
        Ok(outbounds)
    }
    pub async fn outbounds_for_node(&self, node_id: Id) -> Result<Vec<OutboundRecord>, StoreError> {
        let target = node_id.to_string();
        Ok(self
            .list_outbounds()
            .await?
            .into_iter()
            .filter(|outbound| outbound.nodes.iter().any(|node| node == &target))
            .collect())
    }
    pub async fn upsert_outbound(
        &self,
        input: OutboundInput,
        now: u64,
    ) -> Result<OutboundRecord, StoreError> {
        use crate::control::MAX_OUTBOUNDS_PER_SET;
        let id = input
            .id
            .clone()
            .unwrap_or_else(|| crate::id::new().to_string());
        crate::id::validate_storage_ident(&id)
            .map_err(|_| StoreError::Conflict("invalid outbound id"))?;
        let mut tx = self.pool.begin().await?;
        let existing: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM outbounds WHERE id = $1 FOR UPDATE")
                .bind(&id)
                .fetch_optional(&mut *tx)
                .await?;
        let old_nodes: Vec<String> = if existing.is_some() {
            sqlx::query_scalar("SELECT node_id FROM outbound_nodes WHERE outbound_id = $1")
                .bind(&id)
                .fetch_all(&mut *tx)
                .await?
        } else {
            Vec::new()
        };
        let mut all_nodes = old_nodes.clone();
        all_nodes.extend(input.nodes.iter().cloned());
        guards::lock_nodes_tx(&mut tx, &all_nodes, false).await?;
        guards::ensure_outbound_capacity_tx(&mut tx, &input.nodes, &id, MAX_OUTBOUNDS_PER_SET)
            .await?;
        let row = sqlx::query(
            "INSERT INTO outbounds
                (id, name, protocol, settings, enabled, generation, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, 1, $6, $6)
             ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                protocol = EXCLUDED.protocol,
                settings = EXCLUDED.settings,
                enabled = EXCLUDED.enabled,
                generation = outbounds.generation + 1,
                updated_at = EXCLUDED.updated_at
             RETURNING generation, created_at, updated_at",
        )
        .bind(&id)
        .bind(&input.name)
        .bind(&input.protocol)
        .bind(&input.settings)
        .bind(input.enabled)
        .bind(now_i64(now)?)
        .fetch_one(&mut *tx)
        .await?;
        replace_link_rows_tx(
            &mut tx,
            "DELETE FROM outbound_nodes WHERE outbound_id = $1",
            "INSERT INTO outbound_nodes (outbound_id, node_id)
             SELECT $1, unnest($2::text[])
             ON CONFLICT DO NOTHING",
            &id,
            &input.nodes,
        )
        .await?;
        sqlx::query(
            "DELETE FROM inbound_listener_groups
             WHERE outbound_id = $1 AND node_id <> ALL($2::text[])",
        )
        .bind(&id)
        .bind(&input.nodes)
        .execute(&mut *tx)
        .await?;
        notify_node_changes_tx(&mut tx, &old_nodes, &input.nodes).await?;
        let generation = u64_from_i64(row.try_get("generation")?)?;
        let created_at = u64_from_i64(row.try_get("created_at")?)?;
        let updated_at = u64_from_i64(row.try_get("updated_at")?)?;
        tx.commit().await?;
        Ok(OutboundRecord {
            id,
            name: input.name,
            protocol: input.protocol,
            settings: input.settings,
            enabled: input.enabled,
            generation,
            nodes: input.nodes,
            created_at,
            updated_at,
        })
    }
    pub async fn set_outbound_enabled(
        &self,
        id: &str,
        enabled: bool,
        now: u64,
    ) -> Result<OutboundRecord, StoreError> {
        let mut tx = self.pool.begin().await?;
        let exists: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM outbounds WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            return Err(StoreError::Conflict("outbound not found"));
        }
        sqlx::query(
            "UPDATE outbounds SET enabled = $2, generation = generation + 1, updated_at = $3
             WHERE id = $1",
        )
        .bind(id)
        .bind(enabled)
        .bind(now_i64(now)?)
        .execute(&mut *tx)
        .await?;
        let nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM outbound_nodes WHERE outbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        notify_nodes_tx(&mut tx, &nodes).await?;
        tx.commit().await?;
        self.list_outbounds()
            .await?
            .into_iter()
            .find(|outbound| outbound.id == id)
            .ok_or(StoreError::Conflict("outbound not found"))
    }
    pub async fn set_outbound_nodes(
        &self,
        id: &str,
        nodes: &[String],
        now: u64,
    ) -> Result<OutboundRecord, StoreError> {
        use crate::control::MAX_OUTBOUNDS_PER_SET;
        let mut tx = self.pool.begin().await?;
        let exists: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM outbounds WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            return Err(StoreError::Conflict("outbound not found"));
        }
        let old_nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM outbound_nodes WHERE outbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        let mut all_nodes = old_nodes.clone();
        all_nodes.extend(nodes.iter().cloned());
        guards::lock_nodes_tx(&mut tx, &all_nodes, false).await?;
        guards::ensure_outbound_capacity_tx(&mut tx, nodes, id, MAX_OUTBOUNDS_PER_SET).await?;
        replace_link_rows_tx(
            &mut tx,
            "DELETE FROM outbound_nodes WHERE outbound_id = $1",
            "INSERT INTO outbound_nodes (outbound_id, node_id)
             SELECT $1, unnest($2::text[])
             ON CONFLICT DO NOTHING",
            id,
            nodes,
        )
        .await?;
        sqlx::query(
            "DELETE FROM inbound_listener_groups
             WHERE outbound_id = $1 AND node_id <> ALL($2::text[])",
        )
        .bind(id)
        .bind(nodes)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE outbounds SET generation = generation + 1, updated_at = $2 WHERE id = $1",
        )
        .bind(id)
        .bind(now_i64(now)?)
        .execute(&mut *tx)
        .await?;
        notify_node_changes_tx(&mut tx, &old_nodes, nodes).await?;
        tx.commit().await?;
        self.list_outbounds()
            .await?
            .into_iter()
            .find(|outbound| outbound.id == id)
            .ok_or(StoreError::Conflict("outbound not found"))
    }
    pub async fn delete_outbound(&self, id: &str) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let exists: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM outbounds WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            tx.commit().await?;
            return Ok(());
        }
        let nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM outbound_nodes WHERE outbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        let affected: Vec<i64> = sqlx::query_scalar(
            "SELECT DISTINCT s.id
             FROM subscriptions s
             JOIN subscription_routes r ON r.subscription_id = s.id
             WHERE r.outbound_id = $1
             UNION
             SELECT DISTINCT s.id
             FROM subscriptions s
             JOIN access_group_outbounds ago ON ago.access_group_id = s.access_group_id
             WHERE ago.outbound_id = $1
             ORDER BY id",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM outbounds WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        notify_nodes_tx(&mut tx, &nodes).await?;
        for subscription_id in affected {
            notify_subscription_nodes(&mut tx, u64_from_i64(subscription_id)?).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

pub(super) async fn list_outbounds_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<OutboundRecord>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, name, protocol, settings, enabled, generation, created_at, updated_at
             FROM outbounds ORDER BY created_at, id",
    )
    .fetch_all(&mut **tx)
    .await?;
    let node_rows = sqlx::query(
        "SELECT outbound_id, node_id FROM outbound_nodes ORDER BY outbound_id, node_id",
    )
    .fetch_all(&mut **tx)
    .await?;
    let mut nodes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in node_rows {
        let outbound_id: String = row.try_get("outbound_id")?;
        let node_id: String = row.try_get("node_id")?;
        nodes.entry(outbound_id).or_default().push(node_id);
    }
    rows.iter()
        .map(|row| {
            let id: String = row.try_get("id")?;
            Ok(OutboundRecord {
                nodes: nodes.remove(&id).unwrap_or_default(),
                id,
                name: row.try_get("name")?,
                protocol: row.try_get("protocol")?,
                settings: row.try_get("settings")?,
                enabled: row.try_get("enabled")?,
                generation: u64_from_i64(row.try_get("generation")?)?,
                created_at: u64_from_i64(row.try_get("created_at")?)?,
                updated_at: u64_from_i64(row.try_get("updated_at")?)?,
            })
        })
        .collect()
}
