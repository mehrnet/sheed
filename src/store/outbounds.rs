//! Outbounds store methods.

use super::*;

impl PgStore {
    pub async fn list_outbounds(&self) -> Result<Vec<OutboundRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, protocol, settings, enabled, generation, created_at, updated_at
             FROM outbounds ORDER BY created_at, id",
        )
        .fetch_all(&self.pool)
        .await?;
        let node_rows = sqlx::query(
            "SELECT outbound_id, node_id FROM outbound_nodes ORDER BY outbound_id, node_id",
        )
        .fetch_all(&self.pool)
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
        let id = input
            .id
            .clone()
            .unwrap_or_else(|| crate::id::new().to_string());
        let mut tx = self.pool.begin().await?;
        let old_nodes: Vec<String> = if input.id.is_some() {
            sqlx::query_scalar("SELECT node_id FROM outbound_nodes WHERE outbound_id = $1")
                .bind(&id)
                .fetch_all(&mut *tx)
                .await?
        } else {
            Vec::new()
        };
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
        .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM outbound_nodes WHERE outbound_id = $1")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        for node in &input.nodes {
            sqlx::query(
                "INSERT INTO outbound_nodes (outbound_id, node_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(&id)
            .bind(node)
            .execute(&mut *tx)
            .await?;
        }
        let mut notify_nodes = input.nodes.clone();
        notify_nodes.extend(old_nodes);
        notify_nodes.sort();
        notify_nodes.dedup();
        for node in notify_nodes {
            notify(&mut tx, NODE_SYNC_CHANNEL, &node).await?;
        }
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
        sqlx::query(
            "UPDATE outbounds SET enabled = $2, generation = generation + 1, updated_at = $3
             WHERE id = $1",
        )
        .bind(id)
        .bind(enabled)
        .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
        .execute(&mut *tx)
        .await?;
        let nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM outbound_nodes WHERE outbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        for node in &nodes {
            notify(&mut tx, NODE_SYNC_CHANNEL, node).await?;
        }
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
        let mut tx = self.pool.begin().await?;
        let old_nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM outbound_nodes WHERE outbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        sqlx::query("DELETE FROM outbound_nodes WHERE outbound_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for node in nodes {
            sqlx::query(
                "INSERT INTO outbound_nodes (outbound_id, node_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(node)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "UPDATE outbounds SET generation = generation + 1, updated_at = $2 WHERE id = $1",
        )
        .bind(id)
        .bind(i64::try_from(now).map_err(|_| StoreError::Corrupt("timestamp overflow"))?)
        .execute(&mut *tx)
        .await?;
        let mut notify_nodes = nodes.to_vec();
        notify_nodes.extend(old_nodes);
        notify_nodes.sort();
        notify_nodes.dedup();
        for node in notify_nodes {
            notify(&mut tx, NODE_SYNC_CHANNEL, &node).await?;
        }
        tx.commit().await?;
        self.list_outbounds()
            .await?
            .into_iter()
            .find(|outbound| outbound.id == id)
            .ok_or(StoreError::Conflict("outbound not found"))
    }
    pub async fn delete_outbound(&self, id: &str) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM outbound_nodes WHERE outbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        sqlx::query("DELETE FROM outbounds WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for node in nodes {
            notify(&mut tx, NODE_SYNC_CHANNEL, &node).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
