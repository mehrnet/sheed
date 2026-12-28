//! Nodes store methods.

use super::*;

impl PgStore {
    /// Provision or rotate a node's token and certificate fingerprint.
    ///
    /// Only the SHA-256 token hash is stored. The fingerprint is the SHA-256
    /// of the node's client certificate DER.
    pub async fn upsert_node(
        &self,
        node_id: Id,
        token: &str,
        cert_fingerprint: [u8; 32],
        now: u64,
    ) -> Result<(), StoreError> {
        let token_hash = sha256(token.as_bytes());
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "INSERT INTO nodes (id, token_hash, cert_fingerprint, revoked, created_at, last_seen_at)
             VALUES ($1, $2, $3, FALSE, $4, NULL)
             ON CONFLICT (id) DO UPDATE SET
                token_hash = EXCLUDED.token_hash,
                cert_fingerprint = EXCLUDED.cert_fingerprint,
                revoked = FALSE
             RETURNING (xmax <> 0) AS existed",
        )
        .bind(node_id.to_string())
        .bind(&token_hash[..])
        .bind(&cert_fingerprint[..])
        .bind(now_i64(now)?)
        .fetch_one(&mut *tx)
        .await?;
        let existed: bool = row.try_get("existed")?;
        if existed {
            notify(&mut tx, NODE_SESSION_CHANNEL, &node_id.to_string()).await?;
        }
        tx.commit().await?;
        Ok(())
    }
    /// Revoke or restore a node. Returns whether the node exists.
    pub async fn set_node_address(
        &self,
        node_id: Id,
        address: Option<&str>,
    ) -> Result<bool, StoreError> {
        let updated = sqlx::query("UPDATE nodes SET address = $2 WHERE id = $1")
            .bind(node_id.to_string())
            .bind(address.map(str::trim).filter(|value| !value.is_empty()))
            .execute(&self.pool)
            .await?
            .rows_affected()
            > 0;
        Ok(updated)
    }
    /// Set the human-facing location used to label this node's exit profiles.
    pub async fn set_node_location(
        &self,
        node_id: Id,
        display_name: Option<&str>,
        country: Option<&str>,
        country_name: Option<&str>,
    ) -> Result<bool, StoreError> {
        let updated = sqlx::query(
            "UPDATE nodes
             SET display_name = $2, country = $3, country_name = $4
             WHERE id = $1",
        )
        .bind(node_id.to_string())
        .bind(
            display_name
                .map(str::trim)
                .filter(|value| !value.is_empty()),
        )
        .bind(country.map(str::trim).filter(|value| !value.is_empty()))
        .bind(
            country_name
                .map(str::trim)
                .filter(|value| !value.is_empty()),
        )
        .execute(&self.pool)
        .await?
        .rows_affected()
            > 0;
        Ok(updated)
    }
    pub async fn set_node_revoked(&self, node_id: Id, revoked: bool) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query("UPDATE nodes SET revoked = $2 WHERE id = $1")
            .bind(node_id.to_string())
            .bind(revoked)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            > 0;
        if updated && revoked {
            notify(&mut tx, NODE_SESSION_CHANNEL, &node_id.to_string()).await?;
        }
        tx.commit().await?;
        Ok(updated)
    }
    /// Whether a live node session still matches the node's current
    /// credentials and is not revoked.
    pub async fn node_credentials_match(
        &self,
        node_id: Id,
        token_hash: &[u8; 32],
        cert_fingerprint: Option<&[u8; 32]>,
    ) -> Result<bool, StoreError> {
        use subtle::ConstantTimeEq;
        let row =
            sqlx::query("SELECT token_hash, cert_fingerprint, revoked FROM nodes WHERE id = $1")
                .bind(node_id.to_string())
                .fetch_optional(&self.pool)
                .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        let revoked: bool = row.try_get("revoked")?;
        if revoked {
            return Ok(false);
        }
        let stored_token: Vec<u8> = row.try_get("token_hash")?;
        let stored_fingerprint: Vec<u8> = row.try_get("cert_fingerprint")?;
        if stored_token.len() != 32 || stored_fingerprint.len() != 32 {
            return Err(StoreError::Corrupt("node auth digest has the wrong length"));
        }
        let token_ok = bool::from(token_hash.as_slice().ct_eq(stored_token.as_slice()));
        let fingerprint_ok = cert_fingerprint.is_none_or(|fingerprint| {
            bool::from(fingerprint.as_slice().ct_eq(stored_fingerprint.as_slice()))
        });
        Ok(token_ok && fingerprint_ok)
    }
    /// Verify a node token and client-certificate fingerprint.
    ///
    /// Returns `false` for a missing, revoked, or mismatched node. Comparisons
    /// are constant-time over the digests.
    pub async fn authenticate_node(
        &self,
        node_id: Id,
        token: &str,
        cert_fingerprint: &[u8; 32],
    ) -> Result<bool, StoreError> {
        use subtle::ConstantTimeEq;
        let row =
            sqlx::query("SELECT token_hash, cert_fingerprint, revoked FROM nodes WHERE id = $1")
                .bind(node_id.to_string())
                .fetch_optional(&self.pool)
                .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        let revoked: bool = row.try_get("revoked")?;
        if revoked {
            return Ok(false);
        }
        let token_hash: Vec<u8> = row.try_get("token_hash")?;
        let stored_fingerprint: Vec<u8> = row.try_get("cert_fingerprint")?;
        if token_hash.len() != 32 || stored_fingerprint.len() != 32 {
            return Err(StoreError::Corrupt("node auth digest has the wrong length"));
        }
        let expected = sha256(token.as_bytes());
        Ok(bool::from(
            expected.ct_eq(token_hash.as_slice())
                & cert_fingerprint
                    .as_slice()
                    .ct_eq(stored_fingerprint.as_slice()),
        ))
    }
    /// Persist the last capability report from a node so panel rendering and
    /// policy projection can avoid protocols the node cannot run. Returns
    /// whether the capability document actually changed.
    pub async fn record_node_capabilities(
        &self,
        node_id: Id,
        capabilities: &crate::control::NodeCapabilities,
        now: u64,
    ) -> Result<bool, StoreError> {
        let value = serde_json::to_value(capabilities)
            .map_err(|_| StoreError::Corrupt("node capabilities are not JSON"))?;
        let mut tx = self.pool.begin().await?;
        let row =
            sqlx::query("SELECT capabilities, capabilities_at FROM nodes WHERE id = $1 FOR UPDATE")
                .bind(node_id.to_string())
                .fetch_optional(&mut *tx)
                .await?;
        let Some(row) = row else {
            tx.commit().await?;
            return Ok(false);
        };
        let previous: Option<serde_json::Value> = row.try_get("capabilities")?;
        let previous_at: Option<i64> = row.try_get("capabilities_at")?;
        let changed = previous.as_ref() != Some(&value);
        if changed || previous_at.is_none() {
            sqlx::query(
                "UPDATE nodes
                 SET capabilities = $2, capabilities_at = $3
                 WHERE id = $1",
            )
            .bind(node_id.to_string())
            .bind(&value)
            .bind(now_i64(now)?)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }
    /// Record a successful node authentication for presence/audit.
    pub async fn touch_node(&self, node_id: Id, now: u64) -> Result<(), StoreError> {
        sqlx::query("UPDATE nodes SET last_seen_at = $2 WHERE id = $1")
            .bind(node_id.to_string())
            .bind(now_i64(now)?)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
    pub async fn node_revoked(&self, node_id: Id) -> Result<Option<bool>, StoreError> {
        let row = sqlx::query("SELECT revoked FROM nodes WHERE id = $1")
            .bind(node_id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.map(|row| row.try_get::<bool, _>("revoked").map_err(StoreError::from))
            .transpose()
    }
    pub async fn list_nodes(&self) -> Result<Vec<NodeSummary>, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let nodes = snapshot.list_nodes().await?;
        snapshot.finish().await?;
        Ok(nodes)
    }
    pub async fn count_nodes(&self) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nodes")
            .fetch_one(&self.pool)
            .await?;
        u64_from_i64(count)
    }
    pub async fn offline_nodes(&self, since: u64) -> Result<Vec<Id>, StoreError> {
        let rows = sqlx::query(
            "SELECT id FROM nodes
             WHERE NOT revoked AND (last_seen_at IS NULL OR last_seen_at < $1)
             ORDER BY id",
        )
        .bind(now_i64(since)?)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: String = row.try_get("id")?;
                parse_id(&id)
            })
            .collect()
    }
    pub async fn node_online_count(&self, since: u64) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM nodes
             WHERE NOT revoked AND last_seen_at IS NOT NULL AND last_seen_at >= $1",
        )
        .bind(now_i64(since)?)
        .fetch_one(&self.pool)
        .await?;
        u64::try_from(count).map_err(|_| StoreError::Corrupt("negative node count"))
    }
    /// Latest request id for each subscription's assignment on a node.
    pub async fn latest_assignment_requests(
        &self,
        node_id: Id,
        subscription_ids: &[u64],
    ) -> Result<BTreeMap<u64, Option<String>>, StoreError> {
        if subscription_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let ids = subscription_ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;
        let rows = sqlx::query(
            "SELECT DISTINCT ON (subscription_id) subscription_id, request_id
             FROM control_requests
             WHERE node_id = $1 AND subscription_id = ANY($2)
             ORDER BY subscription_id, id DESC",
        )
        .bind(node_id.to_string())
        .bind(&ids)
        .fetch_all(&self.pool)
        .await?;
        let mut out = BTreeMap::new();
        for row in &rows {
            let subscription_id: i64 = row.try_get("subscription_id")?;
            let request_id: Option<String> = row.try_get("request_id")?;
            out.insert(u64_from_i64(subscription_id)?, request_id);
        }
        Ok(out)
    }
}

pub(super) async fn list_nodes_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<NodeSummary>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, revoked, created_at, last_seen_at, cert_fingerprint, address,
                    display_name, country, country_name, capabilities,
                    software_version, software_version_at
             FROM nodes ORDER BY id",
    )
    .fetch_all(&mut **tx)
    .await?;
    rows.iter()
        .map(|row| {
            let id: String = row.try_get("id")?;
            let revoked: bool = row.try_get("revoked")?;
            let created_at: i64 = row.try_get("created_at")?;
            let last_seen_at: Option<i64> = row.try_get("last_seen_at")?;
            let fingerprint: Vec<u8> = row.try_get("cert_fingerprint")?;
            let software_version_at: Option<i64> = row.try_get("software_version_at")?;
            Ok(NodeSummary {
                id: parse_id(&id)?,
                revoked,
                created_at: u64_from_i64(created_at)?,
                last_seen_at: last_seen_at.map(u64_from_i64).transpose()?,
                cert_fingerprint: hex::encode(fingerprint),
                address: row.try_get("address")?,
                display_name: row.try_get("display_name")?,
                country: row.try_get("country")?,
                country_name: row.try_get("country_name")?,
                capabilities: row.try_get("capabilities")?,
                software_version: row.try_get("software_version")?,
                software_version_at: software_version_at.map(u64_from_i64).transpose()?,
            })
        })
        .collect()
}
