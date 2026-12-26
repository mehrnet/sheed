//! Inbounds store methods.

use super::*;

impl PgStore {
    pub async fn list_inbounds(&self) -> Result<Vec<InboundRecord>, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let inbounds = snapshot.list_inbounds().await?;
        snapshot.finish().await?;
        Ok(inbounds)
    }
    pub async fn inbounds_for_node(&self, node_id: Id) -> Result<Vec<InboundRecord>, StoreError> {
        let target = node_id.to_string();
        Ok(self
            .list_inbounds()
            .await?
            .into_iter()
            .filter(|inbound| inbound.nodes.iter().any(|node| node == &target))
            .collect())
    }
    /// Outbounds that subscriptions using an inbound currently route through.
    ///
    /// Returns `(inbound_id, outbound_id, enabled)` for every distinct pair.
    pub async fn inbound_route_outbounds(&self) -> Result<Vec<(String, String, bool)>, StoreError> {
        let rows = sqlx::query(
            "SELECT DISTINCT iu.inbound_id, r.outbound_id, o.enabled
             FROM inbound_users iu
             JOIN subscription_routes r ON r.subscription_id = iu.subscription_id
             JOIN outbounds o ON o.id = r.outbound_id
             ORDER BY iu.inbound_id, r.outbound_id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok((
                    row.try_get("inbound_id")?,
                    row.try_get("outbound_id")?,
                    row.try_get("enabled")?,
                ))
            })
            .collect()
    }
    /// Credentials of every user on an inbound, used for address allocation.
    pub async fn inbound_user_credentials(
        &self,
        inbound_id: &str,
    ) -> Result<Vec<serde_json::Value>, StoreError> {
        let rows: Vec<serde_json::Value> =
            sqlx::query_scalar("SELECT credentials FROM inbound_users WHERE inbound_id = $1")
                .bind(inbound_id)
                .fetch_all(&self.pool)
                .await?;
        Ok(rows)
    }
    /// Private key already used by this subscription for WireGuard, if any.
    ///
    /// A client keypair is shared across a subscription's WireGuard inbounds so
    /// one generated config can hold every peer.
    pub async fn subscription_wireguard_private(
        &self,
        subscription_id: u64,
    ) -> Result<Option<String>, StoreError> {
        Ok(self
            .subscription_wireguard_privates(&[subscription_id])
            .await?
            .remove(&subscription_id))
    }
    /// Add a user to an inbound if it is not already present.
    ///
    /// Returns whether a row was inserted. Bumps the inbound generation and
    /// notifies its nodes so the new credentials reach the data plane.
    pub async fn ensure_inbound_user(
        &self,
        inbound_id: &str,
        subscription_id: u64,
        credentials: &serde_json::Value,
        provisioned_by: &str,
        now: u64,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        lock_inbound_row_tx(&mut tx, inbound_id).await?;
        guards::lock_subscriptions_tx(&mut tx, &[subscription_id]).await?;
        let inserted = sqlx::query(
            "INSERT INTO inbound_users
                (inbound_id, subscription_id, credentials, enabled, provisioned_by)
             VALUES ($1, $2, $3, TRUE, $4)
             ON CONFLICT (inbound_id, subscription_id) DO NOTHING",
        )
        .bind(inbound_id)
        .bind(id_i64(subscription_id)?)
        .bind(credentials)
        .bind(provisioned_by)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            > 0;
        if inserted {
            bump_inbound(&mut tx, inbound_id, now).await?;
        }
        tx.commit().await?;
        Ok(inserted)
    }
    /// Remove a panel-provisioned user from an inbound.
    ///
    /// Rows an admin added through the panel (`provisioned_by IS NULL`) are
    /// left alone. Returns
    /// whether a row was removed.
    pub async fn delete_inbound_user(
        &self,
        inbound_id: &str,
        subscription_id: u64,
        now: u64,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        lock_inbound_row_tx(&mut tx, inbound_id).await?;
        let removed = sqlx::query(
            "DELETE FROM inbound_users
             WHERE inbound_id = $1 AND subscription_id = $2 AND provisioned_by IS NOT NULL",
        )
        .bind(inbound_id)
        .bind(id_i64(subscription_id)?)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            > 0;
        if removed {
            bump_inbound(&mut tx, inbound_id, now).await?;
        }
        tx.commit().await?;
        Ok(removed)
    }
    pub async fn upsert_inbound(
        &self,
        input: InboundInput,
        now: u64,
    ) -> Result<InboundRecord, StoreError> {
        use crate::control::{MAX_INBOUNDS_PER_SET, MAX_USERS_PER_INBOUND};
        let id = input
            .id
            .clone()
            .unwrap_or_else(|| crate::id::new().to_string());
        crate::id::validate_storage_ident(&id)
            .map_err(|_| StoreError::Conflict("invalid inbound id"))?;
        guards::validate_inbound_input(&input)?;
        let mut tx = self.pool.begin().await?;
        // Serialize with Access Group credential provisioning, which locks the
        // Access Group before the inbound row.
        let group_ids: Vec<String> = sqlx::query_scalar(
            "SELECT access_group_id FROM access_group_inbounds
             WHERE inbound_id = $1 ORDER BY access_group_id",
        )
        .bind(&id)
        .fetch_all(&mut *tx)
        .await?;
        if !group_ids.is_empty() {
            sqlx::query(
                "SELECT access_group_id FROM access_groups
                 WHERE access_group_id = ANY($1)
                 ORDER BY access_group_id
                 FOR UPDATE",
            )
            .bind(&group_ids)
            .execute(&mut *tx)
            .await?;
        }
        let existing: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM inbounds WHERE id = $1 FOR UPDATE")
                .bind(&id)
                .fetch_optional(&mut *tx)
                .await?;
        let old_nodes: Vec<String> = if existing.is_some() {
            sqlx::query_scalar("SELECT node_id FROM inbound_nodes WHERE inbound_id = $1")
                .bind(&id)
                .fetch_all(&mut *tx)
                .await?
        } else {
            Vec::new()
        };
        let mut all_nodes: Vec<String> = old_nodes.clone();
        all_nodes.extend(input.nodes.iter().cloned());
        guards::lock_nodes_tx(&mut tx, &all_nodes, false).await?;
        guards::ensure_inbound_capacity_tx(&mut tx, &input.nodes, &id, MAX_INBOUNDS_PER_SET)
            .await?;
        let old_user_ids: Vec<i64> =
            sqlx::query_scalar("SELECT subscription_id FROM inbound_users WHERE inbound_id = $1")
                .bind(&id)
                .fetch_all(&mut *tx)
                .await?;
        let mut user_ids: Vec<u64> = input
            .users
            .iter()
            .map(|user| user.subscription_id)
            .collect();
        for old in old_user_ids {
            user_ids.push(u64_from_i64(old)?);
        }
        if input.users.len() > MAX_USERS_PER_INBOUND {
            return Err(StoreError::Conflict("inbound has too many users"));
        }
        guards::lock_subscriptions_tx(&mut tx, &user_ids).await?;
        let row = sqlx::query(
            "INSERT INTO inbounds
                (id, name, protocol, settings, enabled, generation, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, 1, $6, $6)
             ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                protocol = EXCLUDED.protocol,
                settings = EXCLUDED.settings,
                enabled = EXCLUDED.enabled,
                generation = inbounds.generation + 1,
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
            "DELETE FROM inbound_nodes WHERE inbound_id = $1",
            "INSERT INTO inbound_nodes (inbound_id, node_id)
             SELECT $1, unnest($2::text[])
             ON CONFLICT DO NOTHING",
            &id,
            &input.nodes,
        )
        .await?;
        sqlx::query(
            "DELETE FROM inbound_listener_groups
             WHERE inbound_id = $1 AND node_id <> ALL($2::text[])",
        )
        .bind(&id)
        .bind(&input.nodes)
        .execute(&mut *tx)
        .await?;
        let keep_ids: Vec<i64> = input
            .users
            .iter()
            .map(|user| id_i64(user.subscription_id))
            .collect::<Result<_, _>>()?;
        sqlx::query(
            "DELETE FROM inbound_users
             WHERE inbound_id = $1 AND subscription_id <> ALL($2::bigint[])",
        )
        .bind(&id)
        .bind(&keep_ids)
        .execute(&mut *tx)
        .await?;
        for user in &input.users {
            sqlx::query(
                "INSERT INTO inbound_users
                    (inbound_id, subscription_id, credentials, enabled)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (inbound_id, subscription_id) DO UPDATE SET
                    credentials = EXCLUDED.credentials,
                    enabled = EXCLUDED.enabled",
            )
            .bind(&id)
            .bind(id_i64(user.subscription_id)?)
            .bind(&user.credentials)
            .bind(user.enabled)
            .execute(&mut *tx)
            .await?;
        }
        notify_node_changes_tx(&mut tx, &old_nodes, &input.nodes).await?;
        let generation = u64_from_i64(row.try_get("generation")?)?;
        let created_at = u64_from_i64(row.try_get("created_at")?)?;
        let updated_at = u64_from_i64(row.try_get("updated_at")?)?;
        tx.commit().await?;
        Ok(InboundRecord {
            id,
            name: input.name,
            protocol: input.protocol,
            settings: input.settings,
            enabled: input.enabled,
            generation,
            nodes: input.nodes,
            users: input
                .users
                .into_iter()
                .map(|user| InboundUserRecord {
                    subscription_id: user.subscription_id,
                    credentials: user.credentials,
                    enabled: user.enabled,
                })
                .collect(),
            created_at,
            updated_at,
        })
    }
    pub async fn set_inbound_enabled(
        &self,
        id: &str,
        enabled: bool,
        now: u64,
    ) -> Result<InboundRecord, StoreError> {
        let mut tx = self.pool.begin().await?;
        lock_inbound_row_tx(&mut tx, id).await?;
        sqlx::query(
            "UPDATE inbounds SET enabled = $2, generation = generation + 1, updated_at = $3
             WHERE id = $1",
        )
        .bind(id)
        .bind(enabled)
        .bind(now_i64(now)?)
        .execute(&mut *tx)
        .await?;
        let nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM inbound_nodes WHERE inbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        notify_nodes_tx(&mut tx, &nodes).await?;
        tx.commit().await?;
        self.list_inbounds()
            .await?
            .into_iter()
            .find(|inbound| inbound.id == id)
            .ok_or(StoreError::Conflict("inbound not found"))
    }
    pub async fn set_inbound_nodes(
        &self,
        id: &str,
        nodes: &[String],
        now: u64,
    ) -> Result<InboundRecord, StoreError> {
        use crate::control::MAX_INBOUNDS_PER_SET;
        let mut tx = self.pool.begin().await?;
        lock_inbound_row_tx(&mut tx, id).await?;
        let old_nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM inbound_nodes WHERE inbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        let mut all_nodes = old_nodes.clone();
        all_nodes.extend(nodes.iter().cloned());
        guards::lock_nodes_tx(&mut tx, &all_nodes, false).await?;
        guards::ensure_inbound_capacity_tx(&mut tx, nodes, id, MAX_INBOUNDS_PER_SET).await?;
        replace_link_rows_tx(
            &mut tx,
            "DELETE FROM inbound_nodes WHERE inbound_id = $1",
            "INSERT INTO inbound_nodes (inbound_id, node_id)
             SELECT $1, unnest($2::text[])
             ON CONFLICT DO NOTHING",
            id,
            nodes,
        )
        .await?;
        sqlx::query(
            "DELETE FROM inbound_listener_groups
             WHERE inbound_id = $1 AND node_id <> ALL($2::text[])",
        )
        .bind(id)
        .bind(nodes)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE inbounds SET generation = generation + 1, updated_at = $2 WHERE id = $1",
        )
        .bind(id)
        .bind(now_i64(now)?)
        .execute(&mut *tx)
        .await?;
        notify_node_changes_tx(&mut tx, &old_nodes, nodes).await?;
        tx.commit().await?;
        self.list_inbounds()
            .await?
            .into_iter()
            .find(|inbound| inbound.id == id)
            .ok_or(StoreError::Conflict("inbound not found"))
    }
    pub async fn delete_inbound(&self, id: &str) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        lock_inbound_row_tx(&mut tx, id).await?;
        let nodes: Vec<String> =
            sqlx::query_scalar("SELECT node_id FROM inbound_nodes WHERE inbound_id = $1")
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
        let affected_subscriptions: Vec<i64> = sqlx::query_scalar(
            "SELECT DISTINCT s.id
             FROM subscriptions s
             JOIN access_group_inbounds agi ON agi.access_group_id = s.access_group_id
             WHERE agi.inbound_id = $1
             UNION
             SELECT DISTINCT iu.subscription_id AS id
             FROM inbound_users iu
             WHERE iu.inbound_id = $1
             UNION
             SELECT DISTINCT r.subscription_id AS id
             FROM subscription_routes r
             WHERE r.inbound_id = $1
             ORDER BY id",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM subscription_routes WHERE inbound_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM inbounds WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        notify_nodes_tx(&mut tx, &nodes).await?;
        for subscription_id in affected_subscriptions {
            notify_subscription_nodes(&mut tx, u64_from_i64(subscription_id)?).await?;
        }
        tx.commit().await?;
        Ok(())
    }
    /// All shared listener groups, ordered by node and inbound/outbound.
    pub async fn list_listener_groups(&self) -> Result<Vec<ListenerGroupRecord>, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let groups = snapshot.list_listener_groups().await?;
        snapshot.finish().await?;
        Ok(groups)
    }

    /// Shared listener groups for a node.
    pub async fn listener_groups_for_node(
        &self,
        node_id: Id,
    ) -> Result<Vec<ListenerGroupRecord>, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let groups = snapshot
            .list_listener_groups()
            .await?
            .into_iter()
            .filter(|group| group.node_id == node_id.to_string())
            .collect();
        snapshot.finish().await?;
        Ok(groups)
    }

    /// Allocate any missing listener groups, then return the node's groups.
    ///
    /// The first group for an inbound keeps the inbound template's port so
    /// existing client profiles continue to work. Additional groups start at
    /// 1024 (or the template port when it is higher). Tunnel addresses
    /// increment the third octet of the template so two groups on one node
    /// never share a subnet.
    pub async fn ensure_listener_groups(
        &self,
        node_id: Id,
        groups: &[ListenerGroupInput],
        now: u64,
    ) -> Result<Vec<ListenerGroupRecord>, StoreError> {
        let node = node_id.to_string();
        loop {
            let mut tx = self
                .pool
                .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
                .await?;
            if !super::snapshot::try_lock_node_policy_tx(&mut tx, node_id).await? {
                tx.rollback().await?;
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                continue;
            }
            let rows = reconcile_listener_groups_tx(&mut tx, &node, groups, now).await?;
            tx.commit().await?;
            return Ok(rows);
        }
    }
}

pub(super) async fn reconcile_listener_groups_tx(
    tx: &mut Transaction<'_, Postgres>,
    node: &str,
    groups: &[ListenerGroupInput],
    now: u64,
) -> Result<Vec<ListenerGroupRecord>, StoreError> {
    let exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM nodes WHERE id = $1")
        .bind(node)
        .fetch_optional(&mut **tx)
        .await?;
    if exists.is_none() {
        if groups.is_empty() {
            return Ok(Vec::new());
        }
        return Err(StoreError::Conflict("node not found"));
    }
    for group in groups {
        let assigned: bool = sqlx::query_scalar(
            "SELECT
                EXISTS(SELECT 1 FROM inbound_nodes
                       WHERE node_id = $1 AND inbound_id = $2)
             AND EXISTS(SELECT 1 FROM outbound_nodes
                        WHERE node_id = $1 AND outbound_id = $3)",
        )
        .bind(node)
        .bind(&group.inbound_id)
        .bind(&group.outbound_id)
        .fetch_one(&mut **tx)
        .await?;
        if !assigned {
            return Err(StoreError::Conflict(
                "listener group references an inbound or outbound not assigned to the node",
            ));
        }
        let existing: Option<i32> = sqlx::query_scalar(
            "SELECT port FROM inbound_listener_groups
             WHERE node_id = $1 AND inbound_id = $2 AND outbound_id = $3",
        )
        .bind(node)
        .bind(&group.inbound_id)
        .bind(&group.outbound_id)
        .fetch_optional(&mut **tx)
        .await?;
        if existing.is_some() {
            continue;
        }
        let has_inbound_group: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM inbound_listener_groups
                WHERE node_id = $1 AND inbound_id = $2
            )",
        )
        .bind(node)
        .bind(&group.inbound_id)
        .fetch_one(&mut **tx)
        .await?;
        let base = if has_inbound_group || group.base_port == 0 {
            group.base_port.max(1024)
        } else {
            group.base_port
        };
        let port = allocate_listener_port_tx(tx, node, base).await?;
        let address = match group.base_address.as_deref() {
            Some(base) => allocate_listener_address_tx(tx, node, base).await?,
            None => String::new(),
        };
        sqlx::query(
            "INSERT INTO inbound_listener_groups
                (node_id, inbound_id, outbound_id, port, address, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (node_id, inbound_id, outbound_id) DO NOTHING",
        )
        .bind(node)
        .bind(&group.inbound_id)
        .bind(&group.outbound_id)
        .bind(i32::from(port))
        .bind(&address)
        .bind(i64::try_from(now).unwrap_or(i64::MAX))
        .execute(&mut **tx)
        .await?;
    }
    let inbound_ids: Vec<String> = groups
        .iter()
        .map(|group| group.inbound_id.clone())
        .collect();
    let outbound_ids: Vec<String> = groups
        .iter()
        .map(|group| group.outbound_id.clone())
        .collect();
    sqlx::query(
        "DELETE FROM inbound_listener_groups g
         WHERE g.node_id = $1
           AND NOT EXISTS (
               SELECT 1
               FROM unnest($2::text[], $3::text[]) AS k(inbound_id, outbound_id)
               WHERE k.inbound_id = g.inbound_id
                 AND k.outbound_id = g.outbound_id
           )",
    )
    .bind(node)
    .bind(&inbound_ids)
    .bind(&outbound_ids)
    .execute(&mut **tx)
    .await?;
    list_listener_groups_for_node_tx(tx, node).await
}

async fn allocate_listener_port_tx(
    tx: &mut Transaction<'_, Postgres>,
    node: &str,
    base: u16,
) -> Result<u16, StoreError> {
    let start = if base == 0 { 1024 } else { base };
    for port in start..=u16::MAX {
        let taken: Option<(i32,)> = sqlx::query_as(
            "SELECT 1 FROM inbound_listener_groups WHERE node_id = $1 AND port = $2",
        )
        .bind(node)
        .bind(i32::from(port))
        .fetch_optional(&mut **tx)
        .await?;
        if taken.is_none() {
            return Ok(port);
        }
    }
    Err(StoreError::Conflict("no free listener port"))
}

async fn allocate_listener_address_tx(
    tx: &mut Transaction<'_, Postgres>,
    node: &str,
    base: &str,
) -> Result<String, StoreError> {
    let (address, prefix) = base.split_once('/').unwrap_or((base, "24"));
    let address: std::net::Ipv4Addr = address
        .parse()
        .map_err(|_| StoreError::Corrupt("listener group base address is not IPv4"))?;
    let octets = address.octets();
    for offset in 0..=255u16 {
        let third = u16::from(octets[2]) + offset;
        if third > 255 {
            break;
        }
        let candidate = format!(
            "{}.{}.{}.{}/{}",
            octets[0], octets[1], third, octets[3], prefix
        );
        let taken: Option<(i32,)> = sqlx::query_as(
            "SELECT 1 FROM inbound_listener_groups WHERE node_id = $1 AND address = $2",
        )
        .bind(node)
        .bind(&candidate)
        .fetch_optional(&mut **tx)
        .await?;
        if taken.is_none() {
            return Ok(candidate);
        }
    }
    Err(StoreError::Conflict("no free listener subnet"))
}

async fn list_listener_groups_for_node_tx(
    tx: &mut Transaction<'_, Postgres>,
    node: &str,
) -> Result<Vec<ListenerGroupRecord>, StoreError> {
    let rows = sqlx::query(
        "SELECT node_id, inbound_id, outbound_id, port, address
         FROM inbound_listener_groups
         WHERE node_id = $1
         ORDER BY inbound_id, outbound_id",
    )
    .bind(node)
    .fetch_all(&mut **tx)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(ListenerGroupRecord {
                node_id: row.try_get("node_id")?,
                inbound_id: row.try_get("inbound_id")?,
                outbound_id: row.try_get("outbound_id")?,
                port: u16::try_from(row.try_get::<i32, _>("port")?)
                    .map_err(|_| StoreError::Corrupt("listener group port out of range"))?,
                address: row.try_get("address")?,
            })
        })
        .collect()
}

pub(super) async fn inbound_route_outbounds_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<(String, String, bool)>, StoreError> {
    let rows = sqlx::query(
        "SELECT DISTINCT iu.inbound_id, r.outbound_id, o.enabled
         FROM inbound_users iu
         JOIN subscription_routes r ON r.subscription_id = iu.subscription_id
         JOIN outbounds o ON o.id = r.outbound_id
         ORDER BY iu.inbound_id, r.outbound_id",
    )
    .fetch_all(&mut **tx)
    .await?;
    rows.iter()
        .map(|row| {
            Ok((
                row.try_get("inbound_id")?,
                row.try_get("outbound_id")?,
                row.try_get("enabled")?,
            ))
        })
        .collect()
}

pub(super) async fn list_inbounds_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<InboundRecord>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, name, protocol, settings, enabled, generation, created_at, updated_at
             FROM inbounds ORDER BY created_at, id",
    )
    .fetch_all(&mut **tx)
    .await?;
    let node_rows =
        sqlx::query("SELECT inbound_id, node_id FROM inbound_nodes ORDER BY inbound_id, node_id")
            .fetch_all(&mut **tx)
            .await?;
    let user_rows = sqlx::query(
        "SELECT inbound_id, subscription_id, credentials, enabled
             FROM inbound_users ORDER BY inbound_id, subscription_id",
    )
    .fetch_all(&mut **tx)
    .await?;

    let mut nodes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in node_rows {
        let inbound_id: String = row.try_get("inbound_id")?;
        let node_id: String = row.try_get("node_id")?;
        nodes.entry(inbound_id).or_default().push(node_id);
    }
    let mut users: BTreeMap<String, Vec<InboundUserRecord>> = BTreeMap::new();
    for row in user_rows {
        let inbound_id: String = row.try_get("inbound_id")?;
        let subscription_id = u64_from_i64(row.try_get("subscription_id")?)?;
        let credentials: serde_json::Value = row.try_get("credentials")?;
        let enabled: bool = row.try_get("enabled")?;
        users
            .entry(inbound_id)
            .or_default()
            .push(InboundUserRecord {
                subscription_id,
                credentials,
                enabled,
            });
    }

    rows.iter()
        .map(|row| {
            let id: String = row.try_get("id")?;
            Ok(InboundRecord {
                nodes: nodes.remove(&id).unwrap_or_default(),
                users: users.remove(&id).unwrap_or_default(),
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

pub(super) async fn list_listener_groups_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<ListenerGroupRecord>, StoreError> {
    let rows = sqlx::query(
        "SELECT node_id, inbound_id, outbound_id, port, address
             FROM inbound_listener_groups
             ORDER BY node_id, inbound_id, outbound_id",
    )
    .fetch_all(&mut **tx)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(ListenerGroupRecord {
                node_id: row.try_get("node_id")?,
                inbound_id: row.try_get("inbound_id")?,
                outbound_id: row.try_get("outbound_id")?,
                port: u16::try_from(row.try_get::<i32, _>("port")?)
                    .map_err(|_| StoreError::Corrupt("listener group port out of range"))?,
                address: row.try_get("address")?,
            })
        })
        .collect()
}

async fn lock_inbound_row_tx(
    tx: &mut Transaction<'_, Postgres>,
    inbound_id: &str,
) -> Result<(), StoreError> {
    let exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM inbounds WHERE id = $1 FOR UPDATE")
        .bind(inbound_id)
        .fetch_optional(&mut **tx)
        .await?;
    if exists.is_none() {
        return Err(StoreError::Conflict("inbound not found"));
    }
    Ok(())
}
