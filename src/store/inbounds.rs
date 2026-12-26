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
        guards::lock_subscriptions_tx(&mut tx, &[subscription_id]).await?;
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
        guards::ensure_unique_protocol_tx(
            &mut tx,
            &input.nodes,
            &input.protocol,
            &input.settings,
            &id,
        )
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
        let protocol: String = sqlx::query_scalar("SELECT protocol FROM inbounds WHERE id = $1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        let settings: serde_json::Value =
            sqlx::query_scalar("SELECT settings FROM inbounds WHERE id = $1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        guards::ensure_unique_protocol_tx(&mut tx, nodes, &protocol, &settings, id).await?;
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
        let subscription_ids: Vec<u64> = affected_subscriptions
            .iter()
            .map(|id| u64_from_i64(*id))
            .collect::<Result<_, _>>()?;
        guards::lock_subscriptions_tx(&mut tx, &subscription_ids).await?;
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
    let capabilities: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT capabilities FROM nodes WHERE id = $1")
            .bind(node)
            .fetch_optional(&mut **tx)
            .await?
            .flatten();
    if capabilities.is_none()
        && sqlx::query_scalar::<_, i32>("SELECT 1 FROM nodes WHERE id = $1")
            .bind(node)
            .fetch_optional(&mut **tx)
            .await?
            .is_none()
    {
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
    }
    let reserved = reserved_listener_ports(capabilities.as_ref());
    let existing_rows = sqlx::query(
        "SELECT node_id, inbound_id, outbound_id, port, address, created_at
         FROM inbound_listener_groups
         WHERE node_id = $1",
    )
    .bind(node)
    .fetch_all(&mut **tx)
    .await?;
    let mut existing = Vec::with_capacity(existing_rows.len());
    for row in existing_rows {
        existing.push(ExistingListenerGroup {
            record: ListenerGroupRecord {
                node_id: row.try_get("node_id")?,
                inbound_id: row.try_get("inbound_id")?,
                outbound_id: row.try_get("outbound_id")?,
                port: u16::try_from(row.try_get::<i32, _>("port")?)
                    .map_err(|_| StoreError::Corrupt("listener group port out of range"))?,
                address: row.try_get("address")?,
            },
            created_at: row.try_get("created_at")?,
        });
    }
    let mut result: Vec<ExistingListenerGroup> = Vec::new();
    let mut seen_inbounds = BTreeSet::new();
    for group in groups {
        let primary = seen_inbounds.insert(group.inbound_id.clone());
        let previous = existing
            .iter()
            .find(|entry| {
                entry.record.inbound_id == group.inbound_id
                    && entry.record.outbound_id == group.outbound_id
            })
            .cloned();
        let used_ports: BTreeSet<u16> = result.iter().map(|entry| entry.record.port).collect();
        let used_addresses: BTreeSet<&str> = result
            .iter()
            .filter(|entry| !entry.record.address.is_empty())
            .map(|entry| entry.record.address.as_str())
            .collect();
        let port = choose_listener_port(group, primary, previous.as_ref(), &used_ports, &reserved)?;
        let address = choose_listener_address(group, primary, previous.as_ref(), &used_addresses)?;
        let created_at = previous
            .as_ref()
            .map(|entry| entry.created_at)
            .unwrap_or_else(|| i64::try_from(now).unwrap_or(i64::MAX));
        result.push(ExistingListenerGroup {
            record: ListenerGroupRecord {
                node_id: node.to_owned(),
                inbound_id: group.inbound_id.clone(),
                outbound_id: group.outbound_id.clone(),
                port,
                address,
            },
            created_at,
        });
    }
    sqlx::query("DELETE FROM inbound_listener_groups WHERE node_id = $1")
        .bind(node)
        .execute(&mut **tx)
        .await?;
    for entry in &result {
        sqlx::query(
            "INSERT INTO inbound_listener_groups
                (node_id, inbound_id, outbound_id, port, address, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&entry.record.node_id)
        .bind(&entry.record.inbound_id)
        .bind(&entry.record.outbound_id)
        .bind(i32::from(entry.record.port))
        .bind(&entry.record.address)
        .bind(entry.created_at)
        .execute(&mut **tx)
        .await?;
    }
    result.sort_by(|left, right| {
        (
            left.record.inbound_id.as_str(),
            left.record.outbound_id.as_str(),
        )
            .cmp(&(
                right.record.inbound_id.as_str(),
                right.record.outbound_id.as_str(),
            ))
    });
    Ok(result.into_iter().map(|entry| entry.record).collect())
}

#[derive(Clone)]
struct ExistingListenerGroup {
    record: ListenerGroupRecord,
    created_at: i64,
}

fn reserved_listener_ports(capabilities: Option<&serde_json::Value>) -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    let Some(features) = capabilities
        .and_then(|value| value.get("features"))
        .and_then(serde_json::Value::as_array)
    else {
        return ports;
    };
    for feature in features.iter().filter_map(serde_json::Value::as_str) {
        if let Some(port) = feature
            .strip_prefix("reserved-port:")
            .and_then(|value| value.parse::<u16>().ok())
        {
            ports.insert(port);
        } else if let Some(range) = feature.strip_prefix("reserved-port-range:")
            && let Some((start, end)) = range.split_once('-')
            && let (Ok(start), Ok(end)) = (start.parse::<u16>(), end.parse::<u16>())
        {
            for port in start..=end {
                ports.insert(port);
            }
        }
    }
    ports
}

fn choose_listener_port(
    group: &ListenerGroupInput,
    primary: bool,
    previous: Option<&ExistingListenerGroup>,
    used: &BTreeSet<u16>,
    reserved: &BTreeSet<u16>,
) -> Result<u16, StoreError> {
    let usable = |port: u16| port > 0 && !used.contains(&port) && !reserved.contains(&port);
    let base = if primary {
        group.base_port.max(1)
    } else {
        group.base_port.max(1024)
    };
    if primary {
        if let Some(previous) = previous
            && previous.record.port == base
            && usable(base)
        {
            return Ok(base);
        }
        if usable(base) {
            return Ok(base);
        }
    } else {
        if let Some(previous) = previous
            && usable(previous.record.port)
        {
            return Ok(previous.record.port);
        }
    }
    (base..=u16::MAX)
        .find(|port| usable(*port))
        .ok_or(StoreError::Conflict("no free listener port"))
}

fn choose_listener_address(
    group: &ListenerGroupInput,
    primary: bool,
    previous: Option<&ExistingListenerGroup>,
    used: &BTreeSet<&str>,
) -> Result<String, StoreError> {
    let Some(base) = group
        .base_address
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(String::new());
    };
    let base = normalize_listener_base(base)?;
    let available = |candidate: &str| !used.contains(candidate);
    if primary {
        if let Some(previous) = previous
            && previous.record.address == base
            && available(&base)
        {
            return Ok(base);
        }
        return allocate_listener_address(&base, used);
    }
    if let Some(previous) = previous
        && !previous.record.address.is_empty()
        && available(previous.record.address.as_str())
    {
        return Ok(previous.record.address.clone());
    }
    allocate_listener_address(&base, used)
}

fn normalize_listener_base(base: &str) -> Result<String, StoreError> {
    let (address, prefix) = base.split_once('/').unwrap_or((base, "24"));
    let address: std::net::Ipv4Addr = address
        .parse()
        .map_err(|_| StoreError::Corrupt("listener group base address is not IPv4"))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| StoreError::Corrupt("listener group base prefix is invalid"))?;
    if prefix > 32 {
        return Err(StoreError::Corrupt("listener group base prefix is invalid"));
    }
    Ok(format!("{address}/{prefix}"))
}

fn allocate_listener_address(base: &str, used: &BTreeSet<&str>) -> Result<String, StoreError> {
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
        if !used.contains(candidate.as_str()) {
            return Ok(candidate);
        }
    }
    Err(StoreError::Conflict("no free listener subnet"))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn input(outbound: &str, base_port: u16, base_address: Option<&str>) -> ListenerGroupInput {
        ListenerGroupInput {
            inbound_id: "wg".into(),
            outbound_id: outbound.into(),
            base_port,
            base_address: base_address.map(str::to_owned),
        }
    }

    fn previous(outbound: &str, port: u16, address: &str) -> ExistingListenerGroup {
        ExistingListenerGroup {
            record: ListenerGroupRecord {
                node_id: "node".into(),
                inbound_id: "wg".into(),
                outbound_id: outbound.into(),
                port,
                address: address.into(),
            },
            created_at: 0,
        }
    }

    #[test]
    fn reserved_node_service_ports_are_skipped() {
        let capabilities = serde_json::json!({
            "features": [
                "nftables",
                "reserved-port:6100",
                "reserved-port-range:7505-7507",
                "reserved-port-range:bad",
                "reserved-port:not-a-port"
            ]
        });
        let reserved = reserved_listener_ports(Some(&capabilities));
        assert!(reserved.contains(&6100));
        assert!(reserved.contains(&7505));
        assert!(reserved.contains(&7507));
        assert_eq!(reserved.len(), 4);

        let used = BTreeSet::new();
        assert_eq!(
            choose_listener_port(&input("a", 6100, None), true, None, &used, &reserved).unwrap(),
            6101
        );
        assert_eq!(
            choose_listener_port(&input("a", 7505, None), true, None, &used, &reserved).unwrap(),
            7508
        );
        let occupied = BTreeSet::from([6100, 6101]);
        assert_eq!(
            choose_listener_port(&input("a", 6100, None), false, None, &occupied, &reserved)
                .unwrap(),
            6102
        );
    }

    #[test]
    fn existing_group_port_and_address_survive_reconciliation() {
        let used = BTreeSet::from([443]);
        let reserved = BTreeSet::new();
        let prior = previous("b", 51821, "10.66.1.1/24");
        assert_eq!(
            choose_listener_port(
                &input("b", 5000, None),
                false,
                Some(&prior),
                &used,
                &reserved
            )
            .unwrap(),
            51821
        );
        assert_eq!(
            choose_listener_address(
                &input("b", 5000, Some("10.66.0.1/24")),
                false,
                Some(&prior),
                &BTreeSet::from(["10.66.0.1/24"]),
            )
            .unwrap(),
            "10.66.1.1/24"
        );

        let addresses = BTreeSet::from(["10.66.0.1/24", "10.66.1.1/24"]);
        assert_eq!(
            choose_listener_address(
                &input("c", 5000, Some("10.66.0.1/24")),
                false,
                None,
                &addresses,
            )
            .unwrap(),
            "10.66.2.1/24"
        );
        assert_eq!(
            choose_listener_address(
                &input("c", 5000, None),
                false,
                Some(&previous("c", 5000, "")),
                &addresses,
            )
            .unwrap(),
            ""
        );
    }
}
