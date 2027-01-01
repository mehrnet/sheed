//! Row-locking and capacity guards shared by store mutations.

use super::*;

/// Lock a sorted set of node rows and require each node to exist. When
/// `require_active` is set, revoked nodes are rejected as well.
pub(super) async fn lock_nodes_tx(
    tx: &mut Transaction<'_, Postgres>,
    nodes: &[String],
    require_active: bool,
) -> Result<(), StoreError> {
    let mut ids: Vec<String> = nodes.to_vec();
    ids.sort();
    ids.dedup();
    if ids.is_empty() {
        return Ok(());
    }
    let rows = sqlx::query(
        "SELECT id, revoked FROM nodes
         WHERE id = ANY($1)
         ORDER BY id
         FOR UPDATE",
    )
    .bind(&ids)
    .fetch_all(&mut **tx)
    .await?;
    let found: BTreeMap<String, bool> = rows
        .iter()
        .map(|row| {
            Ok((
                row.try_get::<String, _>("id")?,
                row.try_get::<bool, _>("revoked")?,
            ))
        })
        .collect::<Result<_, StoreError>>()?;
    for id in &ids {
        match found.get(id) {
            None => return Err(StoreError::Conflict("node not found")),
            Some(true) if require_active => {
                return Err(StoreError::Conflict("node is revoked"));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// Lock the requested subscription rows for the rest of the transaction and
/// require every id to exist. Rows are locked in id order.
pub(super) async fn lock_subscriptions_tx(
    tx: &mut Transaction<'_, Postgres>,
    ids: &[u64],
) -> Result<(), StoreError> {
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return Ok(());
    }
    let sql_ids = ids
        .iter()
        .map(|id| id_i64(*id))
        .collect::<Result<Vec<_>, _>>()?;
    let rows =
        sqlx::query("SELECT id FROM subscriptions WHERE id = ANY($1) ORDER BY id FOR UPDATE")
            .bind(&sql_ids)
            .fetch_all(&mut **tx)
            .await?;
    let existing: BTreeSet<u64> = rows
        .iter()
        .map(|row| u64_from_i64(row.try_get::<i64, _>("id")?))
        .collect::<Result<_, StoreError>>()?;
    if let Some(missing) = ids.iter().find(|id| !existing.contains(id)) {
        return Err(StoreError::UnknownSubscription(*missing));
    }
    Ok(())
}

/// Protocols whose node renderer supports only one active listener per node
/// (or one legacy non-WebSocket listener). WebSocket Shadowsocks, Trojan,
/// Hysteria2, and native proxies can have multiple inbounds.
pub(super) fn singleton_protocol_group(
    protocol: &str,
    settings: &serde_json::Value,
) -> Option<&'static str> {
    if crate::xray_config::uses_xray_engine(protocol, settings) {
        return None;
    }
    match protocol {
        "wireguard" => Some("wireguard"),
        "amneziawg" => Some("amneziawg"),
        "openvpn" => Some("openvpn"),
        "l2tp" | "l2tp-ipsec" => Some("l2tp"),
        "ikev2" => Some("ikev2"),
        "shadowsocks" => {
            if crate::control::ws_transport(settings).is_some() {
                None
            } else {
                Some("shadowsocks")
            }
        }
        _ => None,
    }
}

/// Ensure a node does not receive two singleton-protocol inbounds. Called
/// after node locks so concurrent imports are serialized.
pub(super) async fn ensure_unique_protocol_tx(
    tx: &mut Transaction<'_, Postgres>,
    nodes: &[String],
    protocol: &str,
    settings: &serde_json::Value,
    replacing: &str,
) -> Result<(), StoreError> {
    let Some(group) = singleton_protocol_group(protocol, settings) else {
        return Ok(());
    };
    let inbounds = super::inbounds::list_inbounds_tx(tx).await?;
    for inbound in inbounds {
        if inbound.id == replacing || !inbound.nodes.iter().any(|node| nodes.contains(node)) {
            continue;
        }
        if singleton_protocol_group(&inbound.protocol, &inbound.settings) == Some(group) {
            return Err(StoreError::Conflict(
                "node already has an inbound of this protocol",
            ));
        }
    }
    Ok(())
}

/// Enforce the per-node inbound limit after nodes are locked.
pub(super) async fn ensure_inbound_capacity_tx(
    tx: &mut Transaction<'_, Postgres>,
    nodes: &[String],
    replacing: &str,
    limit: usize,
) -> Result<(), StoreError> {
    for node in nodes {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM inbound_nodes
             WHERE node_id = $1 AND inbound_id <> $2",
        )
        .bind(node)
        .bind(replacing)
        .fetch_one(&mut **tx)
        .await?;
        if u64::try_from(count).unwrap_or(u64::MAX) >= limit as u64 {
            return Err(StoreError::Conflict("node inbound capacity exceeded"));
        }
    }
    Ok(())
}

/// Enforce the per-node outbound limit after nodes are locked.
pub(super) async fn ensure_outbound_capacity_tx(
    tx: &mut Transaction<'_, Postgres>,
    nodes: &[String],
    replacing: &str,
    limit: usize,
) -> Result<(), StoreError> {
    for node in nodes {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM outbound_nodes
             WHERE node_id = $1 AND outbound_id <> $2",
        )
        .bind(node)
        .bind(replacing)
        .fetch_one(&mut **tx)
        .await?;
        if u64::try_from(count).unwrap_or(u64::MAX) >= limit as u64 {
            return Err(StoreError::Conflict("node outbound capacity exceeded"));
        }
    }
    Ok(())
}

/// Lock referenced inbound rows for update in deterministic id order.
pub(super) async fn lock_inbounds_update_tx(
    tx: &mut Transaction<'_, Postgres>,
    ids: &[String],
) -> Result<(), StoreError> {
    let mut ids = ids.to_vec();
    ids.sort();
    ids.dedup();
    if ids.is_empty() {
        return Ok(());
    }
    let rows = sqlx::query("SELECT id FROM inbounds WHERE id = ANY($1) ORDER BY id FOR UPDATE")
        .bind(&ids)
        .fetch_all(&mut **tx)
        .await?;
    let found: BTreeSet<String> = rows
        .iter()
        .map(|row| row.try_get::<String, _>("id"))
        .collect::<Result<_, sqlx::Error>>()?;
    if ids.iter().any(|id| !found.contains(id)) {
        return Err(StoreError::Conflict("inbound not found"));
    }
    Ok(())
}

/// Verify referenced outbounds exist and hold key-share locks.
pub(super) async fn lock_outbounds_exist_tx(
    tx: &mut Transaction<'_, Postgres>,
    ids: &[String],
) -> Result<(), StoreError> {
    let mut ids = ids.to_vec();
    ids.sort();
    ids.dedup();
    if ids.is_empty() {
        return Ok(());
    }
    let rows = sqlx::query("SELECT id FROM outbounds WHERE id = ANY($1) ORDER BY id FOR KEY SHARE")
        .bind(&ids)
        .fetch_all(&mut **tx)
        .await?;
    let found: BTreeSet<String> = rows
        .iter()
        .map(|row| row.try_get::<String, _>("id"))
        .collect::<Result<_, sqlx::Error>>()?;
    if ids.iter().any(|id| !found.contains(id)) {
        return Err(StoreError::Conflict("outbound not found"));
    }
    Ok(())
}

/// Validate direct-store inbound imports against protocol collection limits.
pub(super) fn validate_inbound_input(input: &InboundInput) -> Result<(), StoreError> {
    use crate::control::{
        MAX_INBOUND_CREDENTIALS_BYTES, MAX_INBOUND_SETTINGS_BYTES, MAX_USERS_PER_INBOUND,
    };
    if input.users.len() > MAX_USERS_PER_INBOUND {
        return Err(StoreError::Conflict("inbound has too many users"));
    }
    let settings_len = serde_json::to_vec(&input.settings)
        .map_err(|_| StoreError::Conflict("invalid inbound settings"))?
        .len();
    if settings_len > MAX_INBOUND_SETTINGS_BYTES {
        return Err(StoreError::Conflict("inbound settings are too large"));
    }
    let mut subscriptions = BTreeSet::new();
    for user in &input.users {
        if !subscriptions.insert(user.subscription_id) {
            return Err(StoreError::Conflict("duplicate inbound user"));
        }
        let credentials_len = serde_json::to_vec(&user.credentials)
            .map_err(|_| StoreError::Conflict("invalid inbound credentials"))?
            .len();
        if credentials_len > MAX_INBOUND_CREDENTIALS_BYTES {
            return Err(StoreError::Conflict("inbound credentials are too large"));
        }
    }
    Ok(())
}
