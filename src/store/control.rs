//! Control store methods.

use super::*;

impl PgStore {
    /// Try to hold a PostgreSQL advisory lock for the lifetime of the returned
    /// connection. Used to serialize backups across panel processes.
    pub async fn try_advisory_lock(
        &self,
        key: i64,
    ) -> Result<Option<sqlx::pool::PoolConnection<sqlx::Postgres>>, StoreError> {
        let mut connection = self.pool.acquire().await?;
        let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&mut *connection)
            .await?;
        if acquired {
            Ok(Some(connection))
        } else {
            Ok(None)
        }
    }
    /// Timestamp of the most recent successful database backup journal entry.
    pub async fn last_backup_completed_at(&self) -> Result<Option<u64>, StoreError> {
        let value: Option<i64> = sqlx::query_scalar(
            "SELECT MAX(created_at) FROM journal
             WHERE source = 'backup'
               AND message = 'Backup completed'
               AND status = 'success'",
        )
        .fetch_one(&self.pool)
        .await?;
        value.map(u64_from_i64).transpose()
    }
    /// Persist the HTTP attribution for a request id.
    pub async fn record_request_context(
        &self,
        context: &RequestContext,
        now: u64,
    ) -> Result<(), StoreError> {
        let Some(request_id) = context.request_id.as_deref() else {
            return Ok(());
        };
        sqlx::query(
            "INSERT INTO request_contexts
                 (request_id, actor, actor_ip, user_agent, client_type, client_version, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (request_id) DO NOTHING",
        )
        .bind(request_id)
        .bind(&context.actor)
        .bind(&context.actor_ip)
        .bind(&context.user_agent)
        .bind(&context.client_type)
        .bind(&context.client_version)
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
    /// Load the HTTP attribution recorded for a request id.
    pub async fn request_context(
        &self,
        request_id: &str,
    ) -> Result<Option<RequestContext>, StoreError> {
        let row = sqlx::query(
            "SELECT actor, actor_ip, user_agent, client_type, client_version
             FROM request_contexts WHERE request_id = $1",
        )
        .bind(request_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(RequestContext {
            request_id: Some(request_id.to_owned()),
            actor: row.try_get("actor")?,
            actor_ip: row.try_get("actor_ip")?,
            user_agent: row.try_get("user_agent")?,
            client_type: row.try_get("client_type")?,
            client_version: row.try_get("client_version")?,
        }))
    }
    /// Durable assignment set and subscription versions for one node.
    pub async fn node_reconcile_state(
        &self,
        node_id: Id,
    ) -> Result<(BTreeSet<u64>, BTreeMap<u64, i64>), StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let state = snapshot.node_reconcile_state(node_id).await?;
        snapshot.finish().await?;
        Ok(state)
    }
    /// Latest request id for a node-level control operation (for example sync).
    pub async fn latest_control_request(
        &self,
        node_id: Id,
        kind: &str,
    ) -> Result<Option<String>, StoreError> {
        let value: Option<Option<String>> = sqlx::query_scalar(
            "SELECT request_id FROM control_requests
             WHERE node_id = $1 AND kind = $2
             ORDER BY id DESC LIMIT 1",
        )
        .bind(node_id.to_string())
        .bind(kind)
        .fetch_optional(&self.pool)
        .await?;
        Ok(value.flatten())
    }
}
