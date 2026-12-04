//! API-token persistence and authentication.

use super::*;

impl PgStore {
    /// List the bearer tokens belonging to one panel account.
    pub async fn list_api_tokens(&self, user_id: u64) -> Result<Vec<ApiTokenSummary>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, created_at, last_used_at, expires_at, revoked
             FROM api_tokens
             WHERE user_id = $1 AND kind = 'api'
             ORDER BY revoked, created_at DESC, id DESC",
        )
        .bind(id_i64(user_id)?)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: i64 = row.try_get("id")?;
                let name: String = row.try_get("name")?;
                let created_at: i64 = row.try_get("created_at")?;
                let last_used_at: Option<i64> = row.try_get("last_used_at")?;
                let expires_at: Option<i64> = row.try_get("expires_at")?;
                let revoked: bool = row.try_get("revoked")?;
                Ok(ApiTokenSummary {
                    id: u64_from_i64(id)?,
                    name,
                    created_at: u64_from_i64(created_at)?,
                    last_used_at: last_used_at.map(u64_from_i64).transpose()?,
                    expires_at: expires_at.map(u64_from_i64).transpose()?,
                    revoked,
                })
            })
            .collect()
    }

    /// Revoke a set of bearer tokens owned by one panel account.
    pub async fn revoke_api_tokens(
        &self,
        user_id: u64,
        token_ids: &[u64],
    ) -> Result<u64, StoreError> {
        let ids = token_ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;
        let result = sqlx::query(
            "UPDATE api_tokens
             SET revoked = TRUE
             WHERE user_id = $1 AND id = ANY($2) AND revoked = FALSE AND kind = 'api'",
        )
        .bind(id_i64(user_id)?)
        .bind(&ids)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// Create a bearer token. The raw value is returned once; only its hash is
    /// stored. These tokens are shown in account settings and are separate
    /// from browser login sessions.
    pub async fn create_api_token(
        &self,
        user_id: u64,
        name: &str,
        now: u64,
        expires_at: Option<u64>,
    ) -> Result<String, StoreError> {
        self.insert_token(user_id, name, now, expires_at, "api")
            .await
    }

    /// Create a token for a browser login session. It authenticates exactly
    /// like an API token, but is hidden from the API-token management UI.
    pub async fn create_panel_session(
        &self,
        user_id: u64,
        name: &str,
        now: u64,
    ) -> Result<String, StoreError> {
        let expires_at = unix_now().saturating_add(30 * 24 * 3600);
        self.insert_token(user_id, name, now, Some(expires_at), "session")
            .await
    }

    async fn insert_token(
        &self,
        user_id: u64,
        name: &str,
        now: u64,
        expires_at: Option<u64>,
        kind: &str,
    ) -> Result<String, StoreError> {
        use rand::RngCore;
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let token = hex::encode(bytes);
        let hash = sha256(token.as_bytes());
        sqlx::query(
            "INSERT INTO api_tokens (user_id, token_hash, name, kind, created_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(id_i64(user_id)?)
        .bind(&hash[..])
        .bind(name)
        .bind(kind)
        .bind(now_i64(now)?)
        .bind(expires_at.map(now_i64).transpose()?)
        .execute(&self.pool)
        .await?;
        Ok(token)
    }

    pub async fn authenticate_api_token(
        &self,
        token: &str,
    ) -> Result<Option<PanelPrincipal>, StoreError> {
        let hash = sha256(token.as_bytes());
        let row = sqlx::query(
            "SELECT u.id, u.username, u.role, u.permissions
             FROM api_tokens t
             JOIN panel_users u ON u.id = t.user_id
             WHERE t.token_hash = $1 AND t.revoked = FALSE AND u.disabled = FALSE
               AND (t.expires_at IS NULL OR t.expires_at > $2)",
        )
        .bind(&hash[..])
        .bind(now_i64(unix_now())?)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id: i64 = row.try_get("id")?;
        let username: String = row.try_get("username")?;
        let role: String = row.try_get("role")?;
        let permissions: serde_json::Value = row.try_get("permissions")?;
        let permissions: Vec<String> = serde_json::from_value(permissions)
            .map_err(|_| StoreError::Corrupt("panel permissions are not a string array"))?;
        let user_id = u64_from_i64(id)?;
        sqlx::query("UPDATE api_tokens SET last_used_at = $2 WHERE token_hash = $1")
            .bind(&hash[..])
            .bind(now_i64(unix_now())?)
            .execute(&self.pool)
            .await?;
        Ok(Some(principal(user_id, username, &role, permissions)))
    }

    pub async fn revoke_api_token(&self, token: &str) -> Result<bool, StoreError> {
        let hash = sha256(token.as_bytes());
        let result = sqlx::query("UPDATE api_tokens SET revoked = TRUE WHERE token_hash = $1")
            .bind(&hash[..])
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}
