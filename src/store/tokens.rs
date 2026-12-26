//! API-key persistence and authentication.

use super::*;

impl PgStore {
    /// List API keys belonging to one panel account. Session tokens are hidden.
    pub async fn list_api_keys(
        &self,
        user_id: u64,
        include_revoked: bool,
    ) -> Result<Vec<ApiKeySummary>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, user_id, name, description, permissions, own_permissions,
                    created_at, updated_at, last_used_at, expires_at, revoked
             FROM api_tokens
             WHERE user_id = $1 AND kind = 'api' AND ($2 OR revoked = FALSE)
             ORDER BY revoked, created_at DESC, id DESC",
        )
        .bind(id_i64(user_id)?)
        .bind(include_revoked)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(api_key_from_row).collect()
    }

    pub async fn api_key(&self, key_id: u64) -> Result<Option<ApiKeySummary>, StoreError> {
        let row = sqlx::query(
            "SELECT id, user_id, name, description, permissions, own_permissions,
                    created_at, updated_at, last_used_at, expires_at, revoked
             FROM api_tokens WHERE id = $1 AND kind = 'api'",
        )
        .bind(id_i64(key_id)?)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(api_key_from_row).transpose()
    }

    /// Create an API key. `permissions = None` inherits the owning admin's
    /// current permissions; `Some([])` creates a key with no action access.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_api_key(
        &self,
        user_id: u64,
        name: &str,
        description: &str,
        permissions: Option<&[String]>,
        own_permissions: Option<&[String]>,
        now: u64,
        expires_at: Option<u64>,
    ) -> Result<(String, ApiKeySummary), StoreError> {
        let (token, id) = self
            .insert_token(
                user_id,
                name,
                description,
                now,
                expires_at,
                "api",
                permissions,
                own_permissions.unwrap_or(&[]),
            )
            .await?;
        let key = self
            .api_key(u64_from_i64(id)?)
            .await?
            .ok_or(StoreError::Corrupt("created API key disappeared"))?;
        Ok((token, key))
    }

    /// Create a token for a browser login session. It authenticates exactly
    /// like an API key, inherits the admin's permissions, and is hidden from
    /// the API-key management UI.
    pub async fn create_panel_session(
        &self,
        user_id: u64,
        name: &str,
        now: u64,
    ) -> Result<String, StoreError> {
        self.create_panel_session_if_unchanged(user_id, name, now, None)
            .await
    }

    /// Issue a browser session token only if the account is still enabled and
    /// its password has not been reset since `expected_password_changed_at`.
    /// The panel_users row lock serializes this with disable/reset, so a reset
    /// can never race a login into minting a token after revocation.
    pub async fn create_panel_session_if_unchanged(
        &self,
        user_id: u64,
        name: &str,
        now: u64,
        expected_password_changed_at: Option<u64>,
    ) -> Result<String, StoreError> {
        let expires_at = unix_now().saturating_add(30 * 24 * 3600);
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT disabled, password_changed_at FROM panel_users WHERE id = $1 FOR UPDATE",
        )
        .bind(id_i64(user_id)?)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(StoreError::Auth("account is not available".into()));
        };
        let disabled: bool = row.try_get("disabled")?;
        let current: Option<i64> = row.try_get("password_changed_at")?;
        let current = current.map(u64_from_i64).transpose()?;
        if disabled {
            return Err(StoreError::Auth("account is not available".into()));
        }
        if let Some(expected) = expected_password_changed_at
            && current != Some(expected)
        {
            return Err(StoreError::Auth(
                "account credentials changed during login".into(),
            ));
        }
        let (token, _) = insert_token_tx(
            &mut tx,
            user_id,
            name,
            "",
            now,
            Some(expires_at),
            "session",
            None,
            &[],
        )
        .await?;
        tx.commit().await?;
        Ok(token)
    }

    #[allow(clippy::too_many_arguments)]
    async fn insert_token(
        &self,
        user_id: u64,
        name: &str,
        description: &str,
        now: u64,
        expires_at: Option<u64>,
        kind: &str,
        permissions: Option<&[String]>,
        own_permissions: &[String],
    ) -> Result<(String, i64), StoreError> {
        let mut tx = self.pool.begin().await?;
        let created = insert_token_tx(
            &mut tx,
            user_id,
            name,
            description,
            now,
            expires_at,
            kind,
            permissions,
            own_permissions,
        )
        .await?;
        tx.commit().await?;
        Ok(created)
    }

    /// Update an API key. `None` leaves a field unchanged; permissions and
    /// expiry use a nested `Option` so callers can explicitly clear them.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_api_key(
        &self,
        key_id: u64,
        name: Option<&str>,
        description: Option<&str>,
        permissions: Option<Option<&[String]>>,
        own_permissions: Option<Option<&[String]>>,
        expires_at: Option<Option<u64>>,
        revoked: Option<bool>,
        now: u64,
    ) -> Result<Option<ApiKeySummary>, StoreError> {
        let (set_permissions, permissions) = match permissions {
            None => (false, None),
            Some(None) => (true, None),
            Some(Some(scopes)) => (
                true,
                Some(
                    serde_json::to_value(scopes)
                        .map_err(|_| StoreError::Corrupt("API-key permissions are not JSON"))?,
                ),
            ),
        };
        let (set_own_permissions, own_permissions) = match own_permissions {
            None => (false, None),
            Some(None) => (true, Some(serde_json::Value::Array(Vec::new()))),
            Some(Some(scopes)) => (
                true,
                Some(
                    serde_json::to_value(scopes)
                        .map_err(|_| StoreError::Corrupt("API-key own permissions are not JSON"))?,
                ),
            ),
        };
        let (set_expiry, expires_at) = match expires_at {
            None => (false, None),
            Some(value) => (true, value.map(now_i64).transpose()?),
        };
        let row = sqlx::query(
            "UPDATE api_tokens
             SET name = COALESCE($2, name),
                 description = COALESCE($3, description),
                 permissions = CASE WHEN $4 THEN $5 ELSE permissions END,
                 own_permissions = CASE WHEN $6 THEN $7 ELSE own_permissions END,
                 expires_at = CASE WHEN $8 THEN $9 ELSE expires_at END,
                 revoked = COALESCE($10, revoked),
                 updated_at = $11
             WHERE id = $1 AND kind = 'api'
             RETURNING id, user_id, name, description, permissions, own_permissions,
                       created_at, updated_at, last_used_at, expires_at, revoked",
        )
        .bind(id_i64(key_id)?)
        .bind(name)
        .bind(description)
        .bind(set_permissions)
        .bind(permissions)
        .bind(set_own_permissions)
        .bind(own_permissions)
        .bind(set_expiry)
        .bind(expires_at)
        .bind(revoked)
        .bind(now_i64(now)?)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(api_key_from_row).transpose()
    }

    pub async fn delete_api_key(&self, key_id: u64) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM api_tokens WHERE id = $1 AND kind = 'api'")
            .bind(id_i64(key_id)?)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn authenticate_api_token(
        &self,
        token: &str,
    ) -> Result<Option<PanelPrincipal>, StoreError> {
        let hash = sha256(token.as_bytes());
        let row = sqlx::query(
            "SELECT u.id, u.username, u.role, u.permissions AS admin_permissions,
                    u.own_permissions AS admin_own_permissions,
                    t.kind, t.permissions AS key_permissions,
                    t.own_permissions AS key_own_permissions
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
        let admin_permissions: serde_json::Value = row.try_get("admin_permissions")?;
        let admin_permissions: Vec<String> = serde_json::from_value(admin_permissions)
            .map_err(|_| StoreError::Corrupt("panel permissions are not a string array"))?;
        let admin_own_permissions: serde_json::Value = row.try_get("admin_own_permissions")?;
        let admin_own_permissions: Vec<String> = serde_json::from_value(admin_own_permissions)
            .map_err(|_| StoreError::Corrupt("panel own permissions are not a string array"))?;
        let kind: String = row.try_get("kind")?;
        let key_permissions: Option<serde_json::Value> = row.try_get("key_permissions")?;
        let key_permissions = key_permissions
            .map(serde_json::from_value::<Vec<String>>)
            .transpose()
            .map_err(|_| StoreError::Corrupt("API-key permissions are not a string array"))?;
        let key_own_permissions: serde_json::Value = row.try_get("key_own_permissions")?;
        let key_own_permissions: Vec<String> = serde_json::from_value(key_own_permissions)
            .map_err(|_| StoreError::Corrupt("API-key own permissions are not a string array"))?;
        let (permissions, own_permissions) = combine_key_permissions(
            &admin_permissions,
            &admin_own_permissions,
            key_permissions.as_deref(),
            &key_own_permissions,
            kind == "session" || key_permissions.is_none(),
        );
        let user_id = u64_from_i64(id)?;
        sqlx::query("UPDATE api_tokens SET last_used_at = $2 WHERE token_hash = $1")
            .bind(&hash[..])
            .bind(now_i64(unix_now())?)
            .execute(&self.pool)
            .await?;
        Ok(Some(principal(
            user_id,
            username,
            &role,
            permissions,
            own_permissions,
        )))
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

#[allow(clippy::too_many_arguments)]
async fn insert_token_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: u64,
    name: &str,
    description: &str,
    now: u64,
    expires_at: Option<u64>,
    kind: &str,
    permissions: Option<&[String]>,
    own_permissions: &[String],
) -> Result<(String, i64), StoreError> {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let token = hex::encode(bytes);
    let hash = sha256(token.as_bytes());
    let permissions = permissions
        .map(serde_json::to_value)
        .transpose()
        .map_err(|_| StoreError::Corrupt("API-key permissions are not JSON"))?;
    let own_permissions = serde_json::to_value(own_permissions)
        .map_err(|_| StoreError::Corrupt("API-key own permissions are not JSON"))?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO api_tokens
             (user_id, token_hash, name, description, kind, permissions, own_permissions,
              created_at, updated_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8, $9)
         RETURNING id",
    )
    .bind(id_i64(user_id)?)
    .bind(&hash[..])
    .bind(name)
    .bind(description)
    .bind(kind)
    .bind(permissions)
    .bind(own_permissions)
    .bind(now_i64(now)?)
    .bind(expires_at.map(now_i64).transpose()?)
    .fetch_one(&mut **tx)
    .await?;
    Ok((token, id))
}

/// Combine an owning admin's ranges with an API key's ranges. A key can only
/// narrow the admin's access: an all-data key scope becomes own-data when the
/// admin itself only has own-data access.
pub(crate) fn combine_key_permissions(
    admin_all: &[String],
    admin_own: &[String],
    key_all: Option<&[String]>,
    key_own: &[String],
    inherit: bool,
) -> (Vec<String>, Vec<String>) {
    if inherit || key_all.is_none() {
        return (admin_all.to_vec(), admin_own.to_vec());
    }
    let admin_allows_all = |scope: &String| {
        admin_all
            .iter()
            .any(|permission| permission == "*" || permission == scope)
    };
    let admin_allows_own = |scope: &String| admin_own.iter().any(|permission| permission == scope);
    let mut permissions = Vec::new();
    let mut own_permissions = Vec::new();
    for scope in key_all.unwrap_or(&[]) {
        if admin_allows_all(scope) {
            if !permissions.contains(scope) {
                permissions.push(scope.clone());
            }
        } else if admin_allows_own(scope) && !own_permissions.contains(scope) {
            own_permissions.push(scope.clone());
        }
    }
    for scope in key_own {
        if permissions.contains(scope) || own_permissions.contains(scope) {
            continue;
        }
        if admin_allows_all(scope) || admin_allows_own(scope) {
            own_permissions.push(scope.clone());
        }
    }
    (permissions, own_permissions)
}

fn api_key_from_row(row: &PgRow) -> Result<ApiKeySummary, StoreError> {
    let id: i64 = row.try_get("id")?;
    let user_id: i64 = row.try_get("user_id")?;
    let permissions: Option<serde_json::Value> = row.try_get("permissions")?;
    let permissions = permissions
        .map(serde_json::from_value::<Vec<String>>)
        .transpose()
        .map_err(|_| StoreError::Corrupt("API-key permissions are not a string array"))?;
    let own_permissions: serde_json::Value = row.try_get("own_permissions")?;
    let own_permissions: Vec<String> = serde_json::from_value(own_permissions)
        .map_err(|_| StoreError::Corrupt("API-key own permissions are not a string array"))?;
    let created_at: i64 = row.try_get("created_at")?;
    let updated_at: i64 = row.try_get("updated_at")?;
    let last_used_at: Option<i64> = row.try_get("last_used_at")?;
    let expires_at: Option<i64> = row.try_get("expires_at")?;
    Ok(ApiKeySummary {
        key_id: u64_from_i64(id)?,
        user_id: u64_from_i64(user_id)?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        permissions,
        own_permissions,
        created_at: u64_from_i64(created_at)?,
        updated_at: u64_from_i64(updated_at)?,
        last_used_at: last_used_at.map(u64_from_i64).transpose()?,
        expires_at: expires_at.map(u64_from_i64).transpose()?,
        revoked: row.try_get("revoked")?,
    })
}

#[cfg(test)]
mod tests;
