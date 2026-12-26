//! Auth store methods.

use super::*;

impl PgStore {
    pub async fn owner_exists(&self) -> Result<bool, StoreError> {
        let row = sqlx::query("SELECT 1 FROM panel_users WHERE role = 'owner' LIMIT 1")
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }
    pub async fn create_owner(
        &self,
        username: &str,
        password: &str,
        now: u64,
    ) -> Result<PanelPrincipal, StoreError> {
        let password_hash = hash_password(password)?;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO panel_users
                 (username, password_hash, role, permissions, created_at, password_changed_at)
             VALUES ($1, $2, 'owner', jsonb_build_array('*'), $3, $3)
             RETURNING id",
        )
        .bind(username)
        .bind(password_hash)
        .bind(now_i64(now)?)
        .fetch_one(&self.pool)
        .await
        .map_err(map_conflict("owner account already exists"))?;
        Ok(principal(
            u64_from_i64(id)?,
            username.to_owned(),
            "owner",
            vec!["*".to_owned()],
            Vec::new(),
        ))
    }
    /// Verify a username/password pair. Returns `None` for invalid credentials.
    pub async fn verify_login(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<PanelPrincipal>, StoreError> {
        let row = sqlx::query(
            "SELECT id, password_hash, role, disabled, permissions, own_permissions,
                    password_changed_at
             FROM panel_users WHERE username = $1",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let disabled: bool = row.try_get("disabled")?;
        if disabled {
            return Ok(None);
        }
        let password_hash: String = row.try_get("password_hash")?;
        if !verify_password(password, &password_hash)? {
            return Ok(None);
        }
        let id: i64 = row.try_get("id")?;
        let role: String = row.try_get("role")?;
        let permissions: serde_json::Value = row.try_get("permissions")?;
        let permissions: Vec<String> = serde_json::from_value(permissions)
            .map_err(|_| StoreError::Corrupt("panel permissions are not a string array"))?;
        let own_permissions: serde_json::Value = row.try_get("own_permissions")?;
        let own_permissions: Vec<String> = serde_json::from_value(own_permissions)
            .map_err(|_| StoreError::Corrupt("panel own permissions are not a string array"))?;
        let mut principal = principal(
            u64_from_i64(id)?,
            username.to_owned(),
            &role,
            permissions,
            own_permissions,
        );
        let password_changed_at: Option<i64> = row.try_get("password_changed_at")?;
        principal.password_changed_at = password_changed_at.map(u64_from_i64).transpose()?;
        Ok(Some(principal))
    }
    /// Change a panel user's password after verifying the current one.
    pub async fn change_password(
        &self,
        user_id: u64,
        current_password: &str,
        new_password: &str,
        now: u64,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT password_hash FROM panel_users
             WHERE id = $1 AND NOT disabled
             FOR UPDATE",
        )
        .bind(id_i64(user_id)?)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(StoreError::Auth("account is not available".into()));
        };
        let password_hash: String = row.try_get("password_hash")?;
        if !verify_password(current_password, &password_hash)? {
            return Err(StoreError::Auth("current password is incorrect".into()));
        }
        let new_hash = hash_password(new_password)?;
        sqlx::query(
            "UPDATE panel_users
             SET password_hash = $1, password_changed_at = $2
             WHERE id = $3",
        )
        .bind(new_hash)
        .bind(now_i64(now)?)
        .bind(id_i64(user_id)?)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// When the signed-in panel account last changed its password.
    pub async fn password_changed_at(&self, user_id: u64) -> Result<Option<u64>, StoreError> {
        let row = sqlx::query("SELECT password_changed_at FROM panel_users WHERE id = $1")
            .bind(id_i64(user_id)?)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Err(StoreError::Auth("account is not available".into()));
        };
        let changed_at: Option<i64> = row.try_get("password_changed_at")?;
        changed_at.map(u64_from_i64).transpose()
    }
}
