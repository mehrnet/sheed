//! Panel administrator account and bearer-token administration.

use super::*;

#[derive(Debug, Clone)]
pub struct PanelAdminSummary {
    pub admin_id: u64,
    pub username: String,
    pub role: String,
    pub disabled: bool,
    pub permissions: Vec<String>,
    pub own_permissions: Vec<String>,
    pub created_at: u64,
    pub password_changed_at: Option<u64>,
    pub mfa_enabled: bool,
}

impl PgStore {
    pub async fn list_panel_admins(&self) -> Result<Vec<PanelAdminSummary>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, username, role, disabled, permissions, own_permissions, created_at, password_changed_at, totp_enabled
             FROM panel_users ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(panel_admin_from_row).collect()
    }

    pub async fn panel_admin(
        &self,
        admin_id: u64,
    ) -> Result<Option<PanelAdminSummary>, StoreError> {
        let row = sqlx::query(
            "SELECT id, username, role, disabled, permissions, own_permissions, created_at, password_changed_at, totp_enabled
             FROM panel_users WHERE id = $1",
        )
        .bind(id_i64(admin_id)?)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(panel_admin_from_row).transpose()
    }

    pub async fn panel_admin_by_username(
        &self,
        username: &str,
    ) -> Result<Option<PanelAdminSummary>, StoreError> {
        let row = sqlx::query(
            "SELECT id, username, role, disabled, permissions, own_permissions, created_at, password_changed_at, totp_enabled
             FROM panel_users WHERE username = $1",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(panel_admin_from_row).transpose()
    }

    pub async fn create_panel_admin(
        &self,
        username: &str,
        password: &str,
        permissions: &[String],
        own_permissions: &[String],
        now: u64,
    ) -> Result<PanelAdminSummary, StoreError> {
        let password_hash = hash_password(password)?;
        let permissions = serde_json::to_value(permissions)
            .map_err(|_| StoreError::Corrupt("panel permissions are not JSON"))?;
        let own_permissions = serde_json::to_value(own_permissions)
            .map_err(|_| StoreError::Corrupt("panel own permissions are not JSON"))?;
        let row = sqlx::query(
            "INSERT INTO panel_users
                 (username, password_hash, role, permissions, own_permissions,
                  created_at, password_changed_at)
             VALUES ($1, $2, 'admin', $3, $4, $5, $5)
             RETURNING id, username, role, disabled, permissions, own_permissions,
                       created_at, password_changed_at, totp_enabled",
        )
        .bind(username)
        .bind(password_hash)
        .bind(permissions)
        .bind(own_permissions)
        .bind(now_i64(now)?)
        .fetch_one(&self.pool)
        .await
        .map_err(map_conflict("username already exists"))?;
        panel_admin_from_row(&row)
    }

    pub async fn update_panel_admin(
        &self,
        admin_id: u64,
        permissions: Option<&[String]>,
        own_permissions: Option<&[String]>,
        disabled: Option<bool>,
    ) -> Result<Option<PanelAdminSummary>, StoreError> {
        let permissions = permissions
            .map(serde_json::to_value)
            .transpose()
            .map_err(|_| StoreError::Corrupt("panel permissions are not JSON"))?;
        let own_permissions = own_permissions
            .map(serde_json::to_value)
            .transpose()
            .map_err(|_| StoreError::Corrupt("panel own permissions are not JSON"))?;
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "UPDATE panel_users
             SET permissions = COALESCE($2, permissions),
                 own_permissions = COALESCE($3, own_permissions),
                 disabled = COALESCE($4, disabled)
             WHERE id = $1 AND role <> 'owner'
             RETURNING id, username, role, disabled, permissions, own_permissions,
                       created_at, password_changed_at, totp_enabled",
        )
        .bind(id_i64(admin_id)?)
        .bind(permissions)
        .bind(own_permissions)
        .bind(disabled)
        .fetch_optional(&mut *tx)
        .await?;
        if disabled == Some(true) {
            sqlx::query(
                "UPDATE api_tokens SET revoked = TRUE WHERE user_id = $1 AND revoked = FALSE",
            )
            .bind(id_i64(admin_id)?)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        row.as_ref().map(panel_admin_from_row).transpose()
    }

    /// Reset a non-owner password and revoke every existing bearer token for
    /// that admin. Returns false when the account is missing or is the owner.
    pub async fn reset_panel_admin_password(
        &self,
        admin_id: u64,
        password: &str,
        now: u64,
    ) -> Result<bool, StoreError> {
        let password_hash = hash_password(password)?;
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "UPDATE panel_users
             SET password_hash = $2, password_changed_at = $3
             WHERE id = $1 AND role <> 'owner'
             RETURNING id",
        )
        .bind(id_i64(admin_id)?)
        .bind(password_hash)
        .bind(now_i64(now)?)
        .fetch_optional(&mut *tx)
        .await?;
        if row.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }
        sqlx::query("UPDATE api_tokens SET revoked = TRUE WHERE user_id = $1 AND revoked = FALSE")
            .bind(id_i64(admin_id)?)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Delete a non-owner panel admin and explicitly remove its tokens in one
    /// transaction. Foreign-key cascades also cover tokens, but the explicit
    /// cleanup keeps the credential invalidation in the same committed unit.
    pub async fn delete_panel_admin(&self, admin_id: u64) -> Result<bool, StoreError> {
        let admin_id = id_i64(admin_id)?;
        let mut tx = self.pool.begin().await?;
        let target: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM panel_users WHERE id = $1 AND role <> 'owner' FOR UPDATE",
        )
        .bind(admin_id)
        .fetch_optional(&mut *tx)
        .await?;
        if target.is_none() {
            tx.commit().await?;
            return Ok(false);
        }
        sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
            .bind(admin_id)
            .execute(&mut *tx)
            .await?;
        let result = sqlx::query("DELETE FROM panel_users WHERE id = $1 AND role <> 'owner'")
            .bind(admin_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }
}

fn panel_admin_from_row(row: &PgRow) -> Result<PanelAdminSummary, StoreError> {
    let id: i64 = row.try_get("id")?;
    let created_at: i64 = row.try_get("created_at")?;
    let password_changed_at: Option<i64> = row.try_get("password_changed_at")?;
    let permissions: serde_json::Value = row.try_get("permissions")?;
    let permissions: Vec<String> = serde_json::from_value(permissions)
        .map_err(|_| StoreError::Corrupt("panel permissions are not a string array"))?;
    let own_permissions: serde_json::Value = row.try_get("own_permissions")?;
    let own_permissions: Vec<String> = serde_json::from_value(own_permissions)
        .map_err(|_| StoreError::Corrupt("panel own permissions are not a string array"))?;
    Ok(PanelAdminSummary {
        admin_id: u64_from_i64(id)?,
        username: row.try_get("username")?,
        role: row.try_get("role")?,
        disabled: row.try_get("disabled")?,
        permissions,
        own_permissions,
        created_at: u64_from_i64(created_at)?,
        password_changed_at: password_changed_at.map(u64_from_i64).transpose()?,
        mfa_enabled: row.try_get("totp_enabled")?,
    })
}
