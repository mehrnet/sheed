//! TOTP enrollment state for panel accounts.

use super::*;

#[derive(Debug, Clone)]
pub struct TotpState {
    pub secret: Option<String>,
    pub enabled: bool,
    pub last_step: Option<u64>,
}

impl PgStore {
    pub async fn totp_state(&self, user_id: u64) -> Result<Option<TotpState>, StoreError> {
        let row = sqlx::query(
            "SELECT totp_secret, totp_enabled, totp_last_step
             FROM panel_users WHERE id = $1 AND NOT disabled",
        )
        .bind(id_i64(user_id)?)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let last_step: Option<i64> = row.try_get("totp_last_step")?;
        Ok(Some(TotpState {
            secret: row.try_get("totp_secret")?,
            enabled: row.try_get("totp_enabled")?,
            last_step: last_step.map(u64_from_i64).transpose()?,
        }))
    }

    /// Store a new secret without enabling it. Enabling requires a valid code.
    pub async fn set_totp_secret(&self, user_id: u64, secret: &str) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE panel_users
             SET totp_secret = $1, totp_enabled = FALSE, totp_last_step = NULL
             WHERE id = $2 AND NOT disabled",
        )
        .bind(secret)
        .bind(id_i64(user_id)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn enable_totp(&self, user_id: u64) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE panel_users SET totp_enabled = TRUE
             WHERE id = $1 AND totp_secret IS NOT NULL AND NOT disabled",
        )
        .bind(id_i64(user_id)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn disable_totp(&self, user_id: u64) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE panel_users
             SET totp_secret = NULL, totp_enabled = FALSE, totp_last_step = NULL
             WHERE id = $1",
        )
        .bind(id_i64(user_id)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Accept a TOTP step once. Returns false for a replayed or older step.
    pub async fn accept_totp_step(&self, user_id: u64, step: u64) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE panel_users SET totp_last_step = $2
             WHERE id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
        )
        .bind(id_i64(user_id)?)
        .bind(now_i64(step)?)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }
}
