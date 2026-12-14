//! Alerts store methods.

use super::*;

impl PgStore {
    pub async fn claim_alert(
        &self,
        rule: &str,
        now: u64,
        reminder_secs: u64,
    ) -> Result<bool, StoreError> {
        let reminder = i64::try_from(reminder_secs)
            .map_err(|_| StoreError::Corrupt("alert reminder overflow"))?;
        let row = sqlx::query(
            "INSERT INTO alert_state (rule, last_fired_at, status)
             VALUES ($1, $2, 'firing')
             ON CONFLICT (rule) DO UPDATE SET
                last_fired_at = EXCLUDED.last_fired_at,
                status = 'firing',
                acknowledged_at = NULL,
                acknowledged_by = NULL
             WHERE alert_state.status = 'resolved'
                OR (alert_state.status = 'firing'
                    AND alert_state.last_fired_at <= $2 - $3)
             RETURNING rule",
        )
        .bind(rule)
        .bind(now_i64(now)?)
        .bind(reminder)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }
    /// Mark a firing alert as resolved after its condition clears.
    pub async fn resolve_alert(&self, rule: &str, _now: u64) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE alert_state SET status = 'resolved'
             WHERE rule = $1 AND status <> 'resolved'",
        )
        .bind(rule)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }
    pub async fn acknowledge_alert(
        &self,
        rule: &str,
        actor: &str,
        now: u64,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE alert_state
             SET status = 'acknowledged', acknowledged_at = $2, acknowledged_by = $3
             WHERE rule = $1",
        )
        .bind(rule)
        .bind(now_i64(now)?)
        .bind(actor)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }
    pub async fn list_alert_states(&self) -> Result<Vec<AlertState>, StoreError> {
        let rows = sqlx::query(
            "SELECT rule, last_fired_at, status, acknowledged_at, acknowledged_by
             FROM alert_state ORDER BY last_fired_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let last_fired_at: i64 = row.try_get("last_fired_at")?;
                let acknowledged_at: Option<i64> = row.try_get("acknowledged_at")?;
                Ok(AlertState {
                    rule: row.try_get("rule")?,
                    last_fired_at: u64_from_i64(last_fired_at)?,
                    status: row.try_get("status")?,
                    acknowledged_at: acknowledged_at.map(u64_from_i64).transpose()?,
                    acknowledged_by: row.try_get("acknowledged_by")?,
                })
            })
            .collect()
    }
}
