//! Shared, Postgres-backed voucher attempt rate limiting.
//!
//! Keys are hashed before storage so actor IPs and admin identifiers are not
//! retained verbatim. Blue/green panel processes observe the same attempt
//! counters and blocks, unlike the in-process authentication limiter.

use super::*;

fn hashed_limit_keys(keys: &[String]) -> Vec<Vec<u8>> {
    keys.iter()
        .map(|key| sha256(key.as_bytes()).to_vec())
        .collect()
}

impl PgStore {
    /// Longest remaining block in seconds across the supplied keys.
    pub async fn voucher_rate_limit_wait(
        &self,
        keys: &[String],
        now: u64,
    ) -> Result<Option<u64>, StoreError> {
        if keys.is_empty() {
            return Ok(None);
        }
        let hashes = hashed_limit_keys(keys);
        let now_i = now_i64(now)?;
        let blocked_until: Option<i64> = sqlx::query_scalar(
            "SELECT MAX(blocked_until)
             FROM voucher_rate_limits
             WHERE scope = 'voucher'
               AND key_hash = ANY($1)
               AND blocked_until > $2",
        )
        .bind(&hashes)
        .bind(now_i)
        .fetch_one(&self.pool)
        .await?;
        Ok(blocked_until.filter(|until| *until > now_i).map(|until| {
            u64::try_from(until.saturating_sub(now_i))
                .unwrap_or(u64::MAX)
                .max(1)
        }))
    }

    /// Record one failed voucher attempt for each key. Keys that reach the
    /// configured failure count are blocked for `block_secs` and their window
    /// counter starts fresh once the block expires.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_voucher_failures(
        &self,
        keys: &[String],
        window_secs: u64,
        max_attempts: u32,
        block_secs: u64,
        now: u64,
    ) -> Result<(), StoreError> {
        if keys.is_empty() {
            return Ok(());
        }
        let hashes = hashed_limit_keys(keys);
        let now_i = now_i64(now)?;
        let window_i = i64::try_from(window_secs.max(1)).unwrap_or(i64::MAX);
        let block_i = i64::try_from(block_secs.max(1)).unwrap_or(i64::MAX);
        let max_attempts = i32::try_from(max_attempts.max(1)).unwrap_or(i32::MAX);
        let stale_before = now_i.saturating_sub(window_i.saturating_add(block_i).max(86_400));
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "DELETE FROM voucher_rate_limits
             WHERE scope = 'voucher' AND updated_at < $1",
        )
        .bind(stale_before)
        .execute(&mut *tx)
        .await?;
        for hash in hashes {
            let row = sqlx::query(
                "SELECT window_started_at, failures, blocked_until
                 FROM voucher_rate_limits
                 WHERE scope = 'voucher' AND key_hash = $1
                 FOR UPDATE",
            )
            .bind(&hash)
            .fetch_optional(&mut *tx)
            .await?;
            let (mut window_started_at, mut failures, mut blocked_until): (i64, i32, i64) =
                match row {
                    Some(row) => (
                        row.try_get::<i64, _>("window_started_at")?,
                        row.try_get::<i32, _>("failures")?,
                        row.try_get::<i64, _>("blocked_until")?,
                    ),
                    None => (now_i, 0, 0),
                };
            if blocked_until > now_i {
                continue;
            }
            if blocked_until != 0 {
                blocked_until = 0;
                failures = 0;
                window_started_at = now_i;
            } else if now_i.saturating_sub(window_started_at) >= window_i {
                window_started_at = now_i;
                failures = 0;
            }
            failures = failures.saturating_add(1);
            if failures >= max_attempts {
                blocked_until = now_i.saturating_add(block_i);
                failures = 0;
            }
            sqlx::query(
                "INSERT INTO voucher_rate_limits
                    (scope, key_hash, window_started_at, failures, blocked_until, updated_at)
                 VALUES ('voucher', $1, $2, $3, $4, $5)
                 ON CONFLICT (scope, key_hash) DO UPDATE SET
                    window_started_at = EXCLUDED.window_started_at,
                    failures = EXCLUDED.failures,
                    blocked_until = EXCLUDED.blocked_until,
                    updated_at = EXCLUDED.updated_at",
            )
            .bind(&hash)
            .bind(window_started_at)
            .bind(failures)
            .bind(blocked_until)
            .bind(now_i)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Clear attempt history and blocks after a successful attempt.
    pub async fn clear_voucher_failures(&self, keys: &[String]) -> Result<(), StoreError> {
        if keys.is_empty() {
            return Ok(());
        }
        let hashes = hashed_limit_keys(keys);
        sqlx::query(
            "DELETE FROM voucher_rate_limits
             WHERE scope = 'voucher' AND key_hash = ANY($1)",
        )
        .bind(&hashes)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
