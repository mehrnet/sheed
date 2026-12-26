//! Shared, Postgres-backed voucher attempt rate limiting.
//!
//! Keys are hashed before storage so actor IPs and admin identifiers are not
//! retained verbatim. Blue/green panel processes observe the same attempt
//! counters and blocks, unlike the in-process authentication limiter.

use super::*;

fn hashed_limit_keys(keys: &[String]) -> Vec<Vec<u8>> {
    let mut hashes: Vec<Vec<u8>> = keys
        .iter()
        .map(|key| sha256(key.as_bytes()).to_vec())
        .collect();
    hashes.sort();
    hashes.dedup();
    hashes
}

async fn lock_voucher_limit_keys_tx(
    tx: &mut Transaction<'_, Postgres>,
    hashes: &[Vec<u8>],
) -> Result<(), StoreError> {
    for hash in hashes {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("sheed_voucher_limit:{}", hex::encode(hash)))
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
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

    /// Atomically admit one voucher attempt across all supplied keys.
    ///
    /// Rows are locked in hashed-key order, so concurrent panels and requests
    /// cannot all pass a pre-check and then race to record failures. Returns
    /// the longest remaining block in seconds when any key is blocked; an
    /// admitted attempt consumes one window slot until it succeeds and clears
    /// the counters or exhausts the configured threshold.
    pub async fn reserve_voucher_attempt(
        &self,
        keys: &[String],
        window_secs: u64,
        max_attempts: u32,
        block_secs: u64,
        now: u64,
    ) -> Result<Option<u64>, StoreError> {
        if keys.is_empty() {
            return Ok(None);
        }
        let hashes = hashed_limit_keys(keys);
        let now_i = now_i64(now)?;
        let window_i = i64::try_from(window_secs.max(1)).unwrap_or(i64::MAX);
        let block_i = i64::try_from(block_secs.max(1)).unwrap_or(i64::MAX);
        let max_attempts = i32::try_from(max_attempts.max(1)).unwrap_or(i32::MAX);
        let mut tx = self.pool.begin().await?;
        // Serialize admission per key even before the first row exists:
        // row-level SELECT FOR UPDATE cannot lock an absent row.
        lock_voucher_limit_keys_tx(&mut tx, &hashes).await?;
        for hash in &hashes {
            sqlx::query(
                "INSERT INTO voucher_rate_limits
                    (scope, key_hash, window_started_at, failures, blocked_until, updated_at)
                 VALUES ('voucher', $1, $2, 0, 0, $2)
                 ON CONFLICT (scope, key_hash) DO NOTHING",
            )
            .bind(hash)
            .bind(now_i)
            .execute(&mut *tx)
            .await?;
        }
        let rows = sqlx::query(
            "SELECT key_hash, window_started_at, failures, blocked_until
             FROM voucher_rate_limits
             WHERE scope = 'voucher' AND key_hash = ANY($1)
             ORDER BY key_hash
             FOR UPDATE",
        )
        .bind(&hashes)
        .fetch_all(&mut *tx)
        .await?;
        let mut states = Vec::with_capacity(rows.len());
        let mut wait = 0u64;
        for row in rows {
            let key_hash: Vec<u8> = row.try_get("key_hash")?;
            let mut window_started_at: i64 = row.try_get("window_started_at")?;
            let mut failures: i32 = row.try_get("failures")?;
            let mut blocked_until: i64 = row.try_get("blocked_until")?;
            if blocked_until > now_i {
                if let Ok(seconds) = u64::try_from(blocked_until.saturating_sub(now_i)) {
                    wait = wait.max(seconds);
                }
                states.push((key_hash, window_started_at, failures, blocked_until, true));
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
            if failures >= max_attempts {
                blocked_until = now_i.saturating_add(block_i);
                failures = 0;
                if let Ok(seconds) = u64::try_from(blocked_until.saturating_sub(now_i)) {
                    wait = wait.max(seconds);
                }
                states.push((key_hash, window_started_at, failures, blocked_until, true));
                continue;
            }
            states.push((key_hash, window_started_at, failures, blocked_until, false));
        }
        if wait > 0 {
            for (hash, window_started_at, failures, blocked_until, _) in &states {
                sqlx::query(
                    "UPDATE voucher_rate_limits
                     SET window_started_at = $2, failures = $3, blocked_until = $4,
                         updated_at = $5
                     WHERE scope = 'voucher' AND key_hash = $1",
                )
                .bind(hash)
                .bind(*window_started_at)
                .bind(*failures)
                .bind(*blocked_until)
                .bind(now_i)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
            return Ok(Some(wait.max(1)));
        }
        for (hash, window_started_at, mut failures, mut blocked_until, _) in states {
            failures = failures.saturating_add(1);
            if failures >= max_attempts {
                blocked_until = now_i.saturating_add(block_i);
                failures = 0;
            }
            sqlx::query(
                "UPDATE voucher_rate_limits
                 SET window_started_at = $2, failures = $3, blocked_until = $4,
                     updated_at = $5
                 WHERE scope = 'voucher' AND key_hash = $1",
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
        Ok(None)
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
        // Stale-row cleanup runs in its own short transaction so it cannot
        // interleave its arbitrary row locks with per-key advisory ordering.
        let mut cleanup = self.pool.begin().await?;
        sqlx::query(
            "DELETE FROM voucher_rate_limits
             WHERE scope = 'voucher' AND updated_at < $1",
        )
        .bind(stale_before)
        .execute(&mut *cleanup)
        .await?;
        cleanup.commit().await?;
        let mut tx = self.pool.begin().await?;
        lock_voucher_limit_keys_tx(&mut tx, &hashes).await?;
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
        let mut tx = self.pool.begin().await?;
        lock_voucher_limit_keys_tx(&mut tx, &hashes).await?;
        sqlx::query(
            "DELETE FROM voucher_rate_limits
             WHERE scope = 'voucher' AND key_hash = ANY($1)",
        )
        .bind(&hashes)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
