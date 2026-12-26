//! Hash-chained journal insertion.

use super::*;

pub(crate) async fn insert_entry(
    tx: &mut Transaction<'_, Postgres>,
    entry: &JournalAppend,
) -> Result<JournalEntry, StoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('sheed_journal_chain')::bigint)")
        .execute(&mut **tx)
        .await?;
    let prev = latest_hash(tx).await?;
    insert_entry_with_prev(tx, entry, prev.as_deref()).await
}

pub(crate) async fn insert_batch(
    tx: &mut Transaction<'_, Postgres>,
    entries: &[JournalAppend],
) -> Result<(), StoreError> {
    if entries.is_empty() {
        return Ok(());
    }
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('sheed_journal_chain')::bigint)")
        .execute(&mut **tx)
        .await?;
    let mut prev = latest_hash(tx).await?;
    for entry in entries {
        let inserted = insert_entry_with_prev(tx, entry, prev.as_deref()).await?;
        prev = inserted.entry_hash;
    }
    Ok(())
}

async fn latest_hash(tx: &mut Transaction<'_, Postgres>) -> Result<Option<String>, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT entry_hash FROM journal WHERE entry_hash IS NOT NULL ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(&mut **tx)
    .await?
    .flatten())
}

async fn insert_entry_with_prev(
    tx: &mut Transaction<'_, Postgres>,
    entry: &JournalAppend,
    prev: Option<&str>,
) -> Result<JournalEntry, StoreError> {
    let entry_hash = super::journal_hash(prev, entry, 2);
    let row = sqlx::query(
        "INSERT INTO journal (
             source, source_id, level, message, context, actor, request_id,
             actor_ip, user_agent, auth_method, client_type, client_version,
             status, duration_ms, error_code, prev_hash, entry_hash,
             hash_version, created_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
         RETURNING id, source, source_id, level, message, context, actor,
                   request_id, actor_ip, user_agent, auth_method, client_type,
                   client_version, status, duration_ms, error_code, prev_hash,
                   entry_hash, hash_version, created_at",
    )
    .bind(&entry.source)
    .bind(&entry.source_id)
    .bind(&entry.level)
    .bind(&entry.message)
    .bind(&entry.context)
    .bind(&entry.actor)
    .bind(&entry.request_id)
    .bind(&entry.actor_ip)
    .bind(&entry.user_agent)
    .bind(&entry.auth_method)
    .bind(&entry.client_type)
    .bind(&entry.client_version)
    .bind(&entry.status)
    .bind(
        entry
            .duration_ms
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StoreError::Corrupt("duration overflow"))?,
    )
    .bind(&entry.error_code)
    .bind(prev)
    .bind(&entry_hash)
    .bind(2i32)
    .bind(now_i64(entry.created_at)?)
    .fetch_one(&mut **tx)
    .await?;
    decode_journal_entry(&row)
}

const JOURNAL_COLUMNS: &str = "id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at";

#[derive(Clone, Copy)]
enum JournalTable {
    Hot,
    Archive,
}

impl JournalTable {
    fn name(self) -> &'static str {
        match self {
            Self::Hot => "journal",
            Self::Archive => "journal_archive",
        }
    }
}

struct JournalRowFilter<'a> {
    source: Option<&'a str>,
    level: Option<&'a str>,
    query: Option<&'a str>,
    actor: Option<&'a str>,
    request_id: Option<&'a str>,
    since: Option<u64>,
    until: Option<u64>,
}

async fn query_journal_rows(
    pool: &PgPool,
    table: JournalTable,
    filter: &JournalRowFilter<'_>,
    limit: usize,
    cursor: Option<u64>,
) -> Result<Vec<JournalEntry>, StoreError> {
    let cursor = cursor.map(id_i64).transpose()?;
    let since = filter.since.map(now_i64).transpose()?;
    let until = filter.until.map(now_i64).transpose()?;
    let sql = format!(
        "SELECT {JOURNAL_COLUMNS}
         FROM {}
         WHERE ($1::text IS NULL OR source = $1)
           AND ($2::text IS NULL OR level = $2)
           AND ($3::text IS NULL OR message ILIKE '%' || $3 || '%'
                OR context::text ILIKE '%' || $3 || '%')
           AND ($4::text IS NULL OR actor = $4)
           AND ($5::text IS NULL OR request_id = $5)
           AND ($6::bigint IS NULL OR created_at >= $6)
           AND ($7::bigint IS NULL OR created_at <= $7)
           AND ($8::bigint IS NULL OR id < $8)
         ORDER BY id DESC LIMIT $9",
        table.name()
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(filter.source)
        .bind(filter.level)
        .bind(filter.query)
        .bind(filter.actor)
        .bind(filter.request_id)
        .bind(since)
        .bind(until)
        .bind(cursor)
        .bind(limit as i64)
        .fetch_all(pool)
        .await?;
    rows.iter().map(decode_journal_entry).collect()
}

#[allow(clippy::too_many_arguments)]
async fn query_filtered_journal_rows(
    pool: &PgPool,
    table: JournalTable,
    filter: &JournalFilter,
    limit: usize,
    cursor: Option<u64>,
) -> Result<Vec<JournalEntry>, StoreError> {
    let order = if filter.sort_asc { "ASC" } else { "DESC" };
    let cursor_op = if filter.sort_asc { ">" } else { "<" };
    let cursor = cursor.map(id_i64).transpose()?;
    let since = filter.since.map(now_i64).transpose()?;
    let until = filter.until.map(now_i64).transpose()?;
    let sql = format!(
        "SELECT {JOURNAL_COLUMNS}
         FROM {}
         WHERE (cardinality($1::text[]) = 0 OR source = ANY($1))
           AND (cardinality($2::text[]) = 0 OR level = ANY($2))
           AND ($3::text IS NULL OR (
                ($4::bool AND to_tsvector('simple'::regconfig,
                    message || ' ' || coalesce(context::text, ''))
                    @@ plainto_tsquery('simple'::regconfig, $3))
                OR (NOT $4 AND (message ILIKE '%' || $3 || '%'
                    OR context::text ILIKE '%' || $3 || '%'))
           ))
           AND ($5::text IS NULL OR actor = $5)
           AND ($6::text IS NULL OR actor_ip = $6)
           AND ($7::text IS NULL OR source_id = $7)
           AND ($8::text IS NULL OR request_id = $8)
           AND ($9::jsonb IS NULL OR context @> $9)
           AND ($10::bigint IS NULL OR created_at >= $10)
           AND ($11::bigint IS NULL OR created_at <= $11)
           AND ($12::bigint IS NULL OR id {cursor_op} $12)
         ORDER BY id {order} LIMIT $13",
        table.name()
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&filter.sources)
        .bind(&filter.levels)
        .bind(&filter.query)
        .bind(filter.full_text)
        .bind(&filter.actor)
        .bind(&filter.actor_ip)
        .bind(&filter.source_id)
        .bind(&filter.request_id)
        .bind(&filter.context)
        .bind(since)
        .bind(until)
        .bind(cursor)
        .bind(limit as i64)
        .fetch_all(pool)
        .await?;
    rows.iter().map(decode_journal_entry).collect()
}

impl PgStore {
    pub async fn append_journal(&self, entry: JournalAppend) -> Result<JournalEntry, StoreError> {
        let mut tx = self.pool.begin().await?;
        let entry = journal::insert_entry(&mut tx, &entry).await?;
        tx.commit().await?;
        Ok(entry)
    }
    /// Append a batch under one journal-chain lock and one transaction.
    pub async fn append_journal_batch(
        &self,
        entries: &[JournalAppend],
    ) -> Result<usize, StoreError> {
        if entries.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        journal::insert_batch(&mut tx, entries).await?;
        tx.commit().await?;
        Ok(entries.len())
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn list_journal(
        &self,
        source: Option<&str>,
        level: Option<&str>,
        query: Option<&str>,
        actor: Option<&str>,
        request_id: Option<&str>,
        since: Option<u64>,
        until: Option<u64>,
        limit: usize,
        cursor: Option<u64>,
    ) -> Result<(Vec<JournalEntry>, Option<u64>), StoreError> {
        self.list_journal_table(
            JournalTable::Hot,
            source,
            level,
            query,
            actor,
            request_id,
            since,
            until,
            limit,
            cursor,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn list_journal_table(
        &self,
        table: JournalTable,
        source: Option<&str>,
        level: Option<&str>,
        query: Option<&str>,
        actor: Option<&str>,
        request_id: Option<&str>,
        since: Option<u64>,
        until: Option<u64>,
        limit: usize,
        cursor: Option<u64>,
    ) -> Result<(Vec<JournalEntry>, Option<u64>), StoreError> {
        let limit = limit.clamp(1, 500);
        let filter = JournalRowFilter {
            source,
            level,
            query,
            actor,
            request_id,
            since,
            until,
        };
        let mut entries = query_journal_rows(&self.pool, table, &filter, limit + 1, cursor).await?;
        let next_cursor = if entries.len() > limit {
            entries.truncate(limit);
            entries.last().map(|entry| entry.id)
        } else {
            None
        };
        Ok((entries, next_cursor))
    }
    pub async fn journal_counts(
        &self,
    ) -> Result<(std::collections::BTreeMap<String, u64>, u64), StoreError> {
        if let Ok(cache) = self.counts_cache.lock()
            && let Some((at, counts, errors)) = cache.as_ref()
            && at.elapsed() < std::time::Duration::from_secs(15)
        {
            return Ok((counts.clone(), *errors));
        }
        let rows = sqlx::query("SELECT source, COUNT(*) AS count FROM journal GROUP BY source")
            .fetch_all(&self.pool)
            .await?;
        let mut counts = std::collections::BTreeMap::new();
        for source in [
            "job", "action", "schedule", "backup", "system", "security", "node", "alert",
        ] {
            counts.insert(source.to_owned(), 0);
        }
        for row in rows {
            let source: String = row.try_get("source")?;
            let count: i64 = row.try_get("count")?;
            counts.insert(
                source,
                u64::try_from(count).map_err(|_| StoreError::Corrupt("negative journal count"))?,
            );
        }
        let errors: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM journal WHERE level = 'error'")
            .fetch_one(&self.pool)
            .await?;
        let errors =
            u64::try_from(errors).map_err(|_| StoreError::Corrupt("negative journal count"))?;
        if let Ok(mut cache) = self.counts_cache.lock() {
            *cache = Some((std::time::Instant::now(), counts.clone(), errors));
        }
        Ok((counts, errors))
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn export_journal(
        &self,
        source: Option<&str>,
        level: Option<&str>,
        query: Option<&str>,
        actor: Option<&str>,
        request_id: Option<&str>,
        since: Option<u64>,
        until: Option<u64>,
        limit: usize,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        self.export_journal_table(
            JournalTable::Hot,
            source,
            level,
            query,
            actor,
            request_id,
            since,
            until,
            limit,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn list_journal_archive(
        &self,
        source: Option<&str>,
        level: Option<&str>,
        query: Option<&str>,
        actor: Option<&str>,
        request_id: Option<&str>,
        since: Option<u64>,
        until: Option<u64>,
        limit: usize,
        cursor: Option<u64>,
    ) -> Result<(Vec<JournalEntry>, Option<u64>), StoreError> {
        self.list_journal_table(
            JournalTable::Archive,
            source,
            level,
            query,
            actor,
            request_id,
            since,
            until,
            limit,
            cursor,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn export_journal_archive(
        &self,
        source: Option<&str>,
        level: Option<&str>,
        query: Option<&str>,
        actor: Option<&str>,
        request_id: Option<&str>,
        since: Option<u64>,
        until: Option<u64>,
        limit: usize,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        self.export_journal_table(
            JournalTable::Archive,
            source,
            level,
            query,
            actor,
            request_id,
            since,
            until,
            limit,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn export_journal_table(
        &self,
        table: JournalTable,
        source: Option<&str>,
        level: Option<&str>,
        query: Option<&str>,
        actor: Option<&str>,
        request_id: Option<&str>,
        since: Option<u64>,
        until: Option<u64>,
        limit: usize,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        let limit = limit.clamp(1, 10_000);
        let filter = JournalRowFilter {
            source,
            level,
            query,
            actor,
            request_id,
            since,
            until,
        };
        query_journal_rows(&self.pool, table, &filter, limit, None).await
    }
    pub async fn latest_journal_id(&self) -> Result<u64, StoreError> {
        let id: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM journal")
            .fetch_one(&self.pool)
            .await?;
        u64_from_i64(id)
    }
    pub async fn journal_by_ids(
        &self,
        ids: &[u64],
        limit: usize,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        let ids = ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at
             FROM (
                 SELECT id, source, source_id, level, message, context, actor,
                        request_id, actor_ip, user_agent, auth_method, client_type,
                        client_version, status, duration_ms, error_code, prev_hash,
                        entry_hash, hash_version, created_at
                 FROM journal WHERE id = ANY($1)
                 UNION ALL
                 SELECT id, source, source_id, level, message, context, actor,
                        request_id, actor_ip, user_agent, auth_method, client_type,
                        client_version, status, duration_ms, error_code, prev_hash,
                        entry_hash, hash_version, created_at
                 FROM journal_archive WHERE id = ANY($1)
             ) AS entries
             ORDER BY id DESC LIMIT $2",
        )
        .bind(&ids)
        .bind(limit.clamp(1, 10_000) as i64)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_journal_entry).collect()
    }
    pub async fn journal_after(
        &self,
        cursor: u64,
        limit: usize,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        let limit = limit.clamp(1, 1000);
        let rows = sqlx::query(
            "SELECT id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at
             FROM (
                 SELECT id, source, source_id, level, message, context, actor,
                        request_id, actor_ip, user_agent, auth_method, client_type,
                        client_version, status, duration_ms, error_code, prev_hash,
                        entry_hash, hash_version, created_at
                 FROM journal WHERE id > $1
                 UNION ALL
                 SELECT id, source, source_id, level, message, context, actor,
                        request_id, actor_ip, user_agent, auth_method, client_type,
                        client_version, status, duration_ms, error_code, prev_hash,
                        entry_hash, hash_version, created_at
                 FROM journal_archive WHERE id > $1
             ) AS entries
             ORDER BY id LIMIT $2",
        )
        .bind(id_i64(cursor)?)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_journal_entry).collect()
    }
    pub async fn begin_idempotent(
        &self,
        key: &str,
        action_id: &str,
        actor: Option<&str>,
        request_id: Option<&str>,
        now: u64,
    ) -> Result<IdempotencyState, StoreError> {
        self.begin_idempotent_inner(key, action_id, actor, request_id, now, true)
            .await
    }

    /// Like [`Self::begin_idempotent`], but an `in_progress` row that has
    /// exceeded the stale timeout is never taken over. Use this for actions
    /// whose mutation and idempotency completion are not committed in the same
    /// database transaction: a crash after commit must fail closed rather than
    /// re-running a non-idempotent action. The stale row is finalized as an
    /// `idempotency_expired` failure so clients get a stable outcome and the
    /// key no longer remains indefinitely `in_progress`.
    pub async fn begin_idempotent_no_takeover(
        &self,
        key: &str,
        action_id: &str,
        actor: Option<&str>,
        request_id: Option<&str>,
        now: u64,
    ) -> Result<IdempotencyState, StoreError> {
        self.begin_idempotent_inner(key, action_id, actor, request_id, now, false)
            .await
    }

    async fn begin_idempotent_inner(
        &self,
        key: &str,
        action_id: &str,
        actor: Option<&str>,
        request_id: Option<&str>,
        now: u64,
        allow_stale_takeover: bool,
    ) -> Result<IdempotencyState, StoreError> {
        const STALE_IN_PROGRESS_SECS: u64 = 300;
        let now_i = now_i64(now)?;
        let mut tx = self.pool.begin().await?;
        let inserted = sqlx::query(
            "INSERT INTO idempotency_keys
                 (key, action_id, actor, request_id, status, created_at, updated_at)
             VALUES ($1, $2, $3, $4, 'in_progress', $5, $5)
             ON CONFLICT (key) DO NOTHING
             RETURNING key",
        )
        .bind(key)
        .bind(action_id)
        .bind(actor)
        .bind(request_id)
        .bind(now_i)
        .fetch_optional(&mut *tx)
        .await?;
        if inserted.is_some() {
            tx.commit().await?;
            return Ok(IdempotencyState::Started);
        }
        if allow_stale_takeover {
            let stale_before =
                i64::try_from(now.saturating_sub(STALE_IN_PROGRESS_SECS)).unwrap_or(i64::MIN);
            let claimed = sqlx::query(
                "UPDATE idempotency_keys
                 SET request_id = COALESCE($4, request_id), updated_at = $5
                 WHERE key = $1 AND action_id = $2 AND actor IS NOT DISTINCT FROM $3
                   AND status = 'in_progress' AND updated_at <= $6
                 RETURNING key",
            )
            .bind(key)
            .bind(action_id)
            .bind(actor)
            .bind(request_id)
            .bind(now_i)
            .bind(stale_before)
            .fetch_optional(&mut *tx)
            .await?;
            if claimed.is_some() {
                tx.commit().await?;
                return Ok(IdempotencyState::Started);
            }
        } else {
            let stale_before =
                i64::try_from(now.saturating_sub(STALE_IN_PROGRESS_SECS)).unwrap_or(i64::MIN);
            sqlx::query(
                "UPDATE idempotency_keys
                 SET status = 'expired',
                     response_status = 409,
                     response_body = NULL,
                     error_code = 'idempotency_expired',
                     error_message = 'previous attempt did not complete; use a new idempotency key',
                     updated_at = $5
                 WHERE key = $1 AND action_id = $2 AND actor IS NOT DISTINCT FROM $3
                   AND status = 'in_progress' AND updated_at <= $4",
            )
            .bind(key)
            .bind(action_id)
            .bind(actor)
            .bind(stale_before)
            .bind(now_i)
            .execute(&mut *tx)
            .await?;
        }
        let row = sqlx::query(
            "SELECT action_id, actor, status, response_status, response_body, error_code,
                    error_message
             FROM idempotency_keys WHERE key = $1",
        )
        .bind(key)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            // Pruned between our conflict and read. Start over with one
            // fresh insert attempt.
            tx.rollback().await?;
            let inserted = sqlx::query(
                "INSERT INTO idempotency_keys
                     (key, action_id, actor, request_id, status, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, 'in_progress', $5, $5)
                 ON CONFLICT (key) DO NOTHING
                 RETURNING key",
            )
            .bind(key)
            .bind(action_id)
            .bind(actor)
            .bind(request_id)
            .bind(now_i)
            .fetch_optional(&self.pool)
            .await?;
            if inserted.is_some() {
                return Ok(IdempotencyState::Started);
            }
            let row = sqlx::query(
                "SELECT action_id, actor, status, response_status, response_body, error_code,
                        error_message
                 FROM idempotency_keys WHERE key = $1",
            )
            .bind(key)
            .fetch_one(&self.pool)
            .await?;
            return decode_idempotency_state(row, action_id, actor);
        };
        let state = decode_idempotency_state(row, action_id, actor)?;
        tx.commit().await?;
        Ok(state)
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_idempotent(
        &self,
        key: &str,
        status: &str,
        response_status: i32,
        response_body: Option<&serde_json::Value>,
        error_code: Option<&str>,
        error_message: Option<&str>,
        now: u64,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        complete_idempotent_tx(
            &mut tx,
            key,
            status,
            response_status,
            response_body,
            error_code,
            error_message,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn ensure_journal_partitions(&self, now: u64) -> Result<(), StoreError> {
        sqlx::query(
            "SELECT sheed_ensure_journal_partition(
                 extract(epoch FROM date_trunc('month', to_timestamp($1)) + (i || ' month')::interval)::bigint
             ) FROM generate_series(0, 3) AS i",
        )
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
    pub async fn journal_head(&self) -> Result<Option<(u64, Option<String>)>, StoreError> {
        let row = sqlx::query(
            "SELECT id, entry_hash FROM (
                 SELECT id, entry_hash FROM journal WHERE entry_hash IS NOT NULL
                 UNION ALL
                 SELECT id, entry_hash FROM journal_archive WHERE entry_hash IS NOT NULL
             ) AS entries ORDER BY id DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id: i64 = row.try_get("id")?;
        Ok(Some((u64_from_i64(id)?, row.try_get("entry_hash")?)))
    }
    pub async fn insert_journal_checkpoint(
        &self,
        last_id: u64,
        last_hash: Option<&str>,
        signature: &str,
        now: u64,
    ) -> Result<Checkpoint, StoreError> {
        let row = sqlx::query(
            "INSERT INTO journal_checkpoints (last_id, last_hash, signature, created_at)
             VALUES ($1, $2, $3, $4)
             RETURNING id, last_id, last_hash, signature, created_at",
        )
        .bind(id_i64(last_id)?)
        .bind(last_hash)
        .bind(signature)
        .bind(now_i64(now)?)
        .fetch_one(&self.pool)
        .await?;
        let id: i64 = row.try_get("id")?;
        let last_id: i64 = row.try_get("last_id")?;
        let created_at: i64 = row.try_get("created_at")?;
        Ok(Checkpoint {
            id: u64_from_i64(id)?,
            last_id: u64_from_i64(last_id)?,
            last_hash: row.try_get("last_hash")?,
            signature: row.try_get("signature")?,
            created_at: u64_from_i64(created_at)?,
        })
    }
    pub async fn list_journal_checkpoints(
        &self,
        limit: usize,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, last_id, last_hash, signature, created_at
             FROM journal_checkpoints ORDER BY id DESC LIMIT $1",
        )
        .bind(limit.clamp(1, 500) as i64)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: i64 = row.try_get("id")?;
                let last_id: i64 = row.try_get("last_id")?;
                let created_at: i64 = row.try_get("created_at")?;
                Ok(Checkpoint {
                    id: u64_from_i64(id)?,
                    last_id: u64_from_i64(last_id)?,
                    last_hash: row.try_get("last_hash")?,
                    signature: row.try_get("signature")?,
                    created_at: u64_from_i64(created_at)?,
                })
            })
            .collect()
    }
    pub async fn sink_cursor(&self, name: &str) -> Result<Option<u64>, StoreError> {
        let value: Option<i64> =
            sqlx::query_scalar("SELECT cursor FROM journal_sink_state WHERE name = $1")
                .bind(name)
                .fetch_optional(&self.pool)
                .await?;
        value.map(u64_from_i64).transpose()
    }
    pub async fn set_sink_cursor(&self, name: &str, cursor: u64) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO journal_sink_state (name, cursor) VALUES ($1, $2)
             ON CONFLICT (name) DO UPDATE SET cursor = EXCLUDED.cursor",
        )
        .bind(name)
        .bind(id_i64(cursor)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
    pub async fn query_journal(
        &self,
        filter: &JournalFilter,
        archive: bool,
    ) -> Result<(Vec<JournalEntry>, Option<u64>), StoreError> {
        let table = if archive {
            JournalTable::Archive
        } else {
            JournalTable::Hot
        };
        let limit = filter.limit.clamp(1, 500);
        let mut entries =
            query_filtered_journal_rows(&self.pool, table, filter, limit + 1, filter.cursor)
                .await?;
        let next_cursor = if entries.len() > limit {
            entries.truncate(limit);
            entries.last().map(|entry| entry.id)
        } else {
            None
        };
        Ok((entries, next_cursor))
    }
    pub async fn export_journal_filtered(
        &self,
        filter: &JournalFilter,
        archive: bool,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        let table = if archive {
            JournalTable::Archive
        } else {
            JournalTable::Hot
        };
        let limit = filter.limit.clamp(1, 10_000);
        query_filtered_journal_rows(&self.pool, table, filter, limit, None).await
    }
    pub async fn journal_archive_counts(
        &self,
    ) -> Result<(std::collections::BTreeMap<String, u64>, u64), StoreError> {
        let rows =
            sqlx::query("SELECT source, COUNT(*) AS count FROM journal_archive GROUP BY source")
                .fetch_all(&self.pool)
                .await?;
        let mut counts = std::collections::BTreeMap::new();
        for row in rows {
            let source: String = row.try_get("source")?;
            let count: i64 = row.try_get("count")?;
            counts.insert(
                source,
                u64::try_from(count).map_err(|_| StoreError::Corrupt("negative archive count"))?,
            );
        }
        let errors: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM journal_archive WHERE level = 'error'")
                .fetch_one(&self.pool)
                .await?;
        Ok((
            counts,
            u64::try_from(errors).map_err(|_| StoreError::Corrupt("negative archive count"))?,
        ))
    }
    pub async fn journal_entry(&self, id: u64) -> Result<Option<JournalEntry>, StoreError> {
        let id = id_i64(id)?;
        for table in ["journal", "journal_archive"] {
            let row = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT id, source, source_id, level, message, context, actor,
                        request_id, actor_ip, user_agent, auth_method, client_type,
                        client_version, status, duration_ms, error_code, prev_hash,
                        entry_hash, hash_version, created_at
                 FROM {table} WHERE id = $1"
            )))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
            if let Some(row) = row {
                return Ok(Some(decode_journal_entry(&row)?));
            }
        }
        Ok(None)
    }
    /// Move rows older than `retention_days` to `journal_archive`, then delete
    /// them from the hot table. Returns the number of archived rows.
    pub async fn prune_journal(&self, retention_days: u64, now: u64) -> Result<u64, StoreError> {
        self.prune_journal_with_limit(retention_days, 0, now).await
    }
    pub async fn prune_journal_with_limit(
        &self,
        retention_days: u64,
        max_rows: u64,
        now: u64,
    ) -> Result<u64, StoreError> {
        let cutoff = now.saturating_sub(retention_days.saturating_mul(86_400));
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('sheed_journal_chain')::bigint)")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT set_config('sheed.journal_maintenance', 'on', true)")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO journal_archive (
                 id, source, source_id, level, message, context, actor, request_id,
                 actor_ip, user_agent, auth_method, client_type, client_version,
                 status, duration_ms, error_code, prev_hash, entry_hash,
                 created_at, archived_at
             )
             SELECT id, source, source_id, level, message, context, actor, request_id,
                    actor_ip, user_agent, auth_method, client_type, client_version,
                    status, duration_ms, error_code, prev_hash, entry_hash,
                    created_at, $2
             FROM journal WHERE created_at < $1",
        )
        .bind(now_i64(cutoff)?)
        .bind(now_i64(now)?)
        .execute(&mut *tx)
        .await?;
        let deleted = sqlx::query("DELETE FROM journal WHERE created_at < $1")
            .bind(now_i64(cutoff)?)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM control_requests WHERE created_at < $1")
            .bind(now_i64(cutoff)?)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM request_contexts WHERE created_at < $1")
            .bind(now_i64(cutoff)?)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM idempotency_keys WHERE created_at < $1")
            .bind(now_i64(cutoff)?)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM notifications WHERE created_at < $1")
            .bind(now_i64(cutoff)?)
            .execute(&mut *tx)
            .await?;
        let mut archived = deleted.rows_affected();
        if max_rows > 0 {
            let cutoff_id: Option<i64> =
                sqlx::query_scalar("SELECT id FROM journal ORDER BY id DESC OFFSET $1 LIMIT 1")
                    .bind(i64::try_from(max_rows).unwrap_or(i64::MAX))
                    .fetch_optional(&mut *tx)
                    .await?;
            if let Some(cutoff_id) = cutoff_id {
                sqlx::query(
                    "INSERT INTO journal_archive (
                         id, source, source_id, level, message, context, actor, request_id,
                         actor_ip, user_agent, auth_method, client_type, client_version,
                         status, duration_ms, error_code, prev_hash, entry_hash,
                         created_at, archived_at
                     )
                     SELECT id, source, source_id, level, message, context, actor, request_id,
                            actor_ip, user_agent, auth_method, client_type, client_version,
                            status, duration_ms, error_code, prev_hash, entry_hash,
                            created_at, $2
                     FROM journal WHERE id <= $1",
                )
                .bind(cutoff_id)
                .bind(now_i64(now)?)
                .execute(&mut *tx)
                .await?;
                let removed = sqlx::query("DELETE FROM journal WHERE id <= $1")
                    .bind(cutoff_id)
                    .execute(&mut *tx)
                    .await?;
                archived += removed.rows_affected();
            }
        }
        tx.commit().await?;
        Ok(archived)
    }
    pub async fn prune_journal_source(
        &self,
        source: &str,
        retention_days: u64,
        now: u64,
    ) -> Result<u64, StoreError> {
        let cutoff = now.saturating_sub(retention_days.saturating_mul(86_400));
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('sheed_journal_chain')::bigint)")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT set_config('sheed.journal_maintenance', 'on', true)")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO journal_archive (
                 id, source, source_id, level, message, context, actor, request_id,
                 actor_ip, user_agent, auth_method, client_type, client_version,
                 status, duration_ms, error_code, prev_hash, entry_hash,
                 created_at, archived_at
             )
             SELECT id, source, source_id, level, message, context, actor, request_id,
                    actor_ip, user_agent, auth_method, client_type, client_version,
                    status, duration_ms, error_code, prev_hash, entry_hash,
                    created_at, $3
             FROM journal WHERE source = $1 AND created_at < $2",
        )
        .bind(source)
        .bind(now_i64(cutoff)?)
        .bind(now_i64(now)?)
        .execute(&mut *tx)
        .await?;
        let deleted = sqlx::query("DELETE FROM journal WHERE source = $1 AND created_at < $2")
            .bind(source)
            .bind(now_i64(cutoff)?)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(deleted.rows_affected())
    }
    /// Recompute the hash chain and return `(checked, first_broken_id)`.
    pub async fn verify_journal_chain(&self) -> Result<(u64, Option<u64>), StoreError> {
        let mut checked = 0u64;
        let mut cursor = None;
        let mut after_hash: Option<String> = None;
        loop {
            let batch = self
                .verify_journal_batch(false, cursor, after_hash.as_deref(), 1000)
                .await?;
            checked += batch.checked;
            if let Some(broken) = batch.first_broken_id {
                return Ok((checked, Some(broken)));
            }
            match batch.next_cursor {
                Some(next) => {
                    cursor = Some(next);
                    after_hash = batch.last_hash;
                }
                None => break,
            }
        }
        Ok((checked, None))
    }
    pub async fn verify_journal_batch(
        &self,
        include_archive: bool,
        cursor: Option<u64>,
        after_hash: Option<&str>,
        limit: usize,
    ) -> Result<JournalVerification, StoreError> {
        let limit = limit.clamp(1, 10_000);
        let cursor_i64 = cursor.map(id_i64).transpose()?;
        let mut entries = sqlx::query(
            "SELECT id, source, source_id, level, message, context, actor,
                    request_id, actor_ip, user_agent, auth_method, client_type,
                    client_version, status, duration_ms, error_code, prev_hash,
                    entry_hash, hash_version, created_at
             FROM journal
             WHERE entry_hash IS NOT NULL
               AND ($1::bigint IS NULL OR id > $1)
             ORDER BY id LIMIT $2",
        )
        .bind(cursor_i64)
        .bind((limit + 1) as i64)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(decode_journal_entry)
        .collect::<Result<Vec<_>, _>>()?;
        if include_archive {
            let archive = sqlx::query(
                "SELECT id, source, source_id, level, message, context, actor,
                        request_id, actor_ip, user_agent, auth_method, client_type,
                        client_version, status, duration_ms, error_code, prev_hash,
                        entry_hash, hash_version, created_at
                 FROM journal_archive
                 WHERE entry_hash IS NOT NULL
                   AND ($1::bigint IS NULL OR id > $1)
                 ORDER BY id LIMIT $2",
            )
            .bind(cursor_i64)
            .bind((limit + 1) as i64)
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(decode_journal_entry)
            .collect::<Result<Vec<_>, _>>()?;
            entries.extend(archive);
        }
        entries.sort_by_key(|entry| entry.id);
        entries.dedup_by_key(|entry| entry.id);
        let next_cursor = if entries.len() > limit {
            entries.truncate(limit);
            entries.last().map(|entry| entry.id)
        } else {
            None
        };

        let mut checked = 0u64;
        let mut previous = after_hash.map(str::to_owned);
        for (index, entry) in entries.iter().enumerate() {
            let append = JournalAppend {
                source: entry.source.clone(),
                source_id: entry.source_id.clone(),
                level: entry.level.clone(),
                message: entry.message.clone(),
                context: entry.context.clone(),
                actor: entry.actor.clone(),
                request_id: entry.request_id.clone(),
                actor_ip: entry.actor_ip.clone(),
                user_agent: entry.user_agent.clone(),
                auth_method: entry.auth_method.clone(),
                client_type: entry.client_type.clone(),
                client_version: entry.client_version.clone(),
                status: entry.status.clone(),
                duration_ms: entry.duration_ms,
                error_code: entry.error_code.clone(),
                hash_version: entry.hash_version,
                created_at: entry.created_at,
            };
            let expected = journal_hash(entry.prev_hash.as_deref(), &append, entry.hash_version);
            let alternate = journal_hash(
                entry.prev_hash.as_deref(),
                &append,
                if entry.hash_version == 1 { 2 } else { 1 },
            );
            let link_ok = index == 0 && previous.is_none()
                || entry.prev_hash.as_deref() == previous.as_deref();
            let hash_ok = entry.entry_hash.as_deref() == Some(expected.as_str())
                || entry.entry_hash.as_deref() == Some(alternate.as_str());
            if !link_ok || !hash_ok {
                return Ok(JournalVerification {
                    checked,
                    first_broken_id: Some(entry.id),
                    next_cursor: None,
                    last_hash: previous,
                });
            }
            previous = entry.entry_hash.clone();
            checked += 1;
        }
        Ok(JournalVerification {
            checked,
            first_broken_id: None,
            next_cursor,
            last_hash: previous,
        })
    }
    pub async fn journal_failures_since(
        &self,
        source: &str,
        since: u64,
    ) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM journal
             WHERE source = $1 AND (status = 'failure' OR level = 'error') AND created_at >= $2",
        )
        .bind(source)
        .bind(now_i64(since)?)
        .fetch_one(&self.pool)
        .await?;
        u64::try_from(count).map_err(|_| StoreError::Corrupt("negative journal count"))
    }
    /// Count journal messages from one source containing a literal needle.
    pub async fn journal_message_count_since(
        &self,
        source: &str,
        needle: &str,
        since: u64,
    ) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM journal
             WHERE source = $1
               AND message ILIKE '%' || $2 || '%'
               AND created_at >= $3",
        )
        .bind(source)
        .bind(needle)
        .bind(now_i64(since)?)
        .fetch_one(&self.pool)
        .await?;
        u64::try_from(count).map_err(|_| StoreError::Corrupt("negative journal count"))
    }
}

fn decode_idempotency_state(
    row: sqlx::postgres::PgRow,
    action_id: &str,
    actor: Option<&str>,
) -> Result<IdempotencyState, StoreError> {
    let existing_action: String = row.try_get("action_id")?;
    let existing_actor: Option<String> = row.try_get("actor")?;
    if existing_action != action_id || existing_actor.as_deref() != actor {
        return Ok(IdempotencyState::Conflict {
            action_id: existing_action,
        });
    }
    let status: String = row.try_get("status")?;
    if status == "in_progress" {
        return Ok(IdempotencyState::InProgress);
    }
    Ok(IdempotencyState::Completed {
        action_id: existing_action,
        response_status: row.try_get("response_status")?,
        response_body: row.try_get("response_body")?,
        error_code: row.try_get("error_code")?,
        error_message: row.try_get("error_message")?,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn complete_idempotent_tx(
    tx: &mut Transaction<'_, Postgres>,
    key: &str,
    status: &str,
    response_status: i32,
    response_body: Option<&serde_json::Value>,
    error_code: Option<&str>,
    error_message: Option<&str>,
    now: u64,
) -> Result<(), StoreError> {
    let updated = sqlx::query(
        "UPDATE idempotency_keys
         SET status = $2, response_status = $3, response_body = $4,
             error_code = $5, error_message = $6, updated_at = $7
         WHERE key = $1 AND status = 'in_progress'
         RETURNING key",
    )
    .bind(key)
    .bind(status)
    .bind(response_status)
    .bind(response_body)
    .bind(error_code)
    .bind(error_message)
    .bind(now_i64(now)?)
    .fetch_optional(&mut **tx)
    .await?;
    if updated.is_some() {
        return Ok(());
    }
    let existing: Option<String> =
        sqlx::query_scalar("SELECT status FROM idempotency_keys WHERE key = $1")
            .bind(key)
            .fetch_optional(&mut **tx)
            .await?;
    match existing.as_deref() {
        Some(current) if current == status => Ok(()),
        Some(_) => Err(StoreError::Conflict(
            "idempotency key was completed by another request",
        )),
        None => Err(StoreError::Conflict("idempotency key disappeared")),
    }
}
