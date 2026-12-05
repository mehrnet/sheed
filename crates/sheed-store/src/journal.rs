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
