//! Notifications store methods.

use super::*;

impl PgStore {
    pub async fn panel_admin_ids(&self) -> Result<Vec<u64>, StoreError> {
        let rows: Vec<i64> =
            sqlx::query_scalar("SELECT id FROM panel_users WHERE disabled = FALSE ORDER BY id")
                .fetch_all(&self.pool)
                .await?;
        rows.into_iter().map(u64_from_i64).collect()
    }
    /// Create a notification for an explicit recipient set. Used by store
    /// tests and internal callers; panel paths use [`Self::create_notification_scoped`]
    /// so the enabled-admin recipient snapshot is read in the same transaction.
    pub async fn create_notification(
        &self,
        input: &NotificationInput,
        user_ids: &[u64],
        subscription_ids: &[u64],
    ) -> Result<Notification, StoreError> {
        let mut tx = self.pool.begin().await?;
        let notification =
            insert_notification_tx(&mut tx, input, user_ids, subscription_ids).await?;
        tx.commit().await?;
        Ok(notification)
    }

    /// Create a notification and resolve the panel-admin recipients from the
    /// same transaction that inserts the notification and its webhook outbox.
    pub async fn create_notification_scoped(
        &self,
        input: &NotificationInput,
    ) -> Result<Notification, StoreError> {
        let mut tx = self.pool.begin().await?;
        let user_rows: Vec<i64> =
            sqlx::query_scalar("SELECT id FROM panel_users WHERE disabled = FALSE ORDER BY id")
                .fetch_all(&mut *tx)
                .await?;
        let user_ids = user_rows
            .into_iter()
            .map(u64_from_i64)
            .collect::<Result<Vec<_>, _>>()?;
        let subscription_ids: Vec<u64> = input.subscription_id.into_iter().collect();
        let notification =
            insert_notification_tx(&mut tx, input, &user_ids, &subscription_ids).await?;
        tx.commit().await?;
        Ok(notification)
    }

    pub async fn list_notifications(
        &self,
        user_id: u64,
        filter: &NotificationFilter,
    ) -> Result<(Vec<Notification>, Option<NotificationCursor>, u64), StoreError> {
        let limit = filter.limit.clamp(1, 200);
        let cursor_unread = filter.cursor.map(|cursor| cursor.unread);
        let cursor_id = filter.cursor.map(|cursor| id_i64(cursor.id)).transpose()?;
        let scope = filter
            .scope
            .as_deref()
            .filter(|value| !value.is_empty() && *value != "all");
        let rows = sqlx::query(
            "WITH visible AS (
                 SELECT n.id, n.scope, n.kind, n.severity, n.title, n.body, n.context,
                        n.source, n.source_id, n.subscription_id, n.created_at,
                        r.read_at, r.acknowledged_at
                 FROM notifications n
                 JOIN notification_recipients r
                   ON r.notification_id = n.id
                  AND r.recipient_kind = 'user'
                  AND r.recipient_id = $1
                 WHERE ($2::text IS NULL OR n.scope = $2)
                 UNION ALL
                 SELECT n.id, n.scope, n.kind, n.severity, n.title, n.body, n.context,
                        n.source, n.source_id, n.subscription_id, n.created_at,
                        r.read_at, r.acknowledged_at
                 FROM notifications n
                 JOIN notification_recipients r
                   ON r.notification_id = n.id
                  AND r.recipient_kind = 'subscription'
                  AND r.recipient_id = n.subscription_id::text
                 WHERE n.scope = 'subscription'
                   AND ($2::text IS NULL OR $2 = 'subscription')
                   AND NOT EXISTS (
                       SELECT 1 FROM notification_recipients ur
                       WHERE ur.notification_id = n.id
                         AND ur.recipient_kind = 'user'
                         AND ur.recipient_id = $1
                   )
             )
             SELECT * FROM visible
             WHERE ($3::text IS NULL OR kind = $3)
               AND ($4::text IS NULL OR severity = $4)
               AND (NOT $5::bool OR read_at IS NULL)
               AND (
                   $6::boolean IS NULL
                   OR ($6::boolean AND ((read_at IS NULL AND id < $7) OR read_at IS NOT NULL))
                   OR (NOT $6::boolean AND read_at IS NOT NULL AND id < $7)
               )
             ORDER BY (read_at IS NULL) DESC, id DESC LIMIT $8",
        )
        .bind(user_id.to_string())
        .bind(scope)
        .bind(filter.kind.as_deref())
        .bind(filter.severity.as_deref())
        .bind(filter.unread)
        .bind(cursor_unread)
        .bind(cursor_id)
        .bind((limit + 1) as i64)
        .fetch_all(&self.pool)
        .await?;
        let mut notifications = rows
            .iter()
            .map(decode_notification)
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = if notifications.len() > limit {
            notifications.truncate(limit);
            notifications.last().map(|notification| NotificationCursor {
                unread: notification.read_at.is_none(),
                id: notification.id,
            })
        } else {
            None
        };
        let unread = self.notification_unread_count(user_id, scope).await?;
        Ok((notifications, next_cursor, unread))
    }
    pub async fn notification_unread_count(
        &self,
        user_id: u64,
        scope: Option<&str>,
    ) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "WITH visible AS (
                 SELECT r.read_at
                 FROM notifications n
                 JOIN notification_recipients r
                   ON r.notification_id = n.id
                  AND r.recipient_kind = 'user'
                  AND r.recipient_id = $1
                 WHERE ($2::text IS NULL OR n.scope = $2)
                 UNION ALL
                 SELECT r.read_at
                 FROM notifications n
                 JOIN notification_recipients r
                   ON r.notification_id = n.id
                  AND r.recipient_kind = 'subscription'
                  AND r.recipient_id = n.subscription_id::text
                 WHERE n.scope = 'subscription'
                   AND ($2::text IS NULL OR $2 = 'subscription')
                   AND NOT EXISTS (
                       SELECT 1 FROM notification_recipients ur
                       WHERE ur.notification_id = n.id
                         AND ur.recipient_kind = 'user'
                         AND ur.recipient_id = $1
                   )
             )
             SELECT COUNT(*) FROM visible WHERE read_at IS NULL",
        )
        .bind(user_id.to_string())
        .bind(scope)
        .fetch_one(&self.pool)
        .await?;
        u64_from_i64(count)
    }
    pub async fn mark_notification_read(
        &self,
        notification_id: u64,
        user_id: u64,
        now: u64,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE notification_recipients r
             SET read_at = COALESCE(r.read_at, $3)
             FROM notifications n
             WHERE r.notification_id = n.id
               AND n.id = $1
               AND (
                   (r.recipient_kind = 'user' AND r.recipient_id = $2)
                   OR (
                       r.recipient_kind = 'subscription'
                       AND r.recipient_id = n.subscription_id::text
                       AND NOT EXISTS (
                           SELECT 1 FROM notification_recipients ur
                           WHERE ur.notification_id = n.id
                             AND ur.recipient_kind = 'user'
                             AND ur.recipient_id = $2
                       )
                   )
               )",
        )
        .bind(id_i64(notification_id)?)
        .bind(user_id.to_string())
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }
    pub async fn acknowledge_notification(
        &self,
        notification_id: u64,
        user_id: u64,
        now: u64,
    ) -> Result<bool, StoreError> {
        let at = now_i64(now)?;
        let result = sqlx::query(
            "UPDATE notification_recipients r
             SET read_at = COALESCE(r.read_at, $3),
                 acknowledged_at = COALESCE(r.acknowledged_at, $3)
             FROM notifications n
             WHERE r.notification_id = n.id
               AND n.id = $1
               AND (
                   (r.recipient_kind = 'user' AND r.recipient_id = $2)
                   OR (
                       r.recipient_kind = 'subscription'
                       AND r.recipient_id = n.subscription_id::text
                       AND NOT EXISTS (
                           SELECT 1 FROM notification_recipients ur
                           WHERE ur.notification_id = n.id
                             AND ur.recipient_kind = 'user'
                             AND ur.recipient_id = $2
                       )
                   )
               )",
        )
        .bind(id_i64(notification_id)?)
        .bind(user_id.to_string())
        .bind(at)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }
    /// Read one notification's kind for alert acknowledgement routing.
    pub async fn notification_kind(
        &self,
        notification_id: u64,
    ) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT kind FROM notifications WHERE id = $1")
            .bind(id_i64(notification_id)?)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(row) => Ok(Some(row.try_get("kind")?)),
            None => Ok(None),
        }
    }
    pub async fn mark_all_notifications_read(
        &self,
        user_id: u64,
        now: u64,
    ) -> Result<u64, StoreError> {
        let result = sqlx::query(
            "UPDATE notification_recipients r
             SET read_at = COALESCE(r.read_at, $2)
             FROM notifications n
             WHERE r.notification_id = n.id
               AND r.read_at IS NULL
               AND (
                   (r.recipient_kind = 'user' AND r.recipient_id = $1)
                   OR (
                       r.recipient_kind = 'subscription'
                       AND n.scope = 'subscription'
                       AND r.recipient_id = n.subscription_id::text
                       AND NOT EXISTS (
                           SELECT 1 FROM notification_recipients ur
                           WHERE ur.notification_id = n.id
                             AND ur.recipient_kind = 'user'
                             AND ur.recipient_id = $1
                       )
                   )
               )",
        )
        .bind(user_id.to_string())
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }
    /// Claim pending outbox rows for asynchronous webhook delivery. The claim
    /// pushes `next_attempt_at` forward so a crash after claiming retries
    /// later instead of losing the notification.
    pub async fn claim_notification_outbox(
        &self,
        limit: usize,
        now: u64,
    ) -> Result<Vec<NotificationOutboxEntry>, StoreError> {
        let limit = i64::try_from(limit.clamp(1, 64)).unwrap_or(64);
        let now_i = now_i64(now)?;
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query(
            "WITH picked AS (
                 SELECT id FROM notification_outbox
                 WHERE status = 'pending' AND next_attempt_at <= $1
                 ORDER BY id
                 LIMIT $2
                 FOR UPDATE SKIP LOCKED
             )
             UPDATE notification_outbox o
             SET attempts = o.attempts + 1,
                 next_attempt_at = $1 + 60
             FROM picked
             WHERE o.id = picked.id
             RETURNING o.id, o.url, o.secret, o.payload, o.attempts",
        )
        .bind(now_i)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        rows.iter()
            .map(|row| {
                let id: i64 = row.try_get("id")?;
                let attempts: i32 = row.try_get("attempts")?;
                Ok(NotificationOutboxEntry {
                    id: u64_from_i64(id)?,
                    url: row.try_get("url")?,
                    secret: row.try_get("secret")?,
                    payload: row.try_get("payload")?,
                    attempts: u32::try_from(attempts).unwrap_or(u32::MAX),
                })
            })
            .collect()
    }

    pub async fn finish_notification_outbox(
        &self,
        id: u64,
        delivered: bool,
        error: Option<&str>,
        now: u64,
    ) -> Result<(), StoreError> {
        let now_i = now_i64(now)?;
        if delivered {
            sqlx::query(
                "UPDATE notification_outbox
                 SET status = 'delivered', delivered_at = $2, last_error = NULL
                 WHERE id = $1",
            )
            .bind(id_i64(id)?)
            .bind(now_i)
            .execute(&self.pool)
            .await?;
        } else {
            sqlx::query(
                "UPDATE notification_outbox
                 SET status = CASE WHEN attempts >= 10 THEN 'failed' ELSE 'pending' END,
                     next_attempt_at = $2 + LEAST(3600, GREATEST(30, attempts * 30)),
                     last_error = $3
                 WHERE id = $1",
            )
            .bind(id_i64(id)?)
            .bind(now_i)
            .bind(error)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }
    pub async fn list_notification_hooks(&self) -> Result<Vec<NotificationHook>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, scope, kind, url, secret, enabled, created_at
             FROM notification_hooks ORDER BY id DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_notification_hook).collect()
    }
    pub async fn enabled_notification_hooks(
        &self,
        scope: &str,
        kind: &str,
    ) -> Result<Vec<NotificationHook>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, scope, kind, url, secret, enabled, created_at
             FROM notification_hooks
             WHERE enabled AND (scope = 'all' OR scope = $1)
               AND (kind IS NULL OR kind = $2)
             ORDER BY id",
        )
        .bind(scope)
        .bind(kind)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_notification_hook).collect()
    }
    pub async fn create_notification_hook(
        &self,
        scope: &str,
        kind: Option<&str>,
        url: &str,
        secret: Option<&str>,
        now: u64,
    ) -> Result<NotificationHook, StoreError> {
        let mut tx = self.pool.begin().await?;
        lock_notification_hooks_tx(&mut tx).await?;
        let row = sqlx::query(
            "INSERT INTO notification_hooks (scope, kind, url, secret, enabled, created_at)
             VALUES ($1, $2, $3, $4, TRUE, $5)
             RETURNING id, scope, kind, url, secret, enabled, created_at",
        )
        .bind(scope)
        .bind(kind)
        .bind(url)
        .bind(secret)
        .bind(now_i64(now)?)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        decode_notification_hook(&row)
    }
    pub async fn delete_notification_hook(&self, id: u64) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        lock_notification_hooks_tx(&mut tx).await?;
        let result = sqlx::query("DELETE FROM notification_hooks WHERE id = $1")
            .bind(id_i64(id)?)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }
}

async fn lock_notification_hooks_tx(tx: &mut Transaction<'_, Postgres>) -> Result<(), StoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('sheed_notification_hooks')::bigint)")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn insert_notification_tx(
    tx: &mut Transaction<'_, Postgres>,
    input: &NotificationInput,
    user_ids: &[u64],
    subscription_ids: &[u64],
) -> Result<Notification, StoreError> {
    lock_notification_hooks_tx(tx).await?;
    if let Some(subscription_id) = input.subscription_id {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM subscriptions WHERE id = $1)")
                .bind(id_i64(subscription_id)?)
                .fetch_one(&mut **tx)
                .await?;
        if !exists {
            return Err(StoreError::UnknownSubscription(subscription_id));
        }
    }
    let created_at = now_i64(input.created_at)?;
    let row = sqlx::query(
        "INSERT INTO notifications
             (scope, kind, severity, title, body, context, source, source_id,
              subscription_id, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id",
    )
    .bind(&input.scope)
    .bind(&input.kind)
    .bind(&input.severity)
    .bind(&input.title)
    .bind(&input.body)
    .bind(&input.context)
    .bind(&input.source)
    .bind(&input.source_id)
    .bind(input.subscription_id.map(id_i64).transpose()?)
    .bind(created_at)
    .fetch_one(&mut **tx)
    .await?;
    let id: i64 = row.try_get("id")?;
    for user_id in user_ids {
        sqlx::query(
            "INSERT INTO notification_recipients
                 (notification_id, recipient_kind, recipient_id, created_at)
             VALUES ($1, 'user', $2, $3)
             ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(user_id.to_string())
        .bind(created_at)
        .execute(&mut **tx)
        .await?;
    }
    for subscription_id in subscription_ids {
        sqlx::query(
            "INSERT INTO notification_recipients
                 (notification_id, recipient_kind, recipient_id, created_at)
             VALUES ($1, 'subscription', $2, $3)
             ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(subscription_id.to_string())
        .bind(created_at)
        .execute(&mut **tx)
        .await?;
    }
    let hooks = sqlx::query(
        "SELECT id, url, secret FROM notification_hooks
         WHERE enabled AND (scope = 'all' OR scope = $1)
           AND (kind IS NULL OR kind = $2)
         ORDER BY id",
    )
    .bind(&input.scope)
    .bind(&input.kind)
    .fetch_all(&mut **tx)
    .await?;
    let notification_id = u64_from_i64(id)?;
    let payload = serde_json::json!({
        "id": notification_id,
        "scope": input.scope,
        "kind": input.kind,
        "severity": input.severity,
        "title": input.title,
        "body": input.body,
        "context": input.context,
        "source": input.source,
        "source_id": input.source_id,
        "subscription_id": input.subscription_id,
        "created_at": input.created_at,
        "service": "sheed",
    });
    for hook in hooks {
        let hook_id: i64 = hook.try_get("id")?;
        let url: String = hook.try_get("url")?;
        let secret: Option<String> = hook.try_get("secret")?;
        sqlx::query(
            "INSERT INTO notification_outbox
                 (notification_id, hook_id, url, secret, payload, status, attempts,
                  next_attempt_at, created_at)
             VALUES ($1, $2, $3, $4, $5, 'pending', 0, $6, $6)",
        )
        .bind(id)
        .bind(hook_id)
        .bind(url)
        .bind(secret)
        .bind(&payload)
        .bind(created_at)
        .execute(&mut **tx)
        .await?;
    }
    Ok(Notification {
        id: notification_id,
        scope: input.scope.clone(),
        kind: input.kind.clone(),
        severity: input.severity.clone(),
        title: input.title.clone(),
        body: input.body.clone(),
        context: input.context.clone(),
        source: input.source.clone(),
        source_id: input.source_id.clone(),
        subscription_id: input.subscription_id,
        created_at: input.created_at,
        read_at: None,
        acknowledged_at: None,
    })
}
