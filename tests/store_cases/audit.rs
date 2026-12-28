use super::*;

#[sqlx::test]
async fn subscriptions_page_search_and_cursor(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    for id in 1..=3 {
        store
            .insert_subscription(&Subscription::new(id), 1, NOW)
            .await
            .unwrap();
    }

    let first = store.list_subscriptions_page(None, None, 2).await.unwrap();
    assert_eq!(first.items.len(), 2);
    assert_eq!(first.total, 3);
    assert_eq!(first.next_cursor, Some(2));

    let second = store
        .list_subscriptions_page(None, Some(2), 2)
        .await
        .unwrap();
    assert_eq!(second.items.len(), 1);
    assert_eq!(second.items[0].id, 3);
    assert_eq!(second.next_cursor, None);

    let searched = store
        .list_subscriptions_page(Some("2"), None, 10)
        .await
        .unwrap();
    assert_eq!(searched.items.len(), 1);
    assert_eq!(searched.items[0].id, 2);
    assert_eq!(searched.total, 1);
}

#[sqlx::test]
async fn journal_chain_attribution_and_retention(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let now = NOW;

    let mut first = JournalAppend::new("system", "info", "first", now);
    first.context = Some(serde_json::json!({"b": 2, "a": 1}));
    let first = store.append_journal(first).await.unwrap();
    assert!(first.entry_hash.is_some());
    assert!(first.prev_hash.is_none());

    let mut second = JournalAppend::new("system", "info", "second", now + 1);
    second.context = Some(serde_json::json!({"z": true, "nested": {"y": 1, "x": 2}}));
    let second = store.append_journal(second).await.unwrap();
    assert_eq!(second.prev_hash, first.entry_hash);

    let (checked, broken) = store.verify_journal_chain().await.unwrap();
    assert_eq!(checked, 2);
    assert!(broken.is_none());

    let job = store
        .enqueue_job(
            "node.sync",
            serde_json::json!({"node_id": nid(1).to_string()}),
            Some("root"),
            Some("request-42"),
            now,
        )
        .await
        .unwrap();
    assert_eq!(job.request_id.as_deref(), Some("request-42"));
    let logs = store.job_logs(job.id).await.unwrap();
    assert_eq!(logs[0].actor.as_deref(), Some("root"));
    assert_eq!(logs[0].request_id.as_deref(), Some("request-42"));

    let pruned = store.prune_journal(1, now + 10 * 86_400).await.unwrap();
    assert!(pruned >= 3);
    let (entries, _) = store
        .list_journal(None, None, None, None, None, None, None, 10, None)
        .await
        .unwrap();
    assert!(entries.is_empty());
    let archived: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM journal_archive")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert!(archived >= 3);
}

#[sqlx::test]
async fn assignment_and_sync_jobs_record_control_request_ids(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let subscription = Subscription::new(1);
    store
        .save_subscription(&subscription, 1, NOW)
        .await
        .unwrap();
    let node = nid(7);
    store
        .upsert_node(node, "token", [7u8; 32], NOW)
        .await
        .unwrap();

    store
        .enqueue_job(
            "assignment.set",
            serde_json::json!({
                "subscription_id": 1,
                "node_ids": [node.to_string()],
            }),
            Some("root"),
            Some("req-assign-1"),
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(store.process_jobs(NOW + 1).await.unwrap(), 1);
    let requests = store.latest_assignment_requests(node, &[1]).await.unwrap();
    assert_eq!(
        requests.get(&1).cloned().flatten().as_deref(),
        Some("req-assign-1")
    );

    store
        .enqueue_job(
            "assignment.set",
            serde_json::json!({
                "subscription_id": 1,
                "node_ids": [],
            }),
            Some("root"),
            Some("req-assign-2"),
            NOW + 2,
        )
        .await
        .unwrap();
    assert_eq!(store.process_jobs(NOW + 3).await.unwrap(), 1);
    let requests = store.latest_assignment_requests(node, &[1]).await.unwrap();
    assert_eq!(
        requests.get(&1).cloned().flatten().as_deref(),
        Some("req-assign-2")
    );

    store
        .enqueue_job(
            "node.sync",
            serde_json::json!({ "node_id": node.to_string() }),
            Some("root"),
            Some("req-sync-1"),
            NOW + 4,
        )
        .await
        .unwrap();
    assert_eq!(store.process_jobs(NOW + 5).await.unwrap(), 1);
    assert_eq!(
        store
            .latest_control_request(node, "sync")
            .await
            .unwrap()
            .as_deref(),
        Some("req-sync-1")
    );
}

#[sqlx::test]
async fn billing_notifications_carry_request_ids(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let mut listener = store.listener().await.unwrap();
    let subscription = Subscription::new(1);
    store
        .save_subscription(&subscription, 1, NOW)
        .await
        .unwrap();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), listener.recv())
        .await
        .expect("save notification timed out")
        .unwrap();

    with_request_context(
        RequestContext {
            request_id: Some("req-quota-1".into()),
            actor: Some("root".into()),
            ..RequestContext::default()
        },
        store.activate(
            1,
            sheed::billing::Quota {
                bytes: Some(1_073_741_824),
                expires_at: Some(NOW + 3600),
                schedule: None,
                priority: 0,
                burnable: false,
            },
            NOW + 1,
        ),
    )
    .await
    .unwrap();

    let notification = tokio::time::timeout(std::time::Duration::from_secs(3), listener.recv())
        .await
        .expect("quota notification timed out")
        .unwrap();
    assert_eq!(notification.channel(), SUBSCRIPTION_CHANNEL);
    assert_eq!(
        notification.payload(),
        "1:2:req-quota-1",
        "notification must carry id, version, and request id"
    );
}

#[sqlx::test]
async fn request_context_and_job_attribution_roundtrip(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let context = RequestContext {
        request_id: Some("req-ctx-1".into()),
        actor: Some("root".into()),
        actor_ip: Some("203.0.113.9".into()),
        user_agent: Some("sheed-cli/0.1".into()),
        client_type: Some("cli".into()),
        client_version: Some("0.1.0".into()),
    };
    store.record_request_context(&context, NOW).await.unwrap();
    let loaded = store.request_context("req-ctx-1").await.unwrap().unwrap();
    assert_eq!(loaded.client_type.as_deref(), Some("cli"));
    assert_eq!(loaded.actor_ip.as_deref(), Some("203.0.113.9"));

    let job = with_request_context(
        context,
        store.enqueue_job(
            "node.sync",
            serde_json::json!({ "node_id": nid(7).to_string() }),
            Some("root"),
            Some("req-ctx-1"),
            NOW,
        ),
    )
    .await
    .unwrap();
    assert_eq!(job.client_type.as_deref(), Some("cli"));
    assert_eq!(job.client_version.as_deref(), Some("0.1.0"));
    assert_eq!(job.actor_ip.as_deref(), Some("203.0.113.9"));
    let logs = store.job_logs(job.id).await.unwrap();
    assert_eq!(logs[0].client_type.as_deref(), Some("cli"));
    assert_eq!(logs[0].actor_ip.as_deref(), Some("203.0.113.9"));
    assert_eq!(logs[0].user_agent.as_deref(), Some("sheed-cli/0.1"));
}

#[sqlx::test]
async fn request_context_ids_cannot_be_overwritten(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let first = RequestContext {
        request_id: Some("req-shared-1".into()),
        actor: Some("alice".into()),
        actor_ip: Some("203.0.113.1".into()),
        client_type: Some("browser".into()),
        ..RequestContext::default()
    };
    let second = RequestContext {
        request_id: Some("req-shared-1".into()),
        actor: Some("mallory".into()),
        actor_ip: Some("198.51.100.9".into()),
        client_type: Some("cli".into()),
        ..RequestContext::default()
    };
    store.record_request_context(&first, NOW).await.unwrap();
    store
        .record_request_context(&second, NOW + 1)
        .await
        .unwrap();
    let loaded = store
        .request_context("req-shared-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.actor.as_deref(), Some("alice"));
    assert_eq!(loaded.actor_ip.as_deref(), Some("203.0.113.1"));
    assert_eq!(loaded.client_type.as_deref(), Some("browser"));
}

#[sqlx::test]
async fn notifications_are_read_and_acknowledged_per_user(pool: sqlx::PgPool) {
    for (id, name) in [(1i64, "alice"), (2, "bob")] {
        sqlx::query(
            "INSERT INTO panel_users (id, username, password_hash, role, created_at)
             VALUES ($1, $2, 'hash', 'admin', $3)",
        )
        .bind(id)
        .bind(name)
        .bind(NOW as i64)
        .execute(&pool)
        .await
        .unwrap();
    }
    let store = PgStore::from_pool(pool);
    let input = NotificationInput {
        scope: "panel".into(),
        kind: "alert.test".into(),
        severity: "warn".into(),
        title: "Repeated failures".into(),
        body: Some("Something happened".into()),
        context: None,
        source: None,
        source_id: None,
        subscription_id: None,
        created_at: NOW,
    };
    let notification = store
        .create_notification(&input, &[1, 2], &[])
        .await
        .unwrap();

    let filter = NotificationFilter {
        scope: Some("panel".into()),
        kind: None,
        severity: None,
        unread: false,
        limit: 10,
        cursor: None,
    };
    assert_eq!(
        store
            .notification_unread_count(1, Some("panel"))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .notification_unread_count(2, Some("panel"))
            .await
            .unwrap(),
        1
    );

    assert!(
        store
            .mark_notification_read(notification.id, 1, NOW + 1)
            .await
            .unwrap()
    );
    assert!(
        store
            .acknowledge_notification(notification.id, 1, NOW + 2)
            .await
            .unwrap()
    );

    let (alice, _, _) = store.list_notifications(1, &filter).await.unwrap();
    assert_eq!(alice.len(), 1);
    assert!(alice[0].read_at.is_some());
    assert!(alice[0].acknowledged_at.is_some());

    // Bob's state is independent: Alice's acknowledgement must not touch it.
    let (bob, _, _) = store.list_notifications(2, &filter).await.unwrap();
    assert_eq!(bob.len(), 1);
    assert!(bob[0].read_at.is_none());
    assert!(bob[0].acknowledged_at.is_none());
    assert_eq!(
        store
            .notification_unread_count(2, Some("panel"))
            .await
            .unwrap(),
        1
    );
}

#[sqlx::test]
async fn subscription_notifications_and_hooks(pool: sqlx::PgPool) {
    sqlx::query(
        "INSERT INTO panel_users (id, username, password_hash, role, created_at)
         VALUES (1, 'alice', 'hash', 'owner', $1)",
    )
    .bind(NOW as i64)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO subscriptions (id, control_version, state, updated_at, user_id)
         VALUES (7, 1, '\\x'::bytea, $1, 7)",
    )
    .bind(NOW as i64)
    .execute(&pool)
    .await
    .unwrap();
    let store = PgStore::from_pool(pool);
    let input = NotificationInput {
        scope: "subscription".into(),
        kind: "subscription.quota_activated".into(),
        severity: "info".into(),
        title: "Subscription #7 quota activated".into(),
        body: Some("Quota activated".into()),
        context: None,
        source: Some("subscription".into()),
        source_id: Some("7".into()),
        subscription_id: Some(7),
        created_at: NOW,
    };
    let notification = store.create_notification(&input, &[], &[7]).await.unwrap();
    let filter = NotificationFilter {
        scope: Some("subscription".into()),
        kind: None,
        severity: None,
        unread: false,
        limit: 10,
        cursor: None,
    };
    let (items, _, unread) = store.list_notifications(1, &filter).await.unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].subscription_id, Some(7));
    assert_eq!(unread, 1);
    assert!(
        store
            .mark_notification_read(notification.id, 1, NOW + 1)
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .notification_unread_count(1, Some("subscription"))
            .await
            .unwrap(),
        0
    );

    let hook = store
        .create_notification_hook(
            "subscription",
            Some("subscription.quota_activated"),
            "https://example.com/hook",
            Some("secret"),
            NOW,
        )
        .await
        .unwrap();
    assert!(hook.enabled);
    let hooks = store
        .enabled_notification_hooks("subscription", "subscription.quota_activated")
        .await
        .unwrap();
    assert_eq!(hooks.len(), 1);
    assert!(hooks[0].secret.is_some());
    assert!(
        store
            .enabled_notification_hooks("panel", "subscription.quota_activated")
            .await
            .unwrap()
            .is_empty()
    );
}

#[sqlx::test]
async fn alert_state_reminds_once_until_acknowledged_or_resolved(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let now = NOW;

    // A new condition fires immediately, then waits for the reminder window.
    assert!(
        store
            .claim_alert("nodes_offline", now, 3_600)
            .await
            .unwrap()
    );
    assert!(
        !store
            .claim_alert("nodes_offline", now + 10, 3_600)
            .await
            .unwrap()
    );
    assert!(
        store
            .claim_alert("nodes_offline", now + 3_600, 3_600)
            .await
            .unwrap()
    );

    // Acknowledging suppresses reminders even after the reminder window.
    assert!(
        store
            .acknowledge_alert("nodes_offline", "root", now + 3_601)
            .await
            .unwrap()
    );
    assert!(
        !store
            .claim_alert("nodes_offline", now + 20_000, 3_600)
            .await
            .unwrap()
    );

    // Once the condition clears, a fresh occurrence fires immediately.
    assert!(
        store
            .resolve_alert("nodes_offline", now + 20_001)
            .await
            .unwrap()
    );
    assert!(
        store
            .claim_alert("nodes_offline", now + 20_002, 3_600)
            .await
            .unwrap()
    );
}

#[sqlx::test]
async fn notifications_sort_unread_first_then_newest_with_stable_pagination(pool: sqlx::PgPool) {
    sqlx::query(
        "INSERT INTO panel_users (id, username, password_hash, role, created_at)
         VALUES (1, 'alice', 'hash', 'owner', $1)",
    )
    .bind(NOW as i64)
    .execute(&pool)
    .await
    .unwrap();
    let store = PgStore::from_pool(pool);
    let make = |title: &str, created_at: u64| NotificationInput {
        scope: "panel".into(),
        kind: "alert.test".into(),
        severity: "warn".into(),
        title: title.into(),
        body: None,
        context: None,
        source: None,
        source_id: None,
        subscription_id: None,
        created_at,
    };
    let oldest = store
        .create_notification(&make("oldest unread", NOW), &[1], &[])
        .await
        .unwrap();
    let middle = store
        .create_notification(&make("middle read", NOW + 1), &[1], &[])
        .await
        .unwrap();
    let newest = store
        .create_notification(&make("newest unread", NOW + 2), &[1], &[])
        .await
        .unwrap();
    store
        .mark_notification_read(middle.id, 1, NOW + 3)
        .await
        .unwrap();

    let (first_page, next_cursor, unread) = store
        .list_notifications(
            1,
            &NotificationFilter {
                scope: None,
                kind: None,
                severity: None,
                unread: false,
                limit: 2,
                cursor: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(unread, 2);
    assert_eq!(
        first_page.iter().map(|item| item.id).collect::<Vec<_>>(),
        vec![newest.id, oldest.id]
    );
    let cursor = next_cursor.expect("first page should have a cursor");
    assert!(cursor.unread);
    assert_eq!(cursor.id, oldest.id);

    let (second_page, next_cursor, _) = store
        .list_notifications(
            1,
            &NotificationFilter {
                scope: None,
                kind: None,
                severity: None,
                unread: false,
                limit: 10,
                cursor: Some(NotificationCursor {
                    unread: true,
                    id: oldest.id,
                }),
            },
        )
        .await
        .unwrap();
    assert!(next_cursor.is_none());
    assert_eq!(
        second_page.iter().map(|item| item.id).collect::<Vec<_>>(),
        vec![middle.id]
    );
}

#[sqlx::test]
async fn failed_assignment_jobs_do_not_block_later_jobs(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let bad = store
        .enqueue_job(
            "assignment.set",
            serde_json::json!({
                "subscription_id": 999,
                "node_ids": [],
            }),
            Some("root"),
            Some("req-bad"),
            NOW,
        )
        .await
        .unwrap();
    let good = store
        .enqueue_job(
            "node.sync",
            serde_json::json!({ "node_id": nid(7).to_string() }),
            Some("root"),
            Some("req-good"),
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(store.process_jobs(NOW + 1).await.unwrap(), 2);
    let bad = store.get_job(bad.id).await.unwrap().unwrap();
    assert_eq!(bad.status, "failed", "{bad:?}");
    assert!(bad.error.is_some());
    let good = store.get_job(good.id).await.unwrap().unwrap();
    assert_eq!(good.status, "applied", "{good:?}");
}

#[sqlx::test]
async fn idempotency_keys_take_over_stale_attempts_and_verify_completion(pool: sqlx::PgPool) {
    use sheed::store::IdempotencyState;

    let store = PgStore::from_pool(pool);
    assert!(matches!(
        store
            .begin_idempotent("idem-key", "test.action", Some("root"), Some("r1"), NOW)
            .await
            .unwrap(),
        IdempotencyState::Started
    ));
    assert!(matches!(
        store
            .begin_idempotent(
                "idem-key",
                "other.action",
                Some("root"),
                Some("r1"),
                NOW + 1
            )
            .await
            .unwrap(),
        IdempotencyState::Conflict { .. }
    ));
    assert!(matches!(
        store
            .begin_idempotent("idem-key", "test.action", Some("root"), Some("r1"), NOW + 1)
            .await
            .unwrap(),
        IdempotencyState::InProgress
    ));
    // After the stale timeout a crashed request may be taken over.
    assert!(matches!(
        store
            .begin_idempotent(
                "idem-key",
                "test.action",
                Some("root"),
                Some("r2"),
                NOW + 301
            )
            .await
            .unwrap(),
        IdempotencyState::Started
    ));
    let body = json!({"ok": true});
    store
        .complete_idempotent(
            "idem-key",
            "completed",
            200,
            Some(&body),
            None,
            None,
            NOW + 302,
        )
        .await
        .unwrap();
    match store
        .begin_idempotent(
            "idem-key",
            "test.action",
            Some("root"),
            Some("r3"),
            NOW + 303,
        )
        .await
        .unwrap()
    {
        IdempotencyState::Completed { response_body, .. } => {
            assert_eq!(response_body, Some(body));
        }
        other => panic!("expected completed state, got {other:?}"),
    }
    store
        .complete_idempotent(
            "idem-key",
            "completed",
            200,
            Some(&json!({"ok": true})),
            None,
            None,
            NOW + 304,
        )
        .await
        .unwrap();
    assert!(matches!(
        store
            .complete_idempotent("idem-key", "failed", 500, None, None, None, NOW + 305)
            .await,
        Err(StoreError::Conflict(_))
    ));
}

#[sqlx::test]
async fn panel_session_issuance_rejects_stale_password_or_disabled_account(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let admin = store
        .create_panel_admin("ops", "old-password", &[], &[], NOW)
        .await
        .unwrap();
    let owner = store
        .verify_login("ops", "old-password")
        .await
        .unwrap()
        .expect("valid login");
    assert!(owner.password_changed_at.is_some());
    assert!(
        store
            .create_panel_session_if_unchanged(
                admin.admin_id,
                "login",
                NOW + 1,
                owner.password_changed_at
            )
            .await
            .is_ok()
    );

    assert!(
        store
            .reset_panel_admin_password(admin.admin_id, "new-password", NOW + 2)
            .await
            .unwrap()
    );
    assert!(matches!(
        store
            .create_panel_session_if_unchanged(
                admin.admin_id,
                "login",
                NOW + 3,
                owner.password_changed_at
            )
            .await,
        Err(StoreError::Auth(_))
    ));
    let current = store
        .verify_login("ops", "new-password")
        .await
        .unwrap()
        .expect("new password login");
    assert!(
        store
            .create_panel_session_if_unchanged(
                admin.admin_id,
                "login",
                NOW + 4,
                current.password_changed_at
            )
            .await
            .is_ok()
    );
    store
        .update_panel_admin(admin.admin_id, None, None, Some(true))
        .await
        .unwrap();
    assert!(matches!(
        store
            .create_panel_session_if_unchanged(
                admin.admin_id,
                "login",
                NOW + 5,
                current.password_changed_at
            )
            .await,
        Err(StoreError::Auth(_))
    ));
}

#[sqlx::test]
async fn notification_hooks_insert_transactional_outbox_and_retry(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    store
        .create_notification_hook(
            "subscription",
            Some("subscription.quota_activated"),
            "https://hooks.example.invalid/sheed",
            Some("secret"),
            NOW,
        )
        .await
        .unwrap();
    let input = NotificationInput {
        scope: "subscription".into(),
        kind: "subscription.quota_activated".into(),
        severity: "info".into(),
        title: "Quota changed".into(),
        body: None,
        context: None,
        source: Some("subscription".into()),
        source_id: Some("1".into()),
        subscription_id: Some(1),
        created_at: NOW,
    };
    let notification = store.create_notification_scoped(&input).await.unwrap();
    let outbox_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM notification_outbox WHERE notification_id = $1")
            .bind(notification.id as i64)
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(outbox_count, 1);

    let claimed = store.claim_notification_outbox(16, NOW).await.unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].attempts, 1);
    assert_eq!(claimed[0].url, "https://hooks.example.invalid/sheed");
    assert_eq!(claimed[0].payload["kind"], "subscription.quota_activated");
    // A claimed row is pushed forward so overlapping workers do not duplicate.
    assert!(
        store
            .claim_notification_outbox(16, NOW)
            .await
            .unwrap()
            .is_empty()
    );
    store
        .finish_notification_outbox(claimed[0].id, false, Some("temporary"), NOW)
        .await
        .unwrap();
    let retry: (String, i64, Option<String>) = sqlx::query_as(
        "SELECT status, next_attempt_at, last_error FROM notification_outbox WHERE id = $1",
    )
    .bind(claimed[0].id as i64)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(retry.0, "pending");
    assert!(retry.1 > NOW as i64);
    assert_eq!(retry.2.as_deref(), Some("temporary"));
    store
        .finish_notification_outbox(claimed[0].id, true, None, NOW + 60)
        .await
        .unwrap();
    let status: String = sqlx::query_scalar("SELECT status FROM notification_outbox WHERE id = $1")
        .bind(claimed[0].id as i64)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(status, "delivered");

    let missing = NotificationInput {
        subscription_id: Some(999),
        source_id: Some("999".into()),
        ..input
    };
    assert!(matches!(
        store.create_notification_scoped(&missing).await,
        Err(StoreError::UnknownSubscription(999))
    ));
    let (notifications, outbox): (i64, i64) = (
        sqlx::query_scalar("SELECT COUNT(*) FROM notifications")
            .fetch_one(store.pool())
            .await
            .unwrap(),
        sqlx::query_scalar("SELECT COUNT(*) FROM notification_outbox")
            .fetch_one(store.pool())
            .await
            .unwrap(),
    );
    assert_eq!(notifications, 1);
    assert_eq!(outbox, 1);
}

#[sqlx::test]
async fn fail_closed_idempotency_never_takes_over_a_stale_attempt(pool: sqlx::PgPool) {
    use sheed::store::IdempotencyState;

    let store = PgStore::from_pool(pool);
    assert!(matches!(
        store
            .begin_idempotent_no_takeover(
                "fail-closed-key",
                "subscriptions.activate_quota",
                Some("root"),
                Some("r1"),
                NOW,
            )
            .await
            .unwrap(),
        IdempotencyState::Started
    ));
    // While the attempt is still fresh it remains in progress.
    assert!(matches!(
        store
            .begin_idempotent_no_takeover(
                "fail-closed-key",
                "subscriptions.activate_quota",
                Some("root"),
                Some("r2"),
                NOW + 1,
            )
            .await
            .unwrap(),
        IdempotencyState::InProgress
    ));
    // Far past the stale timeout, the non-atomic action is never replayed. It
    // is finalized as an explicit expired failure instead of staying stuck.
    match store
        .begin_idempotent_no_takeover(
            "fail-closed-key",
            "subscriptions.activate_quota",
            Some("root"),
            Some("r3"),
            NOW + 86_400,
        )
        .await
        .unwrap()
    {
        IdempotencyState::Completed {
            response_status,
            response_body,
            error_code,
            ..
        } => {
            assert_eq!(response_status, 409);
            assert_eq!(response_body, None);
            assert_eq!(error_code.as_deref(), Some("idempotency_expired"));
        }
        other => panic!("expected expired completed state, got {other:?}"),
    }
    // Repeated retries with the same key return the same terminal outcome.
    assert!(matches!(
        store
            .begin_idempotent_no_takeover(
                "fail-closed-key",
                "subscriptions.activate_quota",
                Some("root"),
                Some("r4"),
                NOW + 86_402,
            )
            .await
            .unwrap(),
        IdempotencyState::Completed { error_code: Some(ref code), .. }
            if code == "idempotency_expired"
    ));
    // A fresh key is required for an explicit new attempt.
    assert!(matches!(
        store
            .begin_idempotent_no_takeover(
                "fail-closed-key-2",
                "subscriptions.activate_quota",
                Some("root"),
                Some("r5"),
                NOW + 86_403,
            )
            .await
            .unwrap(),
        IdempotencyState::Started
    ));
}
