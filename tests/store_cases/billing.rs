use super::*;

#[sqlx::test]
async fn save_and_load_preserves_exact_state(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let subscription = subscription();
    let snapshot = subscription.snapshot();
    store
        .save_subscription(&subscription, 9, NOW + 1)
        .await
        .unwrap();

    let loaded = store.load_all().await.unwrap();
    assert_eq!(loaded.subscriptions.len(), 1);
    let persisted = &loaded.subscriptions[0];
    assert_eq!(persisted.id, 7);
    assert_eq!(persisted.control_version, 9);
    assert_eq!(persisted.subscription.snapshot(), snapshot);
    assert!(persisted.subscription.active().is_some());
}

#[sqlx::test]
async fn assignments_roundtrip_and_remove(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    for id in [5u128, 6] {
        store
            .upsert_node(nid(id), "token", [5u8; 32], NOW)
            .await
            .unwrap();
    }
    store
        .save_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    store.save_assignment(nid(5), 1).await.unwrap();
    store.save_assignment(nid(6), 1).await.unwrap();
    store.save_assignment(nid(5), 1).await.unwrap(); // idempotent

    let loaded = store.load_all().await.unwrap();
    assert_eq!(loaded.assignments, vec![(nid(5), 1), (nid(6), 1)]);
    assert_eq!(store.assignments_for(nid(5)).await.unwrap(), vec![1]);
    assert_eq!(store.nodes_for(1).await.unwrap(), vec![nid(5), nid(6)]);
    assert!(store.is_assigned(nid(6), 1).await.unwrap());

    store.remove_assignment(nid(5), 1).await.unwrap();
    assert_eq!(
        store.load_all().await.unwrap().assignments,
        vec![(nid(6), 1)]
    );
}

#[sqlx::test]
async fn bootstrap_then_top_up(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let key = key();
    let group_id = map_voucher_product(&store, 0, 1).await;

    let first = token(&key, NOW, 0, 1, &quota(10, 720, 0), 24);
    let result = store
        .redeem(&key, &first, RedeemTarget::Bootstrap, NOW)
        .await
        .unwrap();
    assert_eq!(result.outcome, RedeemOutcome::Bootstrapped);
    assert_eq!(result.subscription_id, 1);
    assert_eq!(result.subscription.quotas().len(), 1);
    assert_eq!(result.control_version, 2);
    assert_eq!(
        store.subscription_access_group(1).await.unwrap(),
        Some(group_id)
    );
    assert!(store.subscription_token(1).await.unwrap().is_some());
    assert!(store.get_redemption(0, 1).await.unwrap().is_some());

    let second = token(&key, NOW, 0, 2, &quota(5, 720, 1), 24);
    let result = store
        .redeem(&key, &second, RedeemTarget::TopUp(1), NOW + 1)
        .await
        .unwrap();
    assert_eq!(result.outcome, RedeemOutcome::ToppedUp);
    assert_eq!(result.subscription_id, 1);
    assert_eq!(result.subscription.quotas().len(), 2);
    assert_eq!(result.control_version, 3);

    let loaded = store.load_all().await.unwrap();
    assert_eq!(loaded.subscriptions.len(), 1);
    assert_eq!(loaded.subscriptions[0].control_version, 3);
    assert_eq!(loaded.subscriptions[0].subscription.quotas().len(), 2);
}

#[sqlx::test]
async fn bootstrap_records_the_redeeming_admin_as_manager(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let key = key();
    map_voucher_product(&store, 0, 1).await;
    let owner = store
        .create_owner("root", "correct horse battery staple", NOW)
        .await
        .unwrap();
    let admin = store
        .create_panel_admin("voucher-admin", "voucher-password", &[], &[], NOW)
        .await
        .unwrap();
    let voucher = token(&key, NOW, 0, 1, &quota(10, 720, 0), 24);
    let result = store
        .redeem(
            &key,
            &voucher,
            RedeemTarget::BootstrapFor(admin.admin_id),
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(result.outcome, RedeemOutcome::Bootstrapped);
    assert_eq!(
        store
            .subscription_manager(result.subscription_id)
            .await
            .unwrap(),
        Some(Some(admin.admin_id))
    );
    assert_ne!(admin.admin_id, owner.user_id);
}

#[sqlx::test]
async fn replay_is_idempotent_and_bound_to_one_account(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let key = key();
    map_voucher_product(&store, 0, 1).await;
    let first = token(&key, NOW, 0, 1, &quota(10, 720, 0), 24);
    let created = store
        .redeem(&key, &first, RedeemTarget::Bootstrap, NOW)
        .await
        .unwrap();

    let replay = store
        .redeem(&key, &first, RedeemTarget::Bootstrap, NOW + 10)
        .await
        .unwrap();
    assert_eq!(replay.outcome, RedeemOutcome::AlreadyRedeemed);
    assert_eq!(replay.subscription_id, created.subscription_id);
    assert_eq!(replay.control_version, created.control_version);
    assert_eq!(replay.subscription.quotas().len(), 1);

    let replay = store
        .redeem(
            &key,
            &first,
            RedeemTarget::TopUp(created.subscription_id),
            NOW + 10,
        )
        .await
        .unwrap();
    assert_eq!(replay.outcome, RedeemOutcome::AlreadyRedeemed);

    let second = token(&key, NOW, 0, 2, &quota(1, 720, 0), 24);
    let second = store
        .redeem(&key, &second, RedeemTarget::Bootstrap, NOW + 11)
        .await
        .unwrap();

    let error = store
        .redeem(
            &key,
            &first,
            RedeemTarget::TopUp(second.subscription_id),
            NOW + 12,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        StoreError::Billing(BillingError::RedeemedElsewhere)
    ));
}

#[sqlx::test]
async fn a_different_token_cannot_claim_the_same_order(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let key = key();
    map_voucher_product(&store, 7, 1).await;
    let original = token(&key, NOW, 7, 9, &quota(10, 720, 0), 24);
    let forged = token(&key, NOW, 7, 9, &quota(999, 720, 0), 24);

    store
        .redeem(&key, &original, RedeemTarget::Bootstrap, NOW)
        .await
        .unwrap();
    let error = store
        .redeem(&key, &forged, RedeemTarget::Bootstrap, NOW + 1)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        StoreError::Billing(BillingError::TokenMismatch)
    ));
    assert_eq!(store.load_all().await.unwrap().subscriptions.len(), 1);
}

#[sqlx::test]
async fn expired_tokens_are_not_stored(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let key = key();
    let expired = token(&key, NOW, 0, 1, &quota(10, 720, 0), 1);
    let error = store
        .redeem(&key, &expired, RedeemTarget::Bootstrap, NOW + 3_601)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        StoreError::Billing(BillingError::Token(sheed::muv::Error::Expired))
    ));
    assert!(store.load_all().await.unwrap().subscriptions.is_empty());
    assert!(store.get_redemption(0, 1).await.unwrap().is_none());
}

#[sqlx::test]
async fn top_up_requires_an_existing_account(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let key = key();
    map_voucher_product(&store, 0, 1).await;
    let token = token(&key, NOW, 0, 1, &quota(10, 720, 0), 24);
    let error = store
        .redeem(&key, &token, RedeemTarget::TopUp(42), NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::NoSuchAccount(42)));
    assert!(store.load_all().await.unwrap().subscriptions.is_empty());
}

#[sqlx::test]
async fn apply_reports_conserves_and_overdraws_exactly(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    store
        .upsert_node(nid(1), "token", [5u8; 32], NOW)
        .await
        .unwrap();
    let mut subscription = Subscription::new(1);
    subscription.activate(quota(1, 720, 0), NOW).unwrap();
    store
        .save_subscription(&subscription, 1, NOW)
        .await
        .unwrap();
    store.save_assignment(nid(1), 1).await.unwrap();

    let result = store
        .apply_reports(
            &[ReportUpdate {
                subscription_id: 1,
                bytes: 100,
            }],
            NOW + 1,
        )
        .await
        .unwrap();
    match &result[0] {
        ReportApply::Applied(applied) => {
            assert_eq!(applied.charge.total_bytes(), 100);
            assert_eq!(
                applied.subscription.estimated_remaining_bytes(),
                Some(GB - 100)
            );
            assert_eq!(applied.control_version, 2);
        }
        other => panic!("unexpected: {other:?}"),
    }

    let result = store
        .apply_reports(
            &[ReportUpdate {
                subscription_id: 1,
                bytes: 2 * GB,
            }],
            NOW + 2,
        )
        .await
        .unwrap();
    match &result[0] {
        ReportApply::Applied(applied) => {
            assert_eq!(applied.charge.total_bytes(), GB - 100);
            assert_eq!(applied.charge.unconsumed, 2 * GB - (GB - 100));
            assert_eq!(applied.subscription.estimated_remaining_bytes(), Some(0));
            assert!(applied.subscription.active().is_none());
        }
        other => panic!("unexpected: {other:?}"),
    }

    let overage = store.quota_overage(1).await.unwrap();
    assert_eq!(overage.get(&0), Some(&(GB + 100)));

    store
        .apply_reports(
            &[ReportUpdate {
                subscription_id: 1,
                bytes: 500,
            }],
            NOW + 3,
        )
        .await
        .unwrap();
    let overage = store.quota_overage(1).await.unwrap();
    assert_eq!(overage.get(&0), Some(&(GB + 600)));

    let loaded = store.load_subscription(1).await.unwrap().unwrap();
    assert_eq!(loaded.subscription.estimated_remaining_bytes(), Some(0));
    assert_eq!(
        store.subscription_last_usage(1).await.unwrap(),
        Some(NOW + 3)
    );

    // A zero-byte report must not refresh last usage.
    store
        .apply_reports(
            &[ReportUpdate {
                subscription_id: 1,
                bytes: 0,
            }],
            NOW + 4,
        )
        .await
        .unwrap();
    assert_eq!(
        store.subscription_last_usage(1).await.unwrap(),
        Some(NOW + 3)
    );
    let summary = store
        .list_subscriptions(10)
        .await
        .unwrap()
        .into_iter()
        .find(|item| item.id == 1)
        .unwrap();
    assert_eq!(summary.last_usage_at, Some(NOW + 3));
}

#[sqlx::test]
async fn tick_due_advances_only_due_subscriptions(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let mut subscription = Subscription::new(1);
    subscription.activate(nightly(10, 720), NOW).unwrap();
    store
        .save_subscription(&subscription, 1, NOW)
        .await
        .unwrap();

    assert!(store.tick_due(NOW + 1, 10).await.unwrap().is_empty());

    let open = NOW + 14 * 3600 + 1800;
    let changed = store.tick_due(open, 10).await.unwrap();
    assert_eq!(changed.len(), 1);
    assert!(changed[0].subscription.active().is_some());
    assert_eq!(
        changed[0].subscription.estimated_remaining_bytes(),
        Some(10 * GB)
    );
    assert_eq!(changed[0].control_version, 2);

    // The next event is the window close; it is not due yet.
    assert!(store.tick_due(open, 10).await.unwrap().is_empty());
}

#[sqlx::test]
async fn changes_emit_cross_process_notifications(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let mut listener = store.listener().await.unwrap();

    let mut subscription = Subscription::new(1);
    subscription.activate(quota(1, 720, 0), NOW).unwrap();
    store
        .save_subscription(&subscription, 1, NOW)
        .await
        .unwrap();

    let notification = tokio::time::timeout(Duration::from_secs(2), listener.recv())
        .await
        .expect("notification timed out")
        .unwrap();
    assert_eq!(notification.channel(), SUBSCRIPTION_CHANNEL);
    assert_eq!(notification.payload(), "1:1");

    store
        .upsert_node(nid(5), "token", [5u8; 32], NOW)
        .await
        .unwrap();
    store
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "wg-main".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({"interface": {"private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM="}}),
                enabled: true,
                nodes: vec![nid(5).to_string()],
                users: vec![],
            },
            NOW,
        )
        .await
        .unwrap();
    let notification = tokio::time::timeout(Duration::from_secs(2), listener.recv())
        .await
        .expect("node sync notification timed out")
        .unwrap();
    assert_eq!(notification.channel(), NODE_SYNC_CHANNEL);
    assert_eq!(notification.payload(), nid(5).to_string());

    store.set_node_revoked(nid(5), true).await.unwrap();
    let notification = tokio::time::timeout(Duration::from_secs(2), listener.recv())
        .await
        .expect("node session invalidation timed out")
        .unwrap();
    assert_eq!(notification.channel(), NODE_SESSION_CHANNEL);
    assert_eq!(notification.payload(), nid(5).to_string());
}

#[sqlx::test]
async fn concurrent_bootstrap_has_one_winner(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let key = key();
    map_voucher_product(&store, 0, 1).await;
    let token = token(&key, NOW, 0, 77, &quota(10, 720, 0), 24);
    let mut tasks = Vec::new();

    for _ in 0..8 {
        let store = store.clone();
        let key = key.clone();
        let token = token.clone();
        tasks.push(tokio::spawn(async move {
            store
                .redeem(&key, &token, RedeemTarget::Bootstrap, NOW)
                .await
        }));
    }

    let mut bootstrapped = 0;
    let mut already = 0;
    for task in tasks {
        match task.await.unwrap().unwrap().outcome {
            RedeemOutcome::Bootstrapped => bootstrapped += 1,
            RedeemOutcome::AlreadyRedeemed => already += 1,
            RedeemOutcome::ToppedUp => panic!("unexpected top-up"),
        }
    }
    assert_eq!(bootstrapped, 1);
    assert_eq!(already, 7);
    let loaded = store.load_all().await.unwrap();
    assert_eq!(loaded.subscriptions.len(), 1);
    assert_eq!(loaded.subscriptions[0].subscription.quotas().len(), 1);
}

#[sqlx::test]
async fn fixed_billing_mutates_quota_zero_in_place(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let mut subscription = Subscription::new(1);
    subscription.activate(quota(10, 720, 0), NOW).unwrap();
    subscription.charge(GB);
    let original_expiry = subscription.quota(0).unwrap().terms().expires_at;
    store
        .insert_subscription(&subscription, 1, NOW)
        .await
        .unwrap();

    assert_eq!(
        store.subscription_billing_mode(1).await.unwrap(),
        Some(BillingMode::Stacked)
    );
    let switched = store
        .set_billing_mode(1, BillingMode::Fixed, NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(switched.control_version, 2);
    assert_eq!(
        store.subscription_billing_mode(1).await.unwrap(),
        Some(BillingMode::Fixed)
    );

    let updated = store
        .set_fixed_quota(1, Some(Some(2 * GB)), None, NOW + 1)
        .await
        .unwrap()
        .unwrap();
    let current = updated.subscription.quota(0).unwrap();
    assert_eq!(current.used_bytes(), GB);
    assert_eq!(current.remaining_bytes(), Some(GB));
    assert_eq!(current.terms().bytes, Some(2 * GB));
    assert_eq!(current.terms().expires_at, original_expiry);
    let loaded = store.load_subscription(1).await.unwrap().unwrap();
    assert_eq!(loaded.subscription.quota(0).unwrap().used_bytes(), GB);
    assert_eq!(
        loaded.subscription.quota(0).unwrap().remaining_bytes(),
        Some(GB)
    );

    let error = store
        .activate(1, quota(1, 10, 1), NOW + 2)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        StoreError::Billing(BillingError::FixedBillingNoStacking)
    ));

    let shrunk = store
        .set_fixed_quota(1, Some(Some(GB / 2)), None, NOW + 2)
        .await
        .unwrap()
        .unwrap();
    let current = shrunk.subscription.quota(0).unwrap();
    assert_eq!(current.remaining_bytes(), Some(0));
    assert!(current.exhausted());
    assert_eq!(current.used_bytes(), GB);

    let unlimited = store
        .set_fixed_quota(1, Some(None), Some(None), NOW + 3)
        .await
        .unwrap()
        .unwrap();
    let current = unlimited.subscription.quota(0).unwrap();
    assert_eq!(current.terms().bytes, None);
    assert_eq!(current.remaining_bytes(), None);
    assert_eq!(current.terms().expires_at, None);
    assert!(!current.exhausted());
}
