//! Postgres store tests. Each test gets a fresh migrated database from
//! `#[sqlx::test]`.

use std::time::Duration;

use serde_json::json;
use sheed::muv::MasterKey;
fn nid(n: u128) -> sheed::id::Id {
    sheed::id::Id::from(n)
}

use sheed::billing::{BillingError, GB, Quota, Subscription};
use sheed::store::{
    AccessGroupInput, InboundInput, InboundUserInput, JournalAppend, ListenerGroupInput,
    MetricRollupRow, NODE_SESSION_CHANNEL, NODE_SYNC_CHANNEL, NodeIngestInput, NotificationCursor,
    NotificationFilter, NotificationInput, OutboundInput, PgStore, ProvisioningTemplateInput,
    RedeemOutcome, RedeemTarget, ReportApply, ReportUpdate, RequestContext, SUBSCRIPTION_CHANNEL,
    StoreError, with_request_context,
};

const NOW: u64 = sheed::muv::FIXED_EPOCH + 1_000_000;

fn key() -> MasterKey {
    MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(17)))
}

fn quota(gb: u32, hours: u16, priority: u8) -> Quota {
    Quota {
        gb,
        schedule: None,
        duration_h: hours,
        device_limit: 0,
        priority,
        burnable: true,
    }
}

fn nightly(gb: u32, hours: u16) -> Quota {
    Quota {
        gb,
        schedule: Some(sheed::billing::Schedule {
            tz_offset_15m: 14,
            days: 0x7f,
            start_slot: 8,
            end_slot: 28,
        }),
        duration_h: hours,
        device_limit: 0,
        priority: 0,
        burnable: true,
    }
}

fn token(
    key: &MasterKey,
    created_at: u64,
    provider_id: u16,
    order_id: u32,
    quota: &Quota,
    expiry_hr: u16,
) -> String {
    let payload = sheed::muv::VoucherPayload {
        contract_id: sheed::billing::CONTRACT_ID,
        created_ts: sheed::muv::created_ts_at(created_at).unwrap(),
        expiry_hr,
        provider_id,
        product_id: 1,
        order_id,
        order_opts: quota.encode().unwrap(),
    };
    sheed::muv::issue(key, &payload).unwrap()
}

async fn map_voucher_product(store: &PgStore, provider_id: u16, product_id: u16) -> String {
    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: format!("voucher-{provider_id}-{product_id}"),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![],
                outbound_ids: vec![],
            },
            NOW,
        )
        .await
        .unwrap();
    store
        .set_voucher_product(provider_id, product_id, &group.access_group_id, NOW)
        .await
        .unwrap();
    group.access_group_id
}

fn subscription() -> Subscription {
    let mut subscription = Subscription::new(7);
    subscription.activate(quota(10, 720, 0), NOW).unwrap();
    subscription.charge(GB);
    subscription
}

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
            assert_eq!(applied.subscription.estimated_remaining_bytes(), GB - 100);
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
            assert_eq!(applied.subscription.estimated_remaining_bytes(), 0);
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
    assert_eq!(loaded.subscription.estimated_remaining_bytes(), 0);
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
    assert_eq!(changed[0].subscription.estimated_remaining_bytes(), 10 * GB);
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
                settings: serde_json::json!({"interface": {"private_key": "key"}}),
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
async fn node_auth_binds_token_and_certificate(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let fingerprint = [7u8; 32];
    store
        .upsert_node(nid(5), "secret", fingerprint, NOW)
        .await
        .unwrap();
    assert!(
        store
            .authenticate_node(nid(5), "secret", &fingerprint)
            .await
            .unwrap()
    );
    assert!(
        !store
            .authenticate_node(nid(5), "wrong", &fingerprint)
            .await
            .unwrap()
    );
    assert!(
        !store
            .authenticate_node(nid(5), "secret", &[8u8; 32])
            .await
            .unwrap()
    );
    assert!(
        !store
            .authenticate_node(nid(6), "secret", &fingerprint)
            .await
            .unwrap()
    );

    store.set_node_revoked(nid(5), true).await.unwrap();
    assert!(
        !store
            .authenticate_node(nid(5), "secret", &fingerprint)
            .await
            .unwrap()
    );

    // Re-provisioning rotates the token and clears revocation.
    store
        .upsert_node(nid(5), "new-token", fingerprint, NOW + 1)
        .await
        .unwrap();
    assert!(
        store
            .authenticate_node(nid(5), "new-token", &fingerprint)
            .await
            .unwrap()
    );
    assert!(
        !store
            .authenticate_node(nid(5), "secret", &fingerprint)
            .await
            .unwrap()
    );
}

#[sqlx::test]
async fn panel_admin_lifecycle_and_owner_protection(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let owner = store
        .create_owner("root", "correct horse battery staple", NOW)
        .await
        .unwrap();

    let scopes = vec![
        "subscriptions.read".to_owned(),
        "nodes.read".to_owned(),
        "system.read".to_owned(),
    ];
    let admin = store
        .create_panel_admin("ops", "ops-password", &scopes, &[], NOW)
        .await
        .unwrap();
    assert_eq!(admin.username, "ops");
    assert_eq!(admin.role, "admin");
    assert_eq!(admin.permissions, scopes);
    assert!(!admin.disabled);

    let login = store
        .verify_login("ops", "ops-password")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(login.user_id, admin.admin_id);
    assert_eq!(login.role, "admin");
    assert_eq!(login.permissions, scopes);

    let token = store
        .create_api_key(admin.admin_id, "ops-cli", "", None, None, NOW, None)
        .await
        .unwrap()
        .0;
    assert!(
        store
            .authenticate_api_token(&token)
            .await
            .unwrap()
            .is_some()
    );

    let narrowed = vec!["subscriptions.read".to_owned()];
    let updated = store
        .update_panel_admin(admin.admin_id, Some(&narrowed), None, Some(false))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.permissions, narrowed);

    // A password reset revokes every existing token for the account.
    assert!(
        store
            .reset_panel_admin_password(admin.admin_id, "ops-password-2", NOW + 1)
            .await
            .unwrap()
    );
    assert!(
        store
            .authenticate_api_token(&token)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .verify_login("ops", "ops-password-2")
            .await
            .unwrap()
            .is_some()
    );

    let disabled = store
        .update_panel_admin(admin.admin_id, None, None, Some(true))
        .await
        .unwrap()
        .unwrap();
    assert!(disabled.disabled);
    assert!(
        store
            .verify_login("ops", "ops-password-2")
            .await
            .unwrap()
            .is_none()
    );

    // The single owner cannot be modified or deleted through these methods.
    assert!(
        store
            .update_panel_admin(owner.user_id, Some(&narrowed), None, Some(true))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !store
            .reset_panel_admin_password(owner.user_id, "new-owner-password", NOW + 2)
            .await
            .unwrap()
    );
    assert!(!store.delete_panel_admin(owner.user_id).await.unwrap());

    assert!(store.delete_panel_admin(admin.admin_id).await.unwrap());
    assert!(store.panel_admin(admin.admin_id).await.unwrap().is_none());
}

#[sqlx::test]
async fn subscription_page_templates_and_overrides(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool.clone());
    sqlx::query(
        "INSERT INTO subscriptions (id, user_id, control_version, state, updated_at)
         VALUES (1, 1, 1, $1, $2)",
    )
    .bind(vec![0u8])
    .bind(NOW as i64)
    .execute(&pool)
    .await
    .unwrap();

    let defaults = store.subscription_page_settings().await.unwrap();
    assert_eq!(defaults.default_template_id, None);
    assert_eq!(defaults.settings, json!({}));

    let first = store
        .create_subscription_template(
            "Default",
            "The default page",
            "<h1>{{ name }}</h1>",
            true,
            NOW,
        )
        .await
        .unwrap();
    let second = store
        .create_subscription_template("Alt", "", "<h1>alt</h1>", false, NOW)
        .await
        .unwrap();
    assert_eq!(store.subscription_templates().await.unwrap().len(), 2);

    let updated = store
        .update_subscription_template(
            &second.template_id,
            Some("Alternative"),
            Some("second page"),
            None,
            Some(true),
            NOW + 1,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.name, "Alternative");
    assert_eq!(updated.description, "second page");
    assert!(updated.enabled);

    let settings = json!({"title": "Example", "support_url": "https://example.test"});
    let page = store
        .update_subscription_page_settings(Some(&first.template_id), Some(&settings), NOW + 2)
        .await
        .unwrap();
    assert_eq!(
        page.default_template_id.as_deref(),
        Some(first.template_id.as_str())
    );
    assert_eq!(page.settings, settings);

    let override_settings = json!({"title": "Override"});
    let user_page = store
        .set_subscription_user_page(
            1,
            Some(&second.template_id),
            Some(&override_settings),
            NOW + 3,
        )
        .await
        .unwrap();
    assert_eq!(
        user_page.template_id.as_deref(),
        Some(second.template_id.as_str())
    );
    assert_eq!(
        store
            .subscription_user_page(1)
            .await
            .unwrap()
            .unwrap()
            .settings,
        override_settings
    );

    let cleared = store
        .set_subscription_user_page(1, Some(""), None, NOW + 4)
        .await
        .unwrap();
    assert_eq!(cleared.template_id, None);
    assert_eq!(cleared.settings, override_settings);

    assert!(
        store
            .delete_subscription_template(&second.template_id)
            .await
            .unwrap()
    );
    assert!(
        store
            .delete_subscription_template(&first.template_id)
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .subscription_page_settings()
            .await
            .unwrap()
            .default_template_id,
        None
    );
    assert!(store.delete_subscription_user_page(1).await.unwrap());
    assert!(store.subscription_user_page(1).await.unwrap().is_none());
}

#[sqlx::test]
async fn owner_login_and_api_keys(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    assert!(!store.owner_exists().await.unwrap());

    let owner = store
        .create_owner("root", "correct horse battery staple", NOW)
        .await
        .unwrap();
    assert!(store.owner_exists().await.unwrap());
    assert_eq!(owner.role, "owner");
    assert!(owner.permissions.iter().any(|permission| permission == "*"));

    // Only one owner is allowed.
    assert!(matches!(
        store.create_owner("second", "password", NOW).await,
        Err(StoreError::Conflict(_)) | Err(StoreError::Sqlx(_))
    ));

    let login = store
        .verify_login("root", "correct horse battery staple")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(login.user_id, owner.user_id);
    assert!(store.verify_login("root", "wrong").await.unwrap().is_none());

    let token = store
        .create_api_key(owner.user_id, "cli", "", None, None, NOW, None)
        .await
        .unwrap()
        .0;
    let principal = store.authenticate_api_token(&token).await.unwrap().unwrap();
    assert_eq!(principal.user_id, owner.user_id);
    assert_eq!(principal.role, "owner");
    assert_eq!(principal.permissions, vec!["*"]);

    let scopes = vec!["subscriptions.read".to_owned(), "api_keys.read".to_owned()];
    let (restricted, restricted_key) = store
        .create_api_key(
            owner.user_id,
            "restricted",
            "read only",
            Some(&scopes),
            None,
            NOW,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        restricted_key.permissions.as_deref(),
        Some(scopes.as_slice())
    );
    let restricted_principal = store
        .authenticate_api_token(&restricted)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(restricted_principal.permissions, scopes);

    let (own_only, _) = store
        .create_api_key(
            owner.user_id,
            "own-only",
            "",
            Some(&[]),
            Some(&["subscriptions.read".to_owned()]),
            NOW,
            None,
        )
        .await
        .unwrap();
    let own_principal = store
        .authenticate_api_token(&own_only)
        .await
        .unwrap()
        .unwrap();
    assert!(own_principal.permissions.is_empty());
    assert_eq!(own_principal.own_permissions, vec!["subscriptions.read"]);

    let updated_key = store
        .update_api_key(
            restricted_key.key_id,
            Some("renamed"),
            Some("updated"),
            Some(Some(&["nodes.read".to_owned()])),
            None,
            Some(None),
            Some(true),
            NOW + 2,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated_key.name, "renamed");
    assert_eq!(updated_key.description, "updated");
    assert_eq!(updated_key.permissions, Some(vec!["nodes.read".to_owned()]));
    assert!(updated_key.revoked);
    assert_eq!(updated_key.expires_at, None);
    assert!(
        store
            .authenticate_api_token(&restricted)
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.delete_api_key(restricted_key.key_id).await.unwrap());
    assert!(
        store
            .api_key(restricted_key.key_id)
            .await
            .unwrap()
            .is_none()
    );

    let session = store
        .create_panel_session(owner.user_id, "login", NOW)
        .await
        .unwrap();
    assert!(
        store
            .authenticate_api_token(&session)
            .await
            .unwrap()
            .is_some()
    );
    let listed = store.list_api_keys(owner.user_id, false).await.unwrap();
    assert_eq!(listed.len(), 2);
    assert!(listed.iter().any(|key| key.name == "cli"));

    let expired = store
        .create_api_key(owner.user_id, "expired", "", None, None, NOW, Some(1))
        .await
        .unwrap()
        .0;
    assert!(
        store
            .authenticate_api_token(&expired)
            .await
            .unwrap()
            .is_none()
    );

    assert!(store.revoke_api_token(&token).await.unwrap());
    assert!(
        store
            .authenticate_api_token(&token)
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test]
async fn subscription_insert_list_and_counts(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    assert!(matches!(
        store
            .insert_subscription(&Subscription::new(1), 1, NOW)
            .await,
        Err(StoreError::Conflict(_))
    ));

    let list = store.list_subscriptions(10).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, 1);
    assert_eq!(list[0].access_group_id, None);
    assert_eq!(store.count_subscriptions().await.unwrap(), 1);
}

#[sqlx::test]
async fn node_summaries_are_listed(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    store
        .upsert_node(nid(5), "token", [9u8; 32], NOW)
        .await
        .unwrap();
    let nodes = store.list_nodes().await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].id, nid(5));
    assert!(!nodes[0].revoked);
    assert_eq!(nodes[0].cert_fingerprint, hex::encode([9u8; 32]));
    assert_eq!(store.count_nodes().await.unwrap(), 1);
}

#[sqlx::test]
async fn inbounds_roundtrip_and_reassign(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    for node in [5u128, 6] {
        store
            .upsert_node(nid(node), "token", [node as u8; 32], NOW)
            .await
            .unwrap();
    }
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();

    let first = store
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "wg-main".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({
                    "interface": { "private_key": "key", "address": "10.66.0.1/24" }
                }),
                enabled: true,
                nodes: vec![nid(5).to_string()],
                users: vec![InboundUserInput {
                    subscription_id: 1,
                    credentials: serde_json::json!({
                        "public_key": "peer",
                        "allowed_ips": "10.66.0.2/32"
                    }),
                    enabled: true,
                }],
            },
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(first.generation, 1);
    assert_eq!(first.nodes, vec![nid(5).to_string()]);
    assert_eq!(first.users.len(), 1);
    assert_eq!(store.inbounds_for_node(nid(5)).await.unwrap().len(), 1);
    assert!(store.inbounds_for_node(nid(6)).await.unwrap().is_empty());

    let disabled = store
        .set_inbound_enabled(&first.id, false, NOW + 1)
        .await
        .unwrap();
    assert!(!disabled.enabled);
    assert_eq!(disabled.generation, 2);

    let moved = store
        .set_inbound_nodes(&first.id, &[nid(6).to_string()], NOW + 2)
        .await
        .unwrap();
    assert_eq!(moved.nodes, vec![nid(6).to_string()]);
    assert!(store.inbounds_for_node(nid(5)).await.unwrap().is_empty());
    assert_eq!(store.inbounds_for_node(nid(6)).await.unwrap().len(), 1);

    store.delete_inbound(&first.id).await.unwrap();
    assert!(store.list_inbounds().await.unwrap().is_empty());
}

#[sqlx::test]
async fn outbounds_packages_and_subscription_routes_roundtrip(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    store
        .upsert_node(nid(5), "token", [5u8; 32], NOW)
        .await
        .unwrap();
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    store.save_assignment(nid(5), 1).await.unwrap();

    let inbound = store
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "wg-main".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({"interface": {"private_key": "key"}}),
                enabled: true,
                nodes: vec![nid(5).to_string()],
                users: vec![],
            },
            NOW,
        )
        .await
        .unwrap();

    let direct = store
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![nid(5).to_string()],
            },
            NOW,
        )
        .await
        .unwrap();
    let tunnel = store
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "wg-eu".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({"interface": {"private_key": "egress"}}),
                enabled: true,
                nodes: vec![nid(5).to_string()],
            },
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(store.outbounds_for_node(nid(5)).await.unwrap().len(), 2);
    assert_eq!(direct.generation, 1);

    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "tier-a access".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![inbound.id.clone()],
                outbound_ids: vec![direct.id.clone()],
            },
            NOW,
        )
        .await
        .unwrap();
    let template = store
        .upsert_provisioning_template(
            ProvisioningTemplateInput {
                template_id: None,
                access_group_id: group.access_group_id.clone(),
                name: "tier-a".into(),
                description: "WireGuard and direct".into(),
                enabled: true,
                quota_gb: 10,
                duration_h: 720,
                device_limit: 3,
                burnable: true,
            },
            NOW,
        )
        .await
        .unwrap();

    let applied = store
        .apply_provisioning_template(1, &template.template_id, "template-token", NOW)
        .await
        .unwrap();
    assert_eq!(applied.access_group_id, group.access_group_id);
    assert_eq!(applied.quota_id, Some(0));
    let access = store.subscription_access(1).await.unwrap();
    assert!(access.fwmark >= 1000);
    assert_eq!(access.access_group_id, Some(group.access_group_id.clone()));
    assert_eq!(access.inbound_ids, vec![inbound.id.clone()]);
    assert_eq!(access.outbound_ids, vec![direct.id.clone()]);

    let access = store
        .set_subscription_route(1, None, &direct.id, NOW)
        .await
        .unwrap();
    assert_eq!(access.routes.len(), 1);
    assert_eq!(access.routes[0].inbound_id, None);
    assert_eq!(access.routes[0].outbound_id, direct.id);

    let access = store
        .set_subscription_route(1, Some(&inbound.id), &tunnel.id, NOW)
        .await
        .unwrap();
    assert_eq!(access.routes.len(), 2);
    assert!(
        access
            .routes
            .iter()
            .any(|route| route.inbound_id.as_deref() == Some(&inbound.id)
                && route.outbound_id == tunnel.id)
    );

    let routes = store.routes_for_node(nid(5)).await.unwrap();
    assert!(routes.iter().any(|route| {
        route.subscription_id == 1
            && route.inbound_id.as_deref() == Some(&inbound.id)
            && route.outbound_id == tunnel.id
            && route.outbound_enabled
    }));

    // Deleting the template does not change the subscription's access group.
    store
        .delete_provisioning_template(&template.template_id)
        .await
        .unwrap();
    let kept = store.subscription_access(1).await.unwrap();
    assert_eq!(kept.access_group_id, Some(group.access_group_id.clone()));
    assert_eq!(kept.inbound_ids, vec![inbound.id.clone()]);
    assert_eq!(kept.outbound_ids, vec![direct.id.clone()]);

    // Replacing the access group prunes routes the new group does not allow.
    let next_group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "tier-b access".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![inbound.id.clone()],
                outbound_ids: vec![tunnel.id.clone()],
            },
            NOW + 1,
        )
        .await
        .unwrap();
    let access = store
        .set_subscription_access_group(1, &next_group.access_group_id, None, NOW + 1)
        .await
        .unwrap();
    assert_eq!(access.access_group_id, Some(next_group.access_group_id));
    assert_eq!(access.outbound_ids, vec![tunnel.id.clone()]);
    assert_eq!(access.routes.len(), 1);
    assert_eq!(access.routes[0].outbound_id, tunnel.id);

    let updated = store
        .set_outbound_enabled(&direct.id, false, NOW + 1)
        .await
        .unwrap();
    assert!(!updated.enabled);
    assert_eq!(updated.generation, 2);

    store.delete_outbound(&tunnel.id).await.unwrap();
    let access = store.subscription_access(1).await.unwrap();
    assert!(
        access
            .routes
            .iter()
            .all(|route| route.outbound_id != tunnel.id)
    );
    assert!(access.outbound_ids.iter().all(|id| id != &tunnel.id));
}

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
            request_id: Some("req-devices-1".into()),
            actor: Some("root".into()),
            ..RequestContext::default()
        },
        store.set_active_devices(1, 2, NOW + 1),
    )
    .await
    .unwrap();

    let notification = tokio::time::timeout(std::time::Duration::from_secs(3), listener.recv())
        .await
        .expect("device notification timed out")
        .unwrap();
    assert_eq!(notification.channel(), SUBSCRIPTION_CHANNEL);
    assert_eq!(
        notification.payload(),
        "1:2:req-devices-1",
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
    let store = PgStore::from_pool(pool);
    let input = NotificationInput {
        scope: "subscription".into(),
        kind: "subscription.devices_set".into(),
        severity: "info".into(),
        title: "Subscription #7 devices set".into(),
        body: Some("2 devices".into()),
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
            Some("subscription.devices_set"),
            "https://example.com/hook",
            Some("secret"),
            NOW,
        )
        .await
        .unwrap();
    assert!(hook.enabled);
    let hooks = store
        .enabled_notification_hooks("subscription", "subscription.devices_set")
        .await
        .unwrap();
    assert_eq!(hooks.len(), 1);
    assert!(hooks[0].secret.is_some());
    assert!(
        store
            .enabled_notification_hooks("panel", "subscription.devices_set")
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
async fn node_metrics_are_deduplicated_and_rolled_up(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool.clone());
    let row = |minute: u64, metric: &str, value: u64| MetricRollupRow {
        node_id: nid(7),
        boot_id: "boot-1".into(),
        minute,
        scope: "route".into(),
        key: "1000000".into(),
        metric: metric.into(),
        value,
    };
    let rows = vec![
        row(100, "rx_bytes", 10),
        row(100, "tx_bytes", 20),
        row(101, "rx_bytes", 30),
    ];
    store.insert_node_metrics(&rows, 1_000).await.unwrap();
    let mut replay = rows.clone();
    replay[0].value = 11;
    store.insert_node_metrics(&replay, 1_001).await.unwrap();

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM node_metrics_1m")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 3);
    let value: i64 = sqlx::query_scalar(
        "SELECT value FROM node_metrics_1m WHERE minute = 100 AND metric = 'rx_bytes'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(value, 11);

    store.rollup_node_metrics_5m(0, 200, 2_000).await.unwrap();
    let rolled: (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), MAX(value) FROM node_metrics_5m WHERE metric = 'rx_bytes'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rolled, (1, 30));

    store.rollup_node_metrics_1h(0, 200, 2_000).await.unwrap();
    let hourly: i64 =
        sqlx::query_scalar("SELECT value FROM node_metrics_1h WHERE metric = 'rx_bytes'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(hourly, 30);
    assert_eq!(
        store.latest_node_metrics_5m_bucket().await.unwrap(),
        Some(100)
    );
    assert_eq!(
        store.latest_node_metrics_1h_bucket().await.unwrap(),
        Some(60)
    );
}

#[sqlx::test]
async fn subscription_routes_use_the_subscription_access_group(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool.clone());
    store
        .upsert_node(nid(5), "token", [5u8; 32], NOW)
        .await
        .unwrap();
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    store.save_assignment(nid(5), 1).await.unwrap();

    let direct = store
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![nid(5).to_string()],
            },
            NOW,
        )
        .await
        .unwrap();
    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "vip access".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![],
                outbound_ids: vec![direct.id.clone()],
            },
            NOW,
        )
        .await
        .unwrap();
    let template = store
        .upsert_provisioning_template(
            ProvisioningTemplateInput {
                template_id: None,
                access_group_id: group.access_group_id,
                name: "vip".into(),
                description: String::new(),
                enabled: true,
                quota_gb: 1,
                duration_h: 0,
                device_limit: 0,
                burnable: false,
            },
            NOW,
        )
        .await
        .unwrap();
    store
        .apply_provisioning_template(1, &template.template_id, "vip-token", NOW)
        .await
        .unwrap();
    store
        .set_subscription_route(1, None, &direct.id, NOW)
        .await
        .unwrap();

    let routes = store.routes_for_node(nid(5)).await.unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].outbound_id, direct.id);
    assert_eq!(routes[0].subscription_id, 1);
    assert!(routes[0].outbound_enabled);
}

#[sqlx::test]
async fn revoking_a_grant_only_removes_provisioned_users(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    store
        .insert_subscription(&Subscription::new(2), 1, NOW)
        .await
        .unwrap();
    let inbound = store
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({"interface": {"address": "10.88.0.1/24"}}),
                enabled: true,
                nodes: vec![],
                users: vec![InboundUserInput {
                    subscription_id: 1,
                    credentials: serde_json::json!({
                        "public_key": "operator-key",
                        "allowed_ips": "10.88.0.2/32",
                    }),
                    enabled: true,
                }],
            },
            NOW,
        )
        .await
        .unwrap();

    let inserted = store
        .ensure_inbound_user(
            &inbound.id,
            2,
            &serde_json::json!({
                "public_key": "panel-key",
                "private_key": "panel-secret",
                "allowed_ips": "10.88.0.3/32",
            }),
            "grant-1",
            NOW,
        )
        .await
        .unwrap();
    assert!(inserted);
    assert_eq!(
        store
            .inbound_user_credentials(&inbound.id)
            .await
            .unwrap()
            .len(),
        2
    );

    // Admin-added rows survive; only grant-provisioned rows are removed.
    assert!(
        !store
            .delete_inbound_user(&inbound.id, 1, NOW)
            .await
            .unwrap()
    );
    assert!(
        store
            .delete_inbound_user(&inbound.id, 2, NOW)
            .await
            .unwrap()
    );
    let remaining = store.inbound_user_credentials(&inbound.id).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["public_key"], "operator-key");
}

#[sqlx::test]
async fn clearing_a_route_restores_the_default(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    let direct = store
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![],
            },
            NOW,
        )
        .await
        .unwrap();
    let inbound = store
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![],
                users: vec![],
            },
            NOW,
        )
        .await
        .unwrap();
    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "routes".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: std::slice::from_ref(&inbound.id).to_vec(),
                outbound_ids: std::slice::from_ref(&direct.id).to_vec(),
            },
            NOW,
        )
        .await
        .unwrap();
    store
        .set_subscription_access_group(1, &group.access_group_id, Some("token"), NOW)
        .await
        .unwrap();
    let access = store
        .set_subscription_route(1, None, &direct.id, NOW)
        .await
        .unwrap();
    assert_eq!(access.routes.len(), 1);
    let access = store
        .set_subscription_route(1, Some(&inbound.id), &direct.id, NOW)
        .await
        .unwrap();
    assert_eq!(access.routes.len(), 2);

    let access = store
        .delete_subscription_route(1, Some(&inbound.id), NOW)
        .await
        .unwrap();
    assert_eq!(access.routes.len(), 1);
    assert!(access.routes.iter().all(|route| route.inbound_id.is_none()));

    let access = store.delete_subscription_route(1, None, NOW).await.unwrap();
    assert!(access.routes.is_empty());
}

#[sqlx::test]
async fn inbound_outbound_health_lists_routed_outbounds(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    let inbound = store
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![],
                users: vec![InboundUserInput {
                    subscription_id: 1,
                    credentials: serde_json::json!({"allowed_ips": "10.66.0.2/32"}),
                    enabled: true,
                }],
            },
            NOW,
        )
        .await
        .unwrap();
    let outbound = store
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![],
            },
            NOW,
        )
        .await
        .unwrap();
    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: None,
                name: "direct".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![],
                outbound_ids: std::slice::from_ref(&outbound.id).to_vec(),
            },
            NOW,
        )
        .await
        .unwrap();
    store
        .set_subscription_access_group(1, &group.access_group_id, Some("token"), NOW)
        .await
        .unwrap();
    store
        .set_subscription_route(1, None, &outbound.id, NOW)
        .await
        .unwrap();

    let health = store.inbound_route_outbounds().await.unwrap();
    assert_eq!(
        health,
        vec![(inbound.id.clone(), outbound.id.clone(), true)]
    );

    store
        .set_outbound_enabled(&outbound.id, false, NOW)
        .await
        .unwrap();
    let health = store.inbound_route_outbounds().await.unwrap();
    assert_eq!(health, vec![(inbound.id, outbound.id, false)]);
}

#[sqlx::test]
async fn first_listener_group_keeps_the_inbound_port(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let node = nid(5);
    store
        .upsert_node(node, "token", [5u8; 32], NOW)
        .await
        .unwrap();
    let outbound = store
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node.to_string()],
            },
            NOW,
        )
        .await
        .unwrap();
    let inbound = store
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "ovpn".into(),
                protocol: "openvpn".into(),
                settings: serde_json::json!({
                    "port": 443,
                    "server": "10.8.0.0 255.255.255.0",
                }),
                enabled: true,
                nodes: vec![node.to_string()],
                users: Vec::new(),
            },
            NOW,
        )
        .await
        .unwrap();

    let groups = store
        .ensure_listener_groups(
            node,
            &[ListenerGroupInput {
                inbound_id: inbound.id.clone(),
                outbound_id: outbound.id.clone(),
                base_port: 443,
                base_address: Some("10.8.0.0/24".into()),
            }],
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].port, 443);
    assert_eq!(groups[0].address, "10.8.0.0/24");

    // Additional groups for the same inbound stay in the unprivileged range
    // and get a distinct subnet.
    let second = store
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "second".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node.to_string()],
            },
            NOW,
        )
        .await
        .unwrap();
    let groups = store
        .ensure_listener_groups(
            node,
            &[
                ListenerGroupInput {
                    inbound_id: inbound.id.clone(),
                    outbound_id: outbound.id.clone(),
                    base_port: 443,
                    base_address: Some("10.8.0.0/24".into()),
                },
                ListenerGroupInput {
                    inbound_id: inbound.id.clone(),
                    outbound_id: second.id.clone(),
                    base_port: 443,
                    base_address: Some("10.8.0.0/24".into()),
                },
            ],
            NOW,
        )
        .await
        .unwrap();
    let second_group = groups
        .iter()
        .find(|group| group.outbound_id == second.id)
        .unwrap();
    assert_eq!(second_group.port, 1024);
    assert_ne!(second_group.address, "10.8.0.0/24");
}

#[sqlx::test]
async fn node_ingest_queue_deduplicates_backpressures_and_drains(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let payload = serde_json::to_vec(&vec![JournalAppend::new(
        "node",
        "info",
        "queued diagnostic",
        NOW,
    )])
    .unwrap();
    let input = NodeIngestInput {
        node_id: "node-1".into(),
        boot_id: "spool-1".into(),
        first_seq: 1,
        last_seq: 1,
        kind: "log".into(),
        payload,
        records: 1,
        received_at: NOW,
    };
    assert!(store.enqueue_node_ingest(input.clone(), 10).await.unwrap());
    assert!(!store.enqueue_node_ingest(input.clone(), 10).await.unwrap());
    assert_eq!(store.node_ingest_backlog().await.unwrap(), 1);

    let error = store
        .enqueue_node_ingest(
            NodeIngestInput {
                first_seq: 2,
                last_seq: 2,
                ..input.clone()
            },
            1,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::Backpressure(_)));

    assert_eq!(
        store
            .process_node_ingest(10, NOW + 1)
            .await
            .unwrap()
            .batches,
        1
    );
    assert_eq!(store.node_ingest_backlog().await.unwrap(), 0);
    assert_eq!(
        store
            .process_node_ingest(10, NOW + 2)
            .await
            .unwrap()
            .batches,
        0
    );
    let (entries, _) = store
        .list_journal(Some("node"), None, None, None, None, None, None, 10, None)
        .await
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].message, "queued diagnostic");
}

#[sqlx::test]
async fn node_ingest_queue_applies_bounded_backpressure(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let payload = serde_json::to_vec(&vec![JournalAppend::new(
        "node",
        "info",
        "flood diagnostic",
        NOW,
    )])
    .unwrap();
    for seq in 1..=5 {
        let input = NodeIngestInput {
            node_id: "node-flood".into(),
            boot_id: "spool-flood".into(),
            first_seq: seq,
            last_seq: seq,
            kind: "log".into(),
            payload: payload.clone(),
            records: 1,
            received_at: NOW,
        };
        assert!(store.enqueue_node_ingest(input, 5).await.unwrap());
    }
    let refused = NodeIngestInput {
        node_id: "node-flood".into(),
        boot_id: "spool-flood".into(),
        first_seq: 6,
        last_seq: 6,
        kind: "log".into(),
        payload: payload.clone(),
        records: 1,
        received_at: NOW,
    };
    assert!(matches!(
        store.enqueue_node_ingest(refused.clone(), 5).await,
        Err(StoreError::Backpressure(_))
    ));
    assert_eq!(
        store.process_node_ingest(1, NOW + 1).await.unwrap().batches,
        1
    );
    assert!(store.enqueue_node_ingest(refused, 5).await.unwrap());
}

#[sqlx::test]
async fn metrics_ingest_is_staged_then_applied(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let payload = serde_json::to_vec(&json!({
        "node_id": nid(7).to_string(),
        "boot_id": "metrics-boot",
        "samples": [
            {"minute": 100, "scope": "route", "key": "1", "metric": "rx_bytes", "value": 10},
            {"minute": 100, "scope": "route", "key": "1", "metric": "tx_bytes", "value": 20}
        ]
    }))
    .unwrap();
    let input = NodeIngestInput {
        node_id: nid(7).to_string(),
        boot_id: String::new(),
        first_seq: 0,
        last_seq: 0,
        kind: "metrics".into(),
        payload,
        records: 2,
        received_at: NOW,
    };
    assert!(store.enqueue_node_ingest(input, 10).await.unwrap());
    assert_eq!(store.node_ingest_backlog().await.unwrap(), 1);
    let processed = store.process_node_ingest(10, NOW + 1).await.unwrap();
    assert_eq!(processed.batches, 1);
    assert!(processed.metrics_nodes.contains(&nid(7)));
    assert_eq!(store.node_ingest_backlog().await.unwrap(), 0);
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM node_metrics_1m WHERE node_id = $1 AND boot_id = 'metrics-boot'",
    )
    .bind(nid(7).to_string())
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(count, 2);
}

#[sqlx::test]
async fn ingest_flood_drains_in_bounded_batches(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let payload = serde_json::to_vec(&vec![JournalAppend::new(
        "node",
        "info",
        "flood entry",
        NOW,
    )])
    .unwrap();
    sqlx::query(
        "INSERT INTO node_ingest
             (node_id, boot_id, first_seq, last_seq, kind, payload, records, received_at)
         SELECT 'node-' || (g % 100), 'flood-' || g, g, g, 'log', $1, 1, $2
         FROM generate_series(1, 10000) AS g",
    )
    .bind(&payload)
    .bind(NOW as i64)
    .execute(store.pool())
    .await
    .unwrap();
    assert_eq!(store.node_ingest_backlog().await.unwrap(), 10_000);

    let mut processed = 0usize;
    for _ in 0..2000 {
        let result = store.process_node_ingest(16, NOW + 1).await.unwrap();
        if result.batches == 0 {
            break;
        }
        processed += result.batches;
    }
    assert_eq!(processed, 10_000);
    assert_eq!(store.node_ingest_backlog().await.unwrap(), 0);
}
