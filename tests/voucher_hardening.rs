//! Atomic voucher provisioning, repair, concurrency, and secret-redaction tests.

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{StatusCode, header};
use common::*;
use serde_json::json;
use sheed::billing::Quota;
use sheed::control::{Hello, MasterConfig, Message, PROTOCOL_VERSION};
use sheed::muv::MasterKey;
use sheed::panel::MasterService;
use sheed::store::PgStore;
use tower::ServiceExt;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn voucher(key: &MasterKey, provider_id: u16, product_id: u16, order_id: u32, gb: u32) -> String {
    let quota = Quota {
        gb,
        schedule: None,
        duration_h: 720,
        device_limit: 0,
        priority: 0,
        burnable: false,
    };
    let payload = sheed::muv::VoucherPayload {
        contract_id: sheed::billing::CONTRACT_ID,
        created_ts: sheed::muv::created_ts_at(now_secs()).unwrap(),
        expiry_hr: 24,
        provider_id,
        product_id,
        order_id,
        order_opts: quota.encode().unwrap(),
    };
    sheed::muv::issue(key, &payload).unwrap()
}

async fn setup_voucher_fixture(
    app: &axum::Router,
    token: &str,
    key: &MasterKey,
    order_id: u32,
) -> (String, String, String, String) {
    let _ = provision_node(app, token, NODE_ID, "11".repeat(32)).await;
    let (status, value) = action(
        app,
        token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "vpn.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

    let inbound_id = import_inbound_id(
        app,
        token,
        json!({
            "name": "voucher-wg",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": SERVER_KEY,
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    let outbound_id = import_direct_outbound(app, token).await;
    let (status, group) = action(
        app,
        token,
        "access_groups.import",
        json!({
            "name": "voucher-access",
            "description": "voucher access group",
            "enabled": true,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let access_group_id = group["access_group_id"].as_str().unwrap().to_owned();
    let (status, mapped) = action(
        app,
        token,
        "vouchers.products.set",
        json!({
            "provider_id": 0,
            "product_id": 1,
            "access_group_id": access_group_id,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mapped}");
    (
        inbound_id,
        outbound_id,
        access_group_id,
        voucher(key, 0, 1, order_id, 10),
    )
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[sqlx::test(migrations = "./migrations")]
async fn voucher_redemption_provisions_atomically_and_replay_repairs(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let key = key();
    let (inbound_id, outbound_id, group_id, voucher_token) =
        setup_voucher_fixture(&app, &token, &key, 1).await;

    let (status, redeemed) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": voucher_token }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{redeemed}");
    assert_eq!(redeemed["outcome"], "bootstrapped");
    let subscription_id = redeemed["subscription_id"].as_u64().unwrap();
    let subscription_url = redeemed["subscription_url"].as_str().unwrap().to_owned();
    assert_eq!(redeemed["access_group_id"], group_id);

    // Credentials and the default route commit with the redemption.
    assert!(
        store
            .inbound_user_subscription_ids(&inbound_id)
            .await
            .unwrap()
            .contains(&subscription_id)
    );
    let access = store.subscription_access(subscription_id).await.unwrap();
    assert_eq!(access.outbound_ids, vec![outbound_id.clone()]);
    assert_eq!(
        access
            .routes
            .iter()
            .map(|r| r.outbound_id.as_str())
            .collect::<Vec<_>>(),
        vec![outbound_id.as_str()]
    );
    let view = subscription_json_view(&app, &subscription_url).await;
    assert!(
        !view["profiles"].as_array().unwrap().is_empty(),
        "bootstrapped voucher must render a usable profile: {view}"
    );

    // The node policy carries the generated user and route.
    let node_id = sheed::id::parse(NODE_ID).unwrap();
    let mut service = MasterService::with_store(
        store.clone(),
        key.clone(),
        MasterConfig {
            require_node_auth: false,
            ..MasterConfig::default()
        },
    );
    let conn = service.connect();
    let out = service
        .handle(
            conn,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id,
                epoch: 7,
                software_version: "test".into(),
                auth_token: "node-secret".into(),
            }),
            now_secs(),
        )
        .await
        .unwrap();
    let policy = out
        .into_iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(*policy),
            _ => None,
        })
        .expect("node policy");
    Message::Policy(Box::new(policy.clone()))
        .validate()
        .expect("policy validation");
    let inbound = policy
        .inbounds
        .iter()
        .find(|inbound| inbound.id == inbound_id)
        .expect("voucher inbound in policy");
    assert!(
        inbound
            .users
            .iter()
            .any(|user| user.subscription_id == subscription_id && user.enabled),
        "{policy:?}"
    );
    assert!(policy.routes.iter().any(|route| {
        route.subscription_id == subscription_id && route.outbound_id == outbound_id
    }));

    // Simulate an interrupted/legacy redemption missing provisioning, then
    // replay the same voucher: it must repair idempotently.
    sqlx::query("DELETE FROM inbound_users WHERE subscription_id = $1")
        .bind(subscription_id as i64)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM subscription_routes WHERE subscription_id = $1")
        .bind(subscription_id as i64)
        .execute(&pool)
        .await
        .unwrap();
    let (status, replayed) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": voucher_token }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["outcome"], "already_redeemed");
    assert_eq!(replayed["subscription_id"], subscription_id);
    assert!(
        store
            .inbound_user_subscription_ids(&inbound_id)
            .await
            .unwrap()
            .contains(&subscription_id),
        "replay must repair missing inbound credentials"
    );
    assert!(
        store
            .subscription_access(subscription_id)
            .await
            .unwrap()
            .routes
            .iter()
            .any(|route| route.outbound_id == outbound_id),
        "replay must repair the missing default route"
    );
    let repaired_view = subscription_json_view(&app, &subscription_url).await;
    assert!(
        !repaired_view["profiles"].as_array().unwrap().is_empty(),
        "repair must restore a usable profile: {repaired_view}"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn concurrent_voucher_redemption_has_single_effect(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let key = key();
    let (inbound_id, outbound_id, _, voucher_token) =
        setup_voucher_fixture(&app, &token, &key, 2).await;

    let first_app = app.clone();
    let second_app = app.clone();
    let first_token = token.clone();
    let second_token = token.clone();
    let first_voucher = voucher_token.clone();
    let second_voucher = voucher_token;
    let (first, second) = tokio::join!(
        action(
            &first_app,
            &first_token,
            "vouchers.redeem",
            json!({ "token": first_voucher }),
        ),
        action(
            &second_app,
            &second_token,
            "vouchers.redeem",
            json!({ "token": second_voucher }),
        ),
    );
    assert_eq!(first.0, StatusCode::OK, "{first:?}");
    assert_eq!(second.0, StatusCode::OK, "{second:?}");
    let outcomes = [
        first.1["outcome"].as_str().unwrap(),
        second.1["outcome"].as_str().unwrap(),
    ];
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| **outcome == "bootstrapped")
            .count(),
        1,
        "{outcomes:?}"
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| **outcome == "already_redeemed")
            .count(),
        1,
        "{outcomes:?}"
    );
    let subscription_id = first.1["subscription_id"].as_u64().unwrap();
    assert_eq!(second.1["subscription_id"], subscription_id);
    let user_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM inbound_users WHERE inbound_id = $1 AND subscription_id = $2",
    )
    .bind(&inbound_id)
    .bind(subscription_id as i64)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(user_count, 1);
    let routes = store
        .subscription_access(subscription_id)
        .await
        .unwrap()
        .routes;
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].outbound_id, outbound_id);
}

#[sqlx::test(migrations = "./migrations")]
async fn voucher_and_subscription_tokens_stay_out_of_logs_journal_and_replicas(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let key = key();
    let (inbound_id, _, _, first_voucher) = setup_voucher_fixture(&app, &token, &key, 3).await;

    let (status, redeemed) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": first_voucher }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{redeemed}");
    let subscription_id = redeemed["subscription_id"].as_u64().unwrap();
    let subscription_url = redeemed["subscription_url"].as_str().unwrap().to_owned();
    let subscription_token = subscription_path(&subscription_url)
        .trim_start_matches("/sub/")
        .to_owned();
    assert!(!subscription_token.is_empty());

    // Exercise preview and top-up inputs that carry both secret tokens.
    let second_voucher = voucher(&key, 0, 1, 4, 5);
    let (status, previewed) = preview(
        &app,
        &token,
        "vouchers.redeem",
        json!({
            "token": second_voucher,
            "subscription_token": subscription_token,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{previewed}");
    let (status, topped) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({
            "token": second_voucher,
            "subscription_token": subscription_token,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{topped}");
    assert_eq!(topped["outcome"], "topped_up");

    // Token material must not be in the journal/action contexts.
    let (status, journal) = action(
        &app,
        &token,
        "journal.list",
        json!({ "source": "action", "limit": 200 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{journal}");
    let journal_text = journal.to_string();
    assert!(!journal_text.contains(&first_voucher), "{journal_text}");
    assert!(!journal_text.contains(&second_voucher), "{journal_text}");
    assert!(
        !journal_text.contains(&subscription_token),
        "{journal_text}"
    );

    // Raw subscription token must not enter replica snapshots; only its hash.
    let projection = store.replica_projection().await.unwrap();
    let payload = sheed::replica::encode_snapshot(&projection).unwrap();
    assert!(!contains_bytes(&payload, first_voucher.as_bytes()));
    assert!(!contains_bytes(&payload, second_voucher.as_bytes()));
    assert!(!contains_bytes(&payload, subscription_token.as_bytes()));
    assert!(
        projection
            .subscriptions
            .iter()
            .any(
                |subscription| subscription.subscription_id == subscription_id
                    && subscription.token_hash == sheed::replica::token_hash(&subscription_token)
            )
    );

    // Voucher tokens also never reach node control messages.
    let node_id = sheed::id::parse(NODE_ID).unwrap();
    let mut service = MasterService::with_store(
        store.clone(),
        key.clone(),
        MasterConfig {
            require_node_auth: false,
            ..MasterConfig::default()
        },
    );
    let conn = service.connect();
    let out = service
        .handle(
            conn,
            Message::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                node_id,
                epoch: 8,
                software_version: "test".into(),
                auth_token: "node-secret".into(),
            }),
            now_secs(),
        )
        .await
        .unwrap();
    let mut wire = Vec::new();
    for (_, message) in &out {
        let bytes = sheed::control::protocol::encode(message).unwrap();
        wire.extend_from_slice(&bytes);
    }
    assert!(!contains_bytes(&wire, first_voucher.as_bytes()));
    assert!(!contains_bytes(&wire, second_voucher.as_bytes()));
    assert!(!contains_bytes(&wire, subscription_token.as_bytes()));
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref()),
            _ => None,
        })
        .expect("policy");
    assert!(
        policy
            .inbounds
            .iter()
            .find(|inbound| inbound.id == inbound_id)
            .unwrap()
            .users
            .iter()
            .any(|user| user.subscription_id == subscription_id)
    );
}

async fn set_wireguard_pool(pool: &sqlx::PgPool, inbound_id: &str, address: &str) {
    sqlx::query(
        "UPDATE inbounds SET settings = $2::jsonb, updated_at = updated_at + 1 WHERE id = $1",
    )
    .bind(inbound_id)
    .bind(
        json!({"interface": {"private_key": SERVER_KEY, "address": address, "listen_port": 51820}})
            .to_string(),
    )
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn failed_provisioning_rolls_back_redemption_and_actions(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let key = key();
    let (inbound_id, outbound_id, group_id, voucher_token) =
        setup_voucher_fixture(&app, &token, &key, 10).await;
    let _ = create_empty_subscription(&app, &token, 1).await;
    let _ = create_empty_subscription(&app, &token, 2).await;

    // A real credential-generation failure aborts the whole redemption.
    set_wireguard_pool(&pool, &inbound_id, "10.66.0.1/16").await;
    let (status, failed) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": voucher_token }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{failed}");
    let redemptions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM redemptions WHERE provider_id = 0 AND order_id = 10",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        redemptions, 0,
        "failed redemption must not burn the voucher"
    );
    let routes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM subscription_routes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(routes, 0);
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM inbound_users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(users, 0);

    // set_access_group now provisions credentials/routes transactionally and
    // rolls back the group change on failure.
    let (status, failed) = action(
        &app,
        &token,
        "subscriptions.set_access_group",
        json!({ "subscription_id": 1, "access_group_id": group_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{failed}");
    assert_eq!(store.subscription_access_group(1).await.unwrap(), None);
    assert!(
        !store
            .inbound_user_subscription_ids(&inbound_id)
            .await
            .unwrap()
            .contains(&1)
    );

    // apply_template likewise commits Access Group, quota, credentials, and
    // route atomically.
    let (status, template) = action(
        &app,
        &token,
        "provisioning_templates.import",
        json!({
            "template_id": "atomic-template",
            "access_group_id": group_id,
            "name": "Atomic template",
            "description": "",
            "quota_gb": 10,
            "duration_h": 720,
            "device_limit": 0,
            "burnable": false,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    let (status, failed) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 2, "template_id": "atomic-template" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{failed}");
    assert_eq!(store.subscription_access_group(2).await.unwrap(), None);
    let (_, unchanged) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": 2 }),
    )
    .await;
    assert_eq!(unchanged["summary"]["quotas"], 0);

    // Fixing the inbound lets every operation retry cleanly.
    set_wireguard_pool(&pool, &inbound_id, "10.66.0.1/24").await;
    let (status, redeemed) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": voucher_token }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{redeemed}");
    let bootstrapped_id = redeemed["subscription_id"].as_u64().unwrap();

    let (status, assigned) = action(
        &app,
        &token,
        "subscriptions.set_access_group",
        json!({ "subscription_id": 1, "access_group_id": group_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{assigned}");
    let access = store.subscription_access(1).await.unwrap();
    assert_eq!(access.access_group_id.as_deref(), Some(group_id.as_str()));
    assert_eq!(
        access
            .routes
            .iter()
            .map(|r| r.outbound_id.as_str())
            .collect::<Vec<_>>(),
        vec![outbound_id.as_str()]
    );
    assert!(
        store
            .inbound_user_subscription_ids(&inbound_id)
            .await
            .unwrap()
            .contains(&1)
    );

    let (status, applied) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 2, "template_id": "atomic-template" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    let access = store.subscription_access(2).await.unwrap();
    assert_eq!(access.access_group_id.as_deref(), Some(group_id.as_str()));
    assert_eq!(access.routes.len(), 1);
    assert_eq!(access.routes[0].outbound_id, outbound_id);
    assert!(
        store
            .inbound_user_subscription_ids(&inbound_id)
            .await
            .unwrap()
            .contains(&2)
    );
    let (_, bootstrapped) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": bootstrapped_id }),
    )
    .await;
    assert_eq!(bootstrapped["summary"]["quotas"], 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn manual_protocols_need_no_generated_credentials(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let key = key();
    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;
    let (status, value) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "vpn.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let inbound_id = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "manual-l2tp",
            "protocol": "l2tp",
            "settings": {
                "port": 1701,
                "gateway": "10.10.0.1",
                "pool": "10.10.0.2-254"
            },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    let outbound_id = import_direct_outbound(&app, &token).await;
    let (status, group) = action(
        &app,
        &token,
        "access_groups.import",
        json!({
            "name": "manual",
            "description": "",
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let group_id = group["access_group_id"].as_str().unwrap().to_owned();
    let (status, mapped) = action(
        &app,
        &token,
        "vouchers.products.set",
        json!({ "provider_id": 0, "product_id": 9, "access_group_id": group_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mapped}");
    let token_value = voucher(&key, 0, 9, 30, 5);
    let (status, redeemed) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": token_value }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{redeemed}");
    let subscription_id = redeemed["subscription_id"].as_u64().unwrap();
    let store = PgStore::from_pool(pool.clone());
    assert!(
        !store
            .inbound_user_subscription_ids(&inbound_id)
            .await
            .unwrap()
            .contains(&subscription_id),
        "manual protocols intentionally skip generated credentials"
    );
    assert_eq!(
        store
            .subscription_access(subscription_id)
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn redeem_result_carries_consistent_access_and_token(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let key = key();
    let (_, _, group_id, voucher_token) = setup_voucher_fixture(&app, &token, &key, 40).await;
    let now = now_secs();
    let first = store
        .redeem(
            &key,
            &voucher_token,
            sheed::store::RedeemTarget::Bootstrap,
            now,
        )
        .await
        .unwrap();
    assert_eq!(first.access_group_id.as_deref(), Some(group_id.as_str()));
    let stored_token = store
        .subscription_token(first.subscription_id)
        .await
        .unwrap();
    assert_eq!(first.subscription_token, stored_token);
    assert!(first.subscription_token.is_some());

    let top_up = voucher(&key, 0, 1, 41, 5);
    let second = store
        .redeem(
            &key,
            &top_up,
            sheed::store::RedeemTarget::TopUp(first.subscription_id),
            now + 1,
        )
        .await
        .unwrap();
    assert_eq!(second.access_group_id.as_deref(), Some(group_id.as_str()));
    assert_eq!(second.subscription_token, first.subscription_token);
    assert_eq!(second.subscription.quotas().len(), 2);
}

#[sqlx::test(migrations = "./migrations")]
async fn voucher_exposure_is_admin_only_and_rate_limited(pool: sqlx::PgPool) {
    let (app, owner_token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let (status, admin) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "voucher-reader",
            "password": "voucher-reader-password",
            "permissions": ["subscriptions.read"],
            "own_permissions": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    let admin_id = admin["admin"]["admin_id"].as_u64().unwrap();
    let reader_token = store
        .create_api_key(admin_id, "reader", "", None, None, 1_800_000_000, None)
        .await
        .unwrap()
        .0;
    let (status, denied) = action(
        &app,
        &reader_token,
        "vouchers.redeem",
        json!({ "token": "not-a-voucher" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
    let (status, history) =
        action(&app, &reader_token, "vouchers.redemptions.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert_eq!(history["redemptions"].as_array().unwrap().len(), 0);

    // A dedicated limiter blocks failed redemption/preview attempts.
    let mut limited_state = state(pool.clone());
    limited_state.voucher_limiter = std::sync::Arc::new(std::sync::Mutex::new(
        sheed::panel::ratelimit::LoginLimiter::new(
            std::time::Duration::from_secs(60),
            2,
            std::time::Duration::from_secs(120),
        ),
    ));
    let limited = sheed::panel::api::router(limited_state);
    for _ in 0..2 {
        let (status, _) = action(
            &limited,
            &owner_token,
            "vouchers.redeem",
            json!({ "token": "not-a-voucher" }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, blocked) = action(
        &limited,
        &owner_token,
        "vouchers.redeem",
        json!({ "token": "not-a-voucher" }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{blocked}");
    assert_eq!(blocked["error"]["code"], "rate_limited");
    let (status, blocked_preview) = preview(
        &limited,
        &owner_token,
        "vouchers.redeem",
        json!({ "token": "not-a-voucher" }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{blocked_preview}");
}

#[sqlx::test(migrations = "./migrations")]
async fn voucher_redemption_history_lists_without_tokens(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let key = key();
    let (_, _, _, first_voucher) = setup_voucher_fixture(&app, &token, &key, 50).await;
    let (status, first) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": first_voucher }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let subscription_id = first["subscription_id"].as_u64().unwrap();
    let subscription_url = first["subscription_url"].as_str().unwrap().to_owned();
    let subscription_token = subscription_path(&subscription_url)
        .trim_start_matches("/sub/")
        .to_owned();
    let second_voucher = voucher(&key, 0, 1, 51, 5);
    let (status, second) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": second_voucher, "subscription_token": subscription_token }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["outcome"], "topped_up");

    let (status, page) = action(
        &app,
        &token,
        "vouchers.redemptions.list",
        json!({ "limit": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let items = page["redemptions"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["order_id"], 51);
    assert_eq!(items[0]["subscription_id"], subscription_id);
    let next_cursor = page["next_cursor"].as_u64().expect("next cursor");
    let page_text = page.to_string();
    assert!(!page_text.contains(&first_voucher));
    assert!(!page_text.contains(&second_voucher));
    assert!(!page_text.contains(&subscription_token));

    let (status, rest) = action(
        &app,
        &token,
        "vouchers.redemptions.list",
        json!({ "limit": 10, "cursor": next_cursor }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rest}");
    let items = rest["redemptions"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["order_id"], 50);
    assert!(rest["next_cursor"].is_null());

    let (status, filtered) = action(
        &app,
        &token,
        "vouchers.redemptions.list",
        json!({ "provider_id": 0, "subscription_id": subscription_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filtered}");
    assert_eq!(filtered["redemptions"].as_array().unwrap().len(), 2);
    let (status, empty) = action(
        &app,
        &token,
        "vouchers.redemptions.list",
        json!({ "provider_id": 7 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["redemptions"].as_array().unwrap().len(), 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn concurrent_distinct_subscriptions_get_unique_credentials(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let key = key();
    let (inbound_id, _, _, first_voucher) = setup_voucher_fixture(&app, &token, &key, 60).await;
    let second_voucher = voucher(&key, 0, 1, 61, 5);

    let first_app = app.clone();
    let second_app = app.clone();
    let first_token = token.clone();
    let second_token = token.clone();
    let (first, second) = tokio::join!(
        action(
            &first_app,
            &first_token,
            "vouchers.redeem",
            json!({ "token": first_voucher }),
        ),
        action(
            &second_app,
            &second_token,
            "vouchers.redeem",
            json!({ "token": second_voucher }),
        ),
    );
    assert_eq!(first.0, StatusCode::OK, "{first:?}");
    assert_eq!(second.0, StatusCode::OK, "{second:?}");
    let credentials = store.inbound_user_credentials(&inbound_id).await.unwrap();
    assert_eq!(credentials.len(), 2, "{credentials:?}");
    let addresses: std::collections::BTreeSet<_> = credentials
        .iter()
        .map(|value| {
            value
                .get("allowed_ips")
                .and_then(|value| value.as_str())
                .expect("wireguard address")
                .to_owned()
        })
        .collect();
    assert_eq!(addresses.len(), 2, "{credentials:?}");
}

#[sqlx::test(migrations = "./migrations")]
async fn batch_template_provisions_credentials_inside_transaction(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let key = key();
    let (inbound_id, outbound_id, group_id, _) =
        setup_voucher_fixture(&app, &token, &key, 70).await;
    let _ = create_empty_subscription(&app, &token, 101).await;
    let _ = create_empty_subscription(&app, &token, 102).await;
    let (status, template) = action(
        &app,
        &token,
        "provisioning_templates.import",
        json!({
            "template_id": "batch-atomic",
            "access_group_id": group_id,
            "name": "Batch atomic",
            "description": "",
            "quota_gb": 5,
            "duration_h": 720,
            "device_limit": 0,
            "burnable": false,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    let (status, applied) = action(
        &app,
        &token,
        "subscriptions.batch_apply_template",
        json!({
            "subscriptions": [101, 102],
            "template_id": "batch-atomic",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["applied"], 2);
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT subscription_id, credentials->>'allowed_ips'
         FROM inbound_users WHERE inbound_id = $1 ORDER BY subscription_id",
    )
    .bind(&inbound_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_ne!(rows[0].1, rows[1].1, "{rows:?}");
    for id in [101u64, 102] {
        let access = store.subscription_access(id).await.unwrap();
        assert_eq!(access.access_group_id.as_deref(), Some(group_id.as_str()));
        assert_eq!(access.routes.len(), 1);
        assert_eq!(access.routes[0].outbound_id, outbound_id);
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn voucher_history_is_scoped_for_own_data_admins(pool: sqlx::PgPool) {
    let (app, owner_token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let key = key();
    let (_, _, _, first_voucher) = setup_voucher_fixture(&app, &owner_token, &key, 80).await;
    let (status, admin) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "voucher-own-reader",
            "password": "voucher-own-reader-password",
            "permissions": ["vouchers.write"],
            "own_permissions": ["subscriptions.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    let admin_id = admin["admin"]["admin_id"].as_u64().unwrap();
    let admin_token = store
        .create_api_key(admin_id, "voucher-own", "", None, None, 1_800_000_000, None)
        .await
        .unwrap()
        .0;

    let (status, admin_redeemed) = action(
        &app,
        &admin_token,
        "vouchers.redeem",
        json!({ "token": first_voucher }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin_redeemed}");
    let admin_subscription = admin_redeemed["subscription_id"].as_u64().unwrap();
    let owner_voucher = voucher(&key, 0, 1, 81, 5);
    let (status, owner_redeemed) = action(
        &app,
        &owner_token,
        "vouchers.redeem",
        json!({ "token": owner_voucher }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_redeemed}");
    let owner_subscription = owner_redeemed["subscription_id"].as_u64().unwrap();
    assert_ne!(admin_subscription, owner_subscription);

    let (status, admin_list) =
        action(&app, &admin_token, "vouchers.redemptions.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{admin_list}");
    let items = admin_list["redemptions"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{admin_list}");
    assert_eq!(items[0]["subscription_id"], admin_subscription);

    let (status, owner_list) =
        action(&app, &owner_token, "vouchers.redemptions.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{owner_list}");
    assert_eq!(owner_list["redemptions"].as_array().unwrap().len(), 2);
}

async fn redeem_with_idempotency_key(
    app: &axum::Router,
    token: &str,
    voucher_token: &str,
    idempotency_key: &str,
) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/actions/vouchers.redeem")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("idempotency-key", idempotency_key)
                .body(Body::from(json!({ "token": voucher_token }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    (status, body(response).await)
}

#[sqlx::test(migrations = "./migrations")]
async fn redemption_history_hashes_voucher_tokens_and_migrates_legacy_rows(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let key = key();
    let (_, _, _, voucher_token) = setup_voucher_fixture(&app, &token, &key, 90).await;
    let (status, redeemed) = action(
        &app,
        &token,
        "vouchers.redeem",
        json!({ "token": voucher_token }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{redeemed}");
    let subscription_id = redeemed["subscription_id"].as_u64().unwrap();
    let (stored_token, stored_hash): (Option<Vec<u8>>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT token, token_hash FROM redemptions
             WHERE provider_id = 0 AND order_id = 90",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        stored_token.is_none(),
        "new rows must not retain the raw voucher token"
    );
    assert_eq!(
        stored_hash.as_deref(),
        Some(sheed::billing::voucher_token_hash(&voucher_token).as_slice())
    );

    // Legacy rows carrying a raw token still decode and are hashed/cleared by
    // the compatibility backfill (and by replays).
    let legacy_voucher = voucher(&key, 0, 1, 91, 5);
    sqlx::query(
        "INSERT INTO redemptions
            (provider_id, order_id, subscription_id, token, redeemed_at)
         VALUES (0, 91, $1, $2, $3)",
    )
    .bind(subscription_id as i64)
    .bind(legacy_voucher.as_bytes())
    .bind(now_secs() as i64)
    .execute(&pool)
    .await
    .unwrap();
    let decoded = store.get_redemption(0, 91).await.unwrap().unwrap();
    assert_eq!(
        decoded.token_hash,
        sheed::billing::voucher_token_hash(&legacy_voucher)
    );
    let migrated = store.backfill_redemption_tokens().await.unwrap();
    assert_eq!(migrated, 1);
    let (legacy_token, legacy_hash): (Option<Vec<u8>>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT token, token_hash FROM redemptions
             WHERE provider_id = 0 AND order_id = 91",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(legacy_token.is_none());
    assert_eq!(
        legacy_hash.as_deref(),
        Some(sheed::billing::voucher_token_hash(&legacy_voucher).as_slice())
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn shared_voucher_rate_limit_blocks_other_panel_processes(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let owner_id: i64 = sqlx::query_scalar("SELECT id FROM panel_users WHERE username = 'owner'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let keys = vec![format!("voucher-admin:{owner_id}")];
    let now = now_secs();
    for _ in 0..2 {
        store
            .record_voucher_failures(&keys, 60, 2, 120, now)
            .await
            .unwrap();
    }
    let stored_hashes: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT key_hash FROM voucher_rate_limits WHERE scope = 'voucher'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(stored_hashes.len(), 1);
    assert_eq!(stored_hashes[0].len(), 32);
    assert!(
        !stored_hashes[0]
            .windows(keys[0].len())
            .any(|window| window == keys[0].as_bytes()),
        "rate-limit keys must be hashed at rest"
    );

    // A second app with a fresh local limiter still sees the shared DB block.
    let fresh_app = sheed::panel::api::router(state(pool.clone()));
    let (status, blocked) = action(
        &fresh_app,
        &token,
        "vouchers.redeem",
        json!({ "token": "not-a-voucher" }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{blocked}");
    assert_eq!(blocked["error"]["code"], "rate_limited");

    store.clear_voucher_failures(&keys).await.unwrap();
    let (status, allowed) = action(
        &fresh_app,
        &token,
        "vouchers.redeem",
        json!({ "token": "not-a-voucher" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{allowed}");
    let _ = app;
}

#[sqlx::test(migrations = "./migrations")]
async fn voucher_redeem_idempotency_key_replays_without_double_apply(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let key = key();
    let (_, _, _, voucher_token) = setup_voucher_fixture(&app, &token, &key, 95).await;
    let (first_status, first) =
        redeem_with_idempotency_key(&app, &token, &voucher_token, "voucher-idem-1").await;
    assert_eq!(first_status, StatusCode::OK, "{first}");
    assert_eq!(first["outcome"], "bootstrapped");
    let subscription_id = first["subscription_id"].as_u64().unwrap();
    let (second_status, second) =
        redeem_with_idempotency_key(&app, &token, &voucher_token, "voucher-idem-1").await;
    assert_eq!(second_status, StatusCode::OK, "{second}");
    assert_eq!(second, first);

    let (status, subscription) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": subscription_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{subscription}");
    assert_eq!(subscription["summary"]["quotas"], 1);
    let redemption_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM redemptions WHERE provider_id = 0 AND order_id = 95",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(redemption_count, 1);

    let (entries, _) = store
        .list_journal(
            Some("action"),
            None,
            None,
            None,
            None,
            None,
            None,
            200,
            None,
        )
        .await
        .unwrap();
    let completion = entries
        .iter()
        .find(|entry| {
            entry.message == "Action completed"
                && entry.source_id.as_deref() == Some("vouchers.redeem")
        })
        .expect("voucher redemption audit entry");
    let audit_text = completion.context.as_ref().unwrap().to_string();
    assert!(!audit_text.contains(&voucher_token), "{audit_text}");
}
