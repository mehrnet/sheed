//! Atomic voucher provisioning, repair, concurrency, and secret-redaction tests.

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use common::*;
use serde_json::json;
use sheed::billing::Quota;
use sheed::control::{Hello, MasterConfig, Message, PROTOCOL_VERSION};
use sheed::muv::MasterKey;
use sheed::panel::MasterService;
use sheed::store::PgStore;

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
