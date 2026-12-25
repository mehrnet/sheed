//! Public subscription-user voucher redemption, uniform failure, audit, and
//! burst rate-limit tests.

mod common;

use std::time::Duration;

use axum::body::Body;
use axum::http::{StatusCode, header};
use common::*;
use serde_json::{Value, json};
use sheed::billing::Quota;
use sheed::muv::MasterKey;
use sheed::panel::api::router;
use sheed::panel::ratelimit::LoginLimiter;
use tower::ServiceExt;

async fn voucher(key: &MasterKey, product_id: u16, order_id: u32, gb: u32) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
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
        created_ts: sheed::muv::created_ts_at(now).unwrap(),
        expiry_hr: 24,
        provider_id: 0,
        product_id,
        order_id,
        order_opts: quota.encode().unwrap(),
    };
    sheed::muv::issue(key, &payload).unwrap()
}

async fn fixture(app: &axum::Router, token: &str, key: &MasterKey) -> String {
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
            "name": "public-voucher-wg",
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
            "name": "Public access",
            "description": "",
            "enabled": true,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let group_id = group["access_group_id"].as_str().unwrap().to_owned();
    let (status, mapped) = action(
        app,
        token,
        "vouchers.products.set",
        json!({
            "provider_id": 0,
            "product_id": 1,
            "access_group_id": group_id
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mapped}");
    let (status, pro) = action(
        app,
        token,
        "access_groups.import",
        json!({
            "name": "Public Pro access",
            "description": "",
            "enabled": true,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pro}");
    let pro_id = pro["access_group_id"].as_str().unwrap().to_owned();
    let (status, mapped) = action(
        app,
        token,
        "vouchers.products.set",
        json!({
            "provider_id": 0,
            "product_id": 2,
            "access_group_id": pro_id
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mapped}");
    let _ = key;
    group_id
}

async fn public_redeem(
    app: &axum::Router,
    voucher_token: &str,
    bearer: Option<&str>,
    idempotency_key: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder =
        request("POST", "/api/v1/vouchers/redeem").header(header::CONTENT_TYPE, "application/json");
    if let Some(bearer) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    }
    if let Some(key) = idempotency_key {
        builder = builder.header("idempotency-key", key);
    }
    let response = app
        .clone()
        .oneshot(
            builder
                .body(Body::from(json!({ "token": voucher_token }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    (status, body(response).await)
}

#[sqlx::test(migrations = "./migrations")]
async fn public_voucher_bootstrap_topup_errors_and_audit(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let key = key();
    let _ = fixture(&app, &token, &key).await;

    // Invalid vouchers share one uniform anti-enumeration response.
    let (status, invalid) = public_redeem(&app, "not-a-voucher", None, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}");
    assert_eq!(invalid["error"]["code"], "voucher_rejected");

    // A valid anonymous bootstrap creates a public subscription and URL.
    let bootstrap_code = voucher(&key, 1, 1, 10).await;
    let (status, bootstrapped) = public_redeem(&app, &bootstrap_code, None, None).await;
    assert_eq!(status, StatusCode::OK, "{bootstrapped}");
    assert_eq!(bootstrapped["outcome"], "bootstrapped");
    let subscription_id = bootstrapped["subscription_id"].as_u64().unwrap();
    let subscription_url = bootstrapped["subscription_url"]
        .as_str()
        .unwrap()
        .to_owned();
    let subscription_token = subscription_path(&subscription_url)
        .trim_start_matches("/sub/")
        .to_owned();
    assert!(!subscription_token.is_empty());
    let view = subscription_json_view(&app, &subscription_url).await;
    assert!(!view["profiles"].as_array().unwrap().is_empty(), "{view}");

    // Anonymous replay without an idempotency key must not disclose the
    // already-created subscription URL.
    let (status, replay_error) = public_redeem(&app, &bootstrap_code, None, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{replay_error}");
    assert_eq!(replay_error, invalid);

    // The scoped idempotency cache still makes an explicit retry idempotent.
    let idem_bootstrap = voucher(&key, 1, 6, 5).await;
    let (status, first) =
        public_redeem(&app, &idem_bootstrap, None, Some("public-bootstrap-idem")).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["outcome"], "bootstrapped");
    let (status, idem_replay) =
        public_redeem(&app, &idem_bootstrap, None, Some("public-bootstrap-idem")).await;
    assert_eq!(status, StatusCode::OK, "{idem_replay}");
    assert_eq!(idem_replay, first);

    // Top-ups require subscription-user authentication; invalid auth never
    // consumes the voucher.
    let topup_code = voucher(&key, 1, 2, 20).await;
    let (status, denied) = public_redeem(&app, &topup_code, Some("bad-token"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{denied}");
    assert_eq!(denied["error"]["code"], "unauthorized");
    let (status, topped) = public_redeem(&app, &topup_code, Some(&subscription_token), None).await;
    assert_eq!(status, StatusCode::OK, "{topped}");
    assert_eq!(topped["outcome"], "topped_up");
    assert_eq!(topped["subscription_id"], subscription_id);
    let (status, anonymous_topup_replay) = public_redeem(&app, &topup_code, None, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{anonymous_topup_replay}");
    assert_eq!(anonymous_topup_replay, invalid);
    let (status, subscription) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": subscription_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{subscription}");
    assert_eq!(subscription["summary"]["quotas"], 2);

    // Idempotency replay returns the exact response without adding a quota.
    let idem_code = voucher(&key, 1, 3, 5).await;
    let (status, first) = public_redeem(
        &app,
        &idem_code,
        Some(&subscription_token),
        Some("public-idem-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let (status, replay) = public_redeem(
        &app,
        &idem_code,
        Some(&subscription_token),
        Some("public-idem-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay, first);
    let (_, subscription) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": subscription_id }),
    )
    .await;
    assert_eq!(subscription["summary"]["quotas"], 3);

    // Unknown, unmapped, and mismatched products all share the same error.
    let (status, unknown) = public_redeem(&app, "still-not-a-voucher", None, None).await;
    let unmapped = voucher(&key, 99, 4, 5).await;
    let (status_unmapped, unmapped_body) = public_redeem(&app, &unmapped, None, None).await;
    let mismatched = voucher(&key, 2, 5, 5).await;
    let (status_mismatch, mismatch_body) =
        public_redeem(&app, &mismatched, Some(&subscription_token), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(status_unmapped, StatusCode::BAD_REQUEST, "{unmapped_body}");
    assert_eq!(status_mismatch, StatusCode::BAD_REQUEST, "{mismatch_body}");
    assert_eq!(unknown, unmapped_body);
    assert_eq!(unknown, mismatch_body);

    // Dedicated voucher audit entries are token-free and carry the outcome.
    let (status, journal) = action(
        &app,
        &token,
        "journal.list",
        json!({ "source": "voucher", "limit": 100 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{journal}");
    let entries = journal["entries"].as_array().unwrap();
    assert!(entries.iter().any(|entry| {
        entry["message"] == "Public voucher redeemed"
            && entry["context"]["outcome"] == "bootstrapped"
    }));
    assert!(entries.iter().any(|entry| {
        entry["message"] == "Public voucher rejected" && entry["context"]["outcome"] == "rejected"
    }));
    let audit_text = journal.to_string();
    for secret in [
        &bootstrap_code,
        &topup_code,
        &idem_code,
        &subscription_token,
    ] {
        assert!(!audit_text.contains(secret), "{audit_text}");
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn public_voucher_burst_admission_serializes_across_processes(pool: sqlx::PgPool) {
    let (_app, token) = owner_app(&pool).await;
    let limiter = || LoginLimiter::new(Duration::from_secs(60), 2, Duration::from_secs(120));
    let first = router(state(pool.clone()).with_voucher_limiter(limiter()));
    let second = router(state(pool.clone()).with_voucher_limiter(limiter()));
    let mut tasks = Vec::new();
    for index in 0..8 {
        let app = if index % 2 == 0 {
            first.clone()
        } else {
            second.clone()
        };
        let token = token.clone();
        tasks.push(tokio::spawn(async move {
            let _ = &token;
            public_redeem(&app, "invalid-burst-voucher", None, None)
                .await
                .0
        }));
    }
    let mut bad_request = 0usize;
    let mut rate_limited = 0usize;
    for task in tasks {
        match task.await.unwrap() {
            StatusCode::BAD_REQUEST => bad_request += 1,
            StatusCode::TOO_MANY_REQUESTS => rate_limited += 1,
            status => panic!("unexpected burst status {status}"),
        }
    }
    assert_eq!(
        bad_request, 2,
        "atomic admission allows at most max_attempts"
    );
    assert_eq!(rate_limited, 6);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM voucher_rate_limits")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
}
