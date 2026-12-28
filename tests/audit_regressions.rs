//! Regression tests for audit findings around scoping, bounds, and IDs.

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::json;
use sheed::store::PgStore;
use sqlx::Row;

#[sqlx::test(migrations = "./migrations")]
async fn notification_read_state_is_per_recipient_and_send_validates_targets(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let owner = store.authenticate_api_token(&token).await.unwrap().unwrap();
    let _ = create_empty_subscription(&app, &token, 1).await;

    let (status, sent) = action(
        &app,
        &token,
        "notifications.send",
        json!({
            "scope": "subscription",
            "subscription_id": 1,
            "kind": "subscription.test",
            "severity": "info",
            "title": "Scoped notification",
            "body": "Check recipient isolation"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    let notification_id = sent["notification_id"].as_u64().unwrap();

    let recipient_state = || {
        let pool = pool.clone();
        async move {
            let rows = sqlx::query(
                "SELECT recipient_kind, recipient_id, read_at, acknowledged_at
                 FROM notification_recipients
                 WHERE notification_id = $1
                 ORDER BY recipient_kind, recipient_id",
            )
            .bind(i64::try_from(notification_id).unwrap())
            .fetch_all(&pool)
            .await
            .unwrap();
            rows.into_iter()
                .map(|row| {
                    (
                        row.get::<String, _>("recipient_kind"),
                        row.get::<String, _>("recipient_id"),
                        row.get::<Option<i64>, _>("read_at"),
                        row.get::<Option<i64>, _>("acknowledged_at"),
                    )
                })
                .collect::<Vec<_>>()
        }
    };

    let before = recipient_state().await;
    assert_eq!(before.len(), 2, "{before:?}");
    assert!(
        before
            .iter()
            .all(|(_, _, read, ack)| read.is_none() && ack.is_none())
    );

    let (status, read) = action(
        &app,
        &token,
        "notifications.read",
        json!({ "notification_id": notification_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let (status, ack) = action(
        &app,
        &token,
        "notifications.ack",
        json!({ "notification_id": notification_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ack}");

    let after = recipient_state().await;
    let user_row = after
        .iter()
        .find(|(kind, id, _, _)| kind == "user" && id == &owner.user_id.to_string())
        .expect("panel user recipient row");
    assert!(user_row.2.is_some() && user_row.3.is_some(), "{after:?}");
    let subscription_row = after
        .iter()
        .find(|(kind, id, _, _)| kind == "subscription" && id == "1")
        .expect("subscription recipient row");
    assert!(
        subscription_row.2.is_none() && subscription_row.3.is_none(),
        "panel actions must not change another recipient's state: {after:?}"
    );

    let notifications_before: i64 = sqlx::query_scalar("SELECT count(*) FROM notifications")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (status, missing) = action(
        &app,
        &token,
        "notifications.send",
        json!({
            "scope": "subscription",
            "subscription_id": 999,
            "title": "Missing target"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    let notifications_after: i64 = sqlx::query_scalar("SELECT count(*) FROM notifications")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(notifications_after, notifications_before);
}

#[sqlx::test(migrations = "./migrations")]
async fn explicit_subscription_id_does_not_poison_generated_ids(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let _ = create_empty_subscription(&app, &token, 1).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({ "name": "generated" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["subscription_id"], 2);

    let _ = create_empty_subscription(&app, &token, 100).await;
    let (status, next) = action(&app, &token, "subscriptions.create", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{next}");
    assert_eq!(next["subscription_id"], 101);

    let (status, zero) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 0 }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{zero}");
}

#[sqlx::test(migrations = "./migrations")]
async fn template_terms_are_validated_before_apply(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let _ = create_empty_subscription(&app, &token, 1).await;
    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;

    let (status, group) = action(
        &app,
        &token,
        "access_groups.import",
        json!({
            "name": "bounds",
            "description": "",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let group_id = group["access_group_id"].as_str().unwrap().to_owned();

    let base = json!({
        "access_group_id": group_id,
        "name": "Too large",
        "description": "",
        "quota_bytes": 1073741824,
        "validity_seconds": 2592000,
        "burnable": false,
        "enabled": true
    });
    let mut too_much = base.clone();
    too_much["quota_bytes"] = json!(-1);
    let (status, value) = action(&app, &token, "provisioning_templates.import", too_much).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let mut too_long = base.clone();
    too_long["validity_seconds"] = json!(-1);
    let (status, value) = action(&app, &token, "provisioning_templates.import", too_long).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert!(
        store
            .list_provisioning_templates()
            .await
            .unwrap()
            .is_empty()
    );

    let mut valid = base;
    valid["name"] = json!("Valid edge");
    valid["quota_bytes"] = json!(4_611_686_018_427_387_904u64);
    valid["validity_seconds"] = json!(31_536_000);
    let (status, template) = action(&app, &token, "provisioning_templates.import", valid).await;
    assert_eq!(status, StatusCode::OK, "{template}");
}

#[sqlx::test(migrations = "./migrations")]
async fn protocol_bounds_and_render_safety_are_enforced(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let _ = create_empty_subscription(&app, &token, 1).await;
    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;

    let settings = json!({
        "interface": {
            "private_key": SERVER_KEY,
            "address": "10.66.0.1/24",
            "listen_port": 51820
        }
    });
    let user = json!({
        "subscription_id": 1,
        "credentials": {
            "public_key": "6aiKIUZzUMkebMVh01v5vLwv2FJE26jowfoVziFNk7E=",
            "allowed_ips": "10.66.0.2/32"
        },
        "enabled": true
    });

    let bad = json!({
        "name": "x".repeat(257),
        "protocol": "wireguard",
        "settings": settings,
        "node_ids": [NODE_ID],
        "users": [user]
    });
    let (status, value) = action(&app, &token, "inbounds.import", bad).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let huge_settings = json!({
        "name": "huge settings",
        "protocol": "wireguard",
        "settings": {
            "interface": {
                "private_key": SERVER_KEY,
                "address": "10.66.0.1/24",
                "listen_port": 51820
            },
            "pad": "x".repeat(70_000)
        },
        "node_ids": [NODE_ID],
        "users": [user]
    });
    let (status, value) = action(&app, &token, "inbounds.import", huge_settings).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let huge_credentials = json!({
        "subscription_id": 1,
        "credentials": {
            "public_key": "6aiKIUZzUMkebMVh01v5vLwv2FJE26jowfoVziFNk7E=",
            "allowed_ips": "10.66.0.2/32",
            "pad": "x".repeat(5000)
        },
        "enabled": true
    });
    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "huge credentials",
            "protocol": "wireguard",
            "settings": settings,
            "node_ids": [NODE_ID],
            "users": [huge_credentials]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let many_users: Vec<_> = (0..8193)
        .map(|_| json!({ "subscription_id": 1, "credentials": {} }))
        .collect();
    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "too many users",
            "protocol": "wireguard",
            "settings": settings,
            "node_ids": [NODE_ID],
            "users": many_users
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "bad\nname",
            "protocol": "wireguard",
            "settings": settings,
            "node_ids": [NODE_ID],
            "users": [user]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let mut bad_settings = settings.clone();
    bad_settings["interface"]["listen_port"] = json!(70_000);
    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "bad port",
            "protocol": "wireguard",
            "settings": bad_settings,
            "node_ids": [NODE_ID],
            "users": [user]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    assert!(store.list_inbounds().await.unwrap().is_empty());

    let (status, value) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "x".repeat(257),
            "protocol": "direct",
            "settings": {},
            "node_ids": [NODE_ID]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "traversal",
            "protocol": "wireguard",
            "settings": {
                "device": "../escape",
                "interface": {"private_key": "owg2h+4RGRL32vLQv7NkfHpOyQoFmEy966xCAwNqlzU="}
            },
            "node_ids": [NODE_ID]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "huge",
            "protocol": "direct",
            "settings": { "pad": "x".repeat(70_000) },
            "node_ids": [NODE_ID]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert!(store.list_outbounds().await.unwrap().is_empty());

    let (status, value) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "vpn.test\nbad" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    let (status, value) = action(
        &app,
        &token,
        "nodes.set_location",
        json!({ "node_id": NODE_ID, "country": "DEU" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    let nodes = store.list_nodes().await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert!(nodes[0].address.is_none());
    assert!(nodes[0].country.is_none());
}

#[sqlx::test(migrations = "./migrations")]
async fn render_safety_is_enforced_for_strongswan_hysteria2_and_outbounds(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let _ = create_empty_subscription(&app, &token, 1).await;
    let _ = provision_node(&app, &token, NODE_ID, "11".repeat(32)).await;

    let l2tp_settings = json!({"port": 1701, "gateway": "10.10.0.1", "pool": "10.10.0.2-254"});
    let l2tp_user = json!({
        "subscription_id": 1,
        "credentials": {"username": "alice", "password": "secret", "ip": "10.10.0.2"}
    });
    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "l2tp-bad-user",
            "protocol": "l2tp",
            "settings": l2tp_settings,
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "username": "alice\ninjected",
                    "password": "secret",
                    "ip": "10.10.0.2"
                }
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "l2tp-bad-password",
            "protocol": "l2tp",
            "settings": l2tp_settings,
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "username": "alice",
                    "password": "secret\ninjected",
                    "ip": "10.10.0.2"
                }
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let mut bad_dns = l2tp_settings.clone();
    bad_dns["dns"] = json!(["not-an-ip"]);
    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "l2tp-bad-dns",
            "protocol": "l2tp",
            "settings": bad_dns,
            "node_ids": [NODE_ID],
            "users": [l2tp_user]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let mut ipsec_settings = l2tp_settings.clone();
    ipsec_settings["ipsec"] = json!({"server_id": "vpn.test", "psk": "secret\ninjected"});
    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "l2tp-ipsec-bad-psk",
            "protocol": "l2tp-ipsec",
            "settings": ipsec_settings,
            "node_ids": [NODE_ID],
            "users": [l2tp_user]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let ikev2_settings = json!({
        "server_id": "vpn.test",
        "pool": "10.20.0.0/24",
        "cert": "certs/ikev2/server.crt",
        "key": "certs/ikev2/server.key",
        "ca": "certs/ikev2/ca.crt"
    });
    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "ikev2-bad-user",
            "protocol": "ikev2",
            "settings": ikev2_settings,
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "username": "alice\ninjected",
                    "password": "secret"
                }
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let mut bad_proposals = ikev2_settings.clone();
    bad_proposals["proposals"] = json!(["aes256-sha256-modp2048\ninjected"]);
    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "ikev2-bad-proposals",
            "protocol": "ikev2",
            "settings": bad_proposals,
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"username": "alice", "password": "secret"}
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let mut bad_ikev2_dns = ikev2_settings;
    bad_ikev2_dns["dns"] = json!(["1.1.1.1\ninjected"]);
    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "ikev2-bad-dns",
            "protocol": "ikev2",
            "settings": bad_ikev2_dns,
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"username": "alice", "password": "secret"}
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "hy2-bad-bandwidth",
            "protocol": "hysteria2",
            "settings": {
                "port": 443,
                "cert_pem": "CERT",
                "key_pem": "KEY",
                "up": "100 mbps\ninjected: true",
                "down": "100 mbps"
            },
            "node_ids": [NODE_ID],
            "users": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert!(store.list_inbounds().await.unwrap().is_empty());

    let (status, flat) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "flat-wg",
            "protocol": "wireguard",
            "settings": {
                "device": "wg0",
                "private_key": "owg2h+4RGRL32vLQv7NkfHpOyQoFmEy966xCAwNqlzU=",
                "address": "10.30.0.2/32",
                "peers": [{
                    "public_key": "L/wdBjh++Lt6NDErbGw/aRVQaEUIw85+44iTdaGNb6A=",
                    "endpoint": "vpn.test:51820",
                    "allowed_ips": "0.0.0.0/0"
                }]
            },
            "node_ids": [NODE_ID]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{flat}");

    let (status, value) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "spaced-device",
            "protocol": "wireguard",
            "settings": {"device": "wg0 ", "private_key": "owg2h+4RGRL32vLQv7NkfHpOyQoFmEy966xCAwNqlzU="},
            "node_ids": [NODE_ID]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(store.list_outbounds().await.unwrap().len(), 1);
}
