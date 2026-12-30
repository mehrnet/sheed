//! Frozen Marzban v0.8.4 compatibility facade tests.

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{StatusCode, header};
use common::*;
use serde_json::{Value, json};
use sheed::store::{PgStore, ReportApply, ReportUpdate};
use tower::ServiceExt;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn form_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

async fn raw(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    content_type: Option<&str>,
    payload: String,
) -> (StatusCode, Value) {
    let mut builder = request(method, path);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(content_type) = content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(payload)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    (status, body(response).await)
}

async fn marzban_token(app: &axum::Router, username: &str, password: &str) -> String {
    let form = format!(
        "username={}&password={}",
        form_encode(username),
        form_encode(password)
    );
    let (status, value) = raw(
        app,
        "POST",
        "/mb/api/admin/token",
        None,
        Some("application/x-www-form-urlencoded"),
        form,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["token_type"], "bearer");
    value["access_token"].as_str().unwrap().to_owned()
}

async fn request_json(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: &str,
    body: Value,
) -> (StatusCode, Value) {
    raw(
        app,
        method,
        path,
        Some(token),
        Some("application/json"),
        body.to_string(),
    )
    .await
}

async fn native_action(
    app: &axum::Router,
    token: &str,
    action_id: &str,
    body: Value,
) -> (StatusCode, Value) {
    request_json(
        app,
        "POST",
        &format!("__NATIVE_API_V1__/actions/{action_id}"),
        token,
        body,
    )
    .await
}

#[sqlx::test(migrations = "./migrations")]
async fn marzban_token_admin_and_meta_endpoints(pool: sqlx::PgPool) {
    let (app, owner_token) = owner_app(&pool).await;

    let form = format!("username=root&password={}", form_encode(PASSWORD));
    let (status, token_value) = raw(
        &app,
        "POST",
        "/mb/api/admin/token",
        None,
        Some("application/x-www-form-urlencoded"),
        form,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{token_value}");
    assert_eq!(token_value["token_type"], "bearer");
    let token = token_value["access_token"].as_str().unwrap();
    assert!(token.len() > 16);

    let response = app
        .clone()
        .oneshot(
            request("GET", "__NATIVE_API_V1__/me")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body(response).await["username"], "root");

    let (status, wrong) = raw(
        &app,
        "POST",
        "/mb/api/admin/token",
        None,
        Some("application/x-www-form-urlencoded"),
        format!("username=root&password={}", form_encode("wrong password")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{wrong}");
    assert_eq!(wrong["detail"], "Incorrect username or password");

    let (status, missing) = raw(
        &app,
        "POST",
        "/mb/api/admin/token",
        None,
        Some("application/x-www-form-urlencoded"),
        "username=root".to_owned(),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{missing}");
    assert!(missing["detail"].as_str().is_some());

    let (status, admin) = raw(
        &app,
        "GET",
        "/mb/api/admin",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    assert_eq!(
        admin,
        json!({
            "username": "root",
            "is_sudo": true,
            "telegram_id": null,
            "discord_webhook": null,
            "users_usage": 0,
        })
    );

    let (status, denied) = raw(&app, "GET", "/mb/api/admin", None, None, String::new()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{denied}");
    assert_eq!(denied["detail"], "Could not validate credentials");

    let (status, system) = raw(
        &app,
        "GET",
        "/mb/api/system",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{system}");
    assert_eq!(system["version"], "0.8.4");
    assert_eq!(system["total_user"], 0);
    for key in [
        "mem_total",
        "mem_used",
        "cpu_cores",
        "cpu_usage",
        "total_user",
        "online_users",
        "users_active",
        "users_on_hold",
        "users_disabled",
        "users_expired",
        "users_limited",
        "incoming_bandwidth",
        "outgoing_bandwidth",
        "incoming_bandwidth_speed",
        "outgoing_bandwidth_speed",
    ] {
        assert!(system.get(key).is_some(), "system missing {key}: {system}");
    }

    let (status, inbounds) = raw(
        &app,
        "GET",
        "/mb/api/inbounds",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inbounds}");
    assert!(inbounds.is_object());

    // Every enabled sheed access group is exposed as a synthetic Marzban inbound
    // under each supported proxy protocol.
    let (status, group) = native_action(
        &app,
        &owner_token,
        "access_groups.import",
        json!({
            "name": "Compat Group",
            "description": "",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let group_id = group["access_group_id"].as_str().unwrap();
    let (status, disabled_group) = native_action(
        &app,
        &owner_token,
        "access_groups.import",
        json!({
            "name": "Disabled Group",
            "description": "",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": false,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled_group}");
    let disabled_id = disabled_group["access_group_id"].as_str().unwrap();
    let (status, inbounds) = raw(
        &app,
        "GET",
        "/mb/api/inbounds",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inbounds}");
    for protocol in ["vmess", "vless", "trojan", "shadowsocks"] {
        let entries = inbounds[protocol].as_array().unwrap();
        assert_eq!(entries.len(), 1, "{protocol}: {inbounds}");
        assert_eq!(entries[0]["tag"], group_id);
        assert_eq!(entries[0]["protocol"], protocol);
        assert_eq!(entries[0]["network"], "tcp");
        assert_eq!(entries[0]["tls"], "none");
        assert_eq!(entries[0]["port"], 443);
        assert!(entries.iter().all(|entry| entry["tag"] != disabled_id));
    }

    let (status, core) = raw(
        &app,
        "GET",
        "/mb/api/core",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{core}");
    assert!(core["version"].as_str().unwrap().starts_with("sheed-"));
    assert!(core["started"].is_boolean());
    assert_eq!(core["logs_websocket"], "/mb/api/core/logs");
}

#[sqlx::test(migrations = "./migrations")]
async fn marzban_user_lifecycle_quota_update_usage_and_revoke(pool: sqlx::PgPool) {
    let (app, owner_token) = owner_app(&pool).await;
    let token = marzban_token(&app, "root", PASSWORD).await;
    let store = PgStore::from_pool(pool.clone());
    let (status, group) = native_action(
        &app,
        &owner_token,
        "access_groups.import",
        json!({
            "name": "Alice Group",
            "description": "",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let group_id = group["access_group_id"].as_str().unwrap().to_owned();

    let (status, created) = request_json(
        &app,
        "POST",
        "/mb/api/user",
        &token,
        json!({
            "username": "alice_1",
            "proxies": {"vless": {}, "shadowsocks": {}},
            "inbounds": {"vless": [group_id]},
            "expire": 0,
            "data_limit": 1000,
            "data_limit_reset_strategy": "no_reset",
            "status": "active",
            "note": "hello"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["username"], "alice_1");
    assert_eq!(created["data_limit"], 1000);
    assert!(created["expire"].is_null());
    assert_eq!(created["status"], "active");
    assert_eq!(created["used_traffic"], 0);
    assert_eq!(created["lifetime_used_traffic"], 0);
    assert_eq!(created["note"], "hello");
    assert!(created["proxies"]["vless"]["id"].as_str().is_some());
    assert_eq!(
        created["proxies"]["shadowsocks"]["method"],
        "chacha20-ietf-poly1305"
    );
    assert_eq!(created["inbounds"]["vless"], json!([group_id]));
    assert_eq!(created["inbounds"]["shadowsocks"], json!([]));
    assert_eq!(created["links"], json!([]));
    assert_eq!(created["excluded_inbounds"]["vless"], json!([]));
    assert_eq!(created["admin"]["username"], "root");
    assert_eq!(created["admin"]["is_sudo"], true);
    assert_eq!(created["created_at"].as_str().unwrap().len(), 19);
    let subscription_url = created["subscription_url"].as_str().unwrap().to_owned();
    assert!(subscription_url.contains("/sub/"));
    assert!(created.get("id").is_none());

    let (status, duplicate) = request_json(
        &app,
        "POST",
        "/mb/api/user",
        &token,
        json!({ "username": "alice_1", "proxies": {"vless": {}} }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{duplicate}");
    assert_eq!(duplicate["detail"], "User already exists");

    let (status, invalid) = request_json(
        &app,
        "POST",
        "/mb/api/user",
        &token,
        json!({ "username": "ab", "proxies": {"vless": {}} }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{invalid}");
    let (status, no_proxy) = request_json(
        &app,
        "POST",
        "/mb/api/user",
        &token,
        json!({ "username": "valid_name" }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{no_proxy}");
    let (status, bad_proxy) = request_json(
        &app,
        "POST",
        "/mb/api/user",
        &token,
        json!({ "username": "valid_name", "proxies": {"unknown": {}} }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{bad_proxy}");

    let (status, list) = native_action(
        &app,
        &owner_token,
        "subscriptions.list",
        json!({ "query": "alice_1" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["total"], 1);
    let subscription_id = list["subscriptions"][0]["subscription_id"]
        .as_u64()
        .unwrap();
    let (status, native) = native_action(
        &app,
        &owner_token,
        "subscriptions.get",
        json!({ "subscription_id": subscription_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{native}");
    assert_eq!(native["billing_mode"], "fixed");
    assert_eq!(native["snapshot"]["quotas"].as_array().unwrap().len(), 1);
    assert_eq!(native["snapshot"]["quotas"][0]["id"], 0);
    assert_eq!(native["snapshot"]["quotas"][0]["terms"]["bytes"], 1000);
    assert_eq!(native["access_group_id"], group_id.as_str());

    let (status, fetched) = raw(
        &app,
        "GET",
        "/mb/api/user/alice_1",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fetched}");
    assert_eq!(fetched["data_limit"], 1000);
    assert_eq!(fetched["created_at"], created["created_at"]);

    exercise_marzban_quota_update_and_usage(
        &app,
        &token,
        &owner_token,
        &store,
        subscription_id,
        &group_id,
    )
    .await;
    let (status, listed) = raw(
        &app,
        "GET",
        "/mb/api/users?search=ali&status=active&sort=-username",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["total"], 1);
    assert_eq!(listed["users"][0]["username"], "alice_1");
    let (status, bad_sort) = raw(
        &app,
        "GET",
        "/mb/api/users?sort=bad_field",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_sort}");

    let old_password = listed["users"][0]["proxies"]["trojan"]["password"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, revoked) = request_json(
        &app,
        "POST",
        "/mb/api/user/alice_1/revoke_sub",
        &token,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_ne!(revoked["proxies"]["trojan"]["password"], old_password);
    assert_ne!(revoked["subscription_url"], subscription_url);

    let (status, deleted) = raw(
        &app,
        "DELETE",
        "/mb/api/user/alice_1",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["detail"], "User successfully deleted");
    let (status, missing) = raw(
        &app,
        "GET",
        "/mb/api/user/alice_1",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    let (status, _) = native_action(
        &app,
        &owner_token,
        "subscriptions.get",
        json!({ "subscription_id": subscription_id }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

async fn exercise_marzban_quota_update_and_usage(
    app: &axum::Router,
    token: &str,
    owner_token: &str,
    store: &PgStore,
    subscription_id: u64,
    group_id: &str,
) {
    let expiry = unix_now() + 3600;
    let (status, updated) = request_json(
        app,
        "PUT",
        "/mb/api/user/alice_1",
        token,
        json!({
            "data_limit": 2000,
            "expire": expiry,
            "note": "updated",
            "proxies": {"trojan": {}},
            "inbounds": {"trojan": [group_id]},
            "next_plan": null
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["data_limit"], 2000);
    assert_eq!(updated["expire"], expiry);
    assert_eq!(updated["note"], "updated");
    assert_eq!(updated["status"], "active");
    assert!(updated["proxies"]["trojan"]["password"].as_str().is_some());
    assert!(updated["proxies"].get("vless").is_none());
    assert_eq!(updated["inbounds"]["trojan"], json!([group_id]));
    assert!(updated["next_plan"].is_null());

    let now = unix_now();
    let applied = store
        .apply_reports(
            &[ReportUpdate {
                subscription_id,
                bytes: 400,
            }],
            now,
        )
        .await
        .unwrap();
    assert!(matches!(applied.as_slice(), [ReportApply::Applied(_)]));

    let (status, used) = raw(
        app,
        "GET",
        "/mb/api/user/alice_1",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{used}");
    assert_eq!(used["used_traffic"], 400);
    assert_eq!(used["lifetime_used_traffic"], 400);
    assert_eq!(used["status"], "active");

    let (status, limited) = request_json(
        app,
        "PUT",
        "/mb/api/user/alice_1",
        token,
        json!({ "data_limit": 300 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{limited}");
    assert_eq!(limited["data_limit"], 300);
    assert_eq!(limited["used_traffic"], 400);
    assert_eq!(limited["status"], "limited");
    let (_, native) = native_action(
        app,
        owner_token,
        "subscriptions.get",
        json!({ "subscription_id": subscription_id }),
    )
    .await;
    assert_eq!(native["snapshot"]["quotas"][0]["used_bytes"], 400);
    assert_eq!(native["snapshot"]["quotas"][0]["remaining_bytes"], 0);
    assert_eq!(native["snapshot"]["quotas"][0]["exhausted"], true);

    let (status, unlimited) = request_json(
        app,
        "PUT",
        "/mb/api/user/alice_1",
        token,
        json!({ "data_limit": 0 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unlimited}");
    assert!(unlimited["data_limit"].is_null());
    assert_eq!(unlimited["used_traffic"], 400);
    assert_eq!(unlimited["status"], "active");

    let (status, expired) = request_json(
        app,
        "PUT",
        "/mb/api/user/alice_1",
        token,
        json!({ "expire": unix_now().saturating_sub(60).max(1) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{expired}");
    assert_eq!(expired["status"], "expired");
    let (status, restored) = request_json(
        app,
        "PUT",
        "/mb/api/user/alice_1",
        token,
        json!({ "expire": 0 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    assert!(restored["expire"].is_null());
    assert_eq!(restored["status"], "active");

    let (status, reset) =
        request_json(app, "POST", "/mb/api/user/alice_1/reset", token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{reset}");
    assert_eq!(reset["used_traffic"], 0);
    assert_eq!(reset["lifetime_used_traffic"], 400);
    let (_, native) = native_action(
        app,
        owner_token,
        "subscriptions.get",
        json!({ "subscription_id": subscription_id }),
    )
    .await;
    assert_eq!(native["snapshot"]["quotas"][0]["used_bytes"], 0);

    let applied = store
        .apply_reports(
            &[ReportUpdate {
                subscription_id,
                bytes: 50,
            }],
            unix_now(),
        )
        .await
        .unwrap();
    assert!(matches!(applied.as_slice(), [ReportApply::Applied(_)]));
    let (status, user_usage) = raw(
        app,
        "GET",
        "/mb/api/user/alice_1/usage",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{user_usage}");
    assert_eq!(user_usage["username"], "alice_1");
    assert_eq!(user_usage["usages"][0]["node_name"], "Master");
    assert_eq!(user_usage["usages"][0]["used_traffic"], 50);
    assert!(user_usage["usages"][0]["node_id"].is_null());

    let (status, all_usage) = raw(
        app,
        "GET",
        "/mb/api/users/usage",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{all_usage}");
    assert_eq!(all_usage["usages"][0]["used_traffic"], 50);

    let (status, admin) = raw(
        app,
        "GET",
        "/mb/api/admin",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    assert_eq!(admin["users_usage"], 50);
}

#[sqlx::test(migrations = "./migrations")]
async fn marzban_scope_expired_and_next_plan_endpoints(pool: sqlx::PgPool) {
    let (app, owner_token) = owner_app(&pool).await;
    let owner_marzban = marzban_token(&app, "root", PASSWORD).await;
    let store = PgStore::from_pool(pool.clone());

    let (status, admin) = native_action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "reseller",
            "password": "reseller-password",
            "permissions": [],
            "own_permissions": ["subscriptions.read", "subscriptions.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    let reseller_token = marzban_token(&app, "reseller", "reseller-password").await;
    let (status, reseller_admin) = raw(
        &app,
        "GET",
        "/mb/api/admin",
        Some(&reseller_token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reseller_admin}");
    assert_eq!(reseller_admin["username"], "reseller");
    assert_eq!(reseller_admin["is_sudo"], false);

    for username in ["owner_user", "reseller_user"] {
        let token = if username == "owner_user" {
            &owner_marzban
        } else {
            &reseller_token
        };
        let (status, created) = request_json(
            &app,
            "POST",
            "/mb/api/user",
            token,
            json!({ "username": username, "proxies": {"vless": {}}, "data_limit": 500 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{created}");
    }

    let (status, owner_view) = raw(
        &app,
        "GET",
        "/mb/api/users",
        Some(&reseller_token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_view}");
    assert_eq!(owner_view["total"], 1);
    assert_eq!(owner_view["users"][0]["username"], "reseller_user");
    let (status, forbidden) = raw(
        &app,
        "GET",
        "/mb/api/user/owner_user",
        Some(&reseller_token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{forbidden}");
    assert_eq!(forbidden["detail"], "You're not allowed");
    let (status, admin_filtered) = raw(
        &app,
        "GET",
        "/mb/api/users?admin=reseller",
        Some(&owner_marzban),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin_filtered}");
    assert_eq!(admin_filtered["total"], 1);
    assert_eq!(admin_filtered["users"][0]["username"], "reseller_user");

    let (status, reset_forbidden) = request_json(
        &app,
        "POST",
        "/mb/api/users/reset",
        &reseller_token,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reset_forbidden}");
    let (status, reset_all) = request_json(
        &app,
        "POST",
        "/mb/api/users/reset",
        &owner_marzban,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reset_all}");
    assert_eq!(reset_all["detail"], "Users successfully reset.");

    let (status, moved) = request_json(
        &app,
        "PUT",
        "/mb/api/user/owner_user/set-owner?admin_username=reseller",
        &owner_marzban,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(moved["admin"]["username"], "reseller");
    let (status, now_visible) = raw(
        &app,
        "GET",
        "/mb/api/user/owner_user",
        Some(&reseller_token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{now_visible}");

    let past = unix_now().saturating_sub(100).max(1);
    let (status, old) = request_json(
        &app,
        "POST",
        "/mb/api/user",
        &owner_marzban,
        json!({
            "username": "old_user",
            "proxies": {"vless": {}},
            "expire": past
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{old}");
    assert_eq!(old["status"], "expired");
    let (status, expired) = raw(
        &app,
        "GET",
        "/mb/api/users/expired",
        Some(&owner_marzban),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{expired}");
    assert_eq!(expired, json!(["old_user"]));
    let (status, deleted) = raw(
        &app,
        "DELETE",
        "/mb/api/users/expired",
        Some(&owner_marzban),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted, json!(["old_user"]));
    let (status, gone) = raw(
        &app,
        "GET",
        "/mb/api/user/old_user",
        Some(&owner_marzban),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{gone}");

    let (status, next_user) = request_json(
        &app,
        "POST",
        "/mb/api/user",
        &owner_marzban,
        json!({
            "username": "next_user",
            "proxies": {"vless": {}},
            "data_limit": 1000,
            "next_plan": {
                "data_limit": 2000,
                "expire": 0,
                "add_remaining_traffic": true,
                "fire_on_either": true
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{next_user}");
    assert_eq!(next_user["next_plan"]["data_limit"], 2000);
    let next_id = store
        .list_pasarguard_users()
        .await
        .unwrap()
        .into_iter()
        .find(|record| record.username == "next_user")
        .unwrap()
        .persisted
        .id;
    let applied = store
        .apply_reports(
            &[ReportUpdate {
                subscription_id: next_id,
                bytes: 400,
            }],
            unix_now(),
        )
        .await
        .unwrap();
    assert!(matches!(applied.as_slice(), [ReportApply::Applied(_)]));
    let (status, activated) = request_json(
        &app,
        "POST",
        "/mb/api/user/next_user/active-next",
        &owner_marzban,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activated}");
    assert_eq!(activated["data_limit"], 2000);
    assert_eq!(activated["used_traffic"], 0);
    assert_eq!(activated["lifetime_used_traffic"], 400);
    assert!(activated["next_plan"].is_null());
    assert_eq!(activated["status"], "active");
    let (status, no_plan) = request_json(
        &app,
        "POST",
        "/mb/api/user/next_user/active-next",
        &owner_marzban,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{no_plan}");
}

#[sqlx::test(migrations = "./migrations")]
async fn marzban_synthetic_access_groups_resolve_and_reject_ambiguity(pool: sqlx::PgPool) {
    let (app, owner_token) = owner_app(&pool).await;
    let token = marzban_token(&app, "root", PASSWORD).await;

    for (name, enabled, id) in [
        ("Compat One", true, "compat_group_one"),
        ("Compat Two", true, "compat_group_two"),
        ("Compat Disabled", false, "compat_group_disabled"),
    ] {
        let (status, group) = native_action(
            &app,
            &owner_token,
            "access_groups.import",
            json!({
                "access_group_id": id,
                "name": name,
                "description": "",
                "inbound_ids": [],
                "outbound_ids": [],
                "enabled": enabled,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{group}");
    }
    let group_one = "compat_group_one";
    let group_two = "compat_group_two";

    let (status, listed) = raw(
        &app,
        "GET",
        "/mb/api/inbounds",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    for protocol in ["vmess", "vless", "trojan", "shadowsocks"] {
        let tags = listed[protocol]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["tag"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(tags, vec![group_one, group_two]);
    }

    let (status, created) = request_json(
        &app,
        "POST",
        "/mb/api/user",
        &token,
        json!({
            "username": "grouped_user",
            "proxies": {"vless": {}},
            "inbounds": {"vless": [group_one]}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["inbounds"]["vless"], json!([group_one]));
    let (_, list) = native_action(
        &app,
        &owner_token,
        "subscriptions.list",
        json!({ "query": "grouped_user" }),
    )
    .await;
    let id = list["subscriptions"][0]["subscription_id"]
        .as_u64()
        .unwrap();
    let (_, detail) = native_action(
        &app,
        &owner_token,
        "subscriptions.get",
        json!({ "subscription_id": id }),
    )
    .await;
    assert_eq!(detail["access_group_id"], group_one);

    // The same group selected by a unique group name under another protocol is
    // accepted and resolves to the same access group.
    let (status, by_name) = request_json(
        &app,
        "POST",
        "/mb/api/user",
        &token,
        json!({
            "username": "named_group_user",
            "proxies": {"vless": {}, "vmess": {}},
            "inbounds": {"vless": [group_one], "vmess": ["Compat One"]}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_name}");
    let (_, list) = native_action(
        &app,
        &owner_token,
        "subscriptions.list",
        json!({ "query": "named_group_user" }),
    )
    .await;
    let named_id = list["subscriptions"][0]["subscription_id"]
        .as_u64()
        .unwrap();
    let (_, detail) = native_action(
        &app,
        &owner_token,
        "subscriptions.get",
        json!({ "subscription_id": named_id }),
    )
    .await;
    assert_eq!(detail["access_group_id"], group_one);

    let (status, multi) = request_json(
        &app,
        "POST",
        "/mb/api/user",
        &token,
        json!({
            "username": "multi_group_user",
            "proxies": {"vless": {}, "vmess": {}},
            "inbounds": {"vless": [group_one], "vmess": [group_two]}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{multi}");
    assert!(
        multi["detail"]
            .as_str()
            .unwrap()
            .contains("one access group")
    );
    let (status, missing) = raw(
        &app,
        "GET",
        "/mb/api/user/multi_group_user",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");

    let (status, unknown) = request_json(
        &app,
        "POST",
        "/mb/api/user",
        &token,
        json!({
            "username": "unknown_group_user",
            "proxies": {"vless": {}},
            "inbounds": {"vless": ["does_not_exist"]}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{unknown}");
    assert!(
        unknown["detail"]
            .as_str()
            .unwrap()
            .contains("doesn't exist")
    );

    let (status, disabled) = request_json(
        &app,
        "POST",
        "/mb/api/user",
        &token,
        json!({
            "username": "disabled_group_user",
            "proxies": {"vless": {}},
            "inbounds": {"vless": ["compat_group_disabled"]}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{disabled}");
    assert!(disabled["detail"].as_str().unwrap().contains("disabled"));

    // Moving a user to another synthetic inbound moves its sheed access group.
    let (status, moved) = request_json(
        &app,
        "PUT",
        "/mb/api/user/grouped_user",
        &token,
        json!({ "inbounds": {"vless": [group_two]} }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(moved["inbounds"]["vless"], json!([group_two]));
    let (_, detail) = native_action(
        &app,
        &owner_token,
        "subscriptions.get",
        json!({ "subscription_id": id }),
    )
    .await;
    assert_eq!(detail["access_group_id"], group_two);
}

#[sqlx::test(migrations = "./migrations")]
async fn marzban_and_pasarguard_prefixes_share_mapping_and_keep_root_native(pool: sqlx::PgPool) {
    let (app, owner_token) = owner_app(&pool).await;
    let marzban_auth = marzban_token(&app, "root", PASSWORD).await;

    // The same credentials also work through the PasarGuard prefix.
    let form = format!("username=root&password={}", form_encode(PASSWORD));
    let (status, pg_token) = raw(
        &app,
        "POST",
        "/pg/api/admin/token",
        None,
        Some("application/x-www-form-urlencoded"),
        form,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pg_token}");
    let pg_auth = pg_token["access_token"].as_str().unwrap().to_owned();

    // Verify both prefixes issue usable sheed tokens and legacy root
    // compatibility paths are gone.
    let (status, me) = raw(
        &app,
        "GET",
        "/api/v1/me",
        Some(&pg_auth),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["username"], "root");
    let (status, root_compat) = raw(
        &app,
        "GET",
        "/api/admin",
        Some(&owner_token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{root_compat}");

    let (status, openapi) = raw(&app, "GET", "/pg/openapi.json", None, None, String::new()).await;
    assert_eq!(status, StatusCode::OK, "{openapi}");
    assert_eq!(openapi["info"]["title"], "PasarGuard");

    let (status, group) = native_action(
        &app,
        &owner_token,
        "access_groups.import",
        json!({
            "name": "Dual Group",
            "description": "",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let access_group_id = group["access_group_id"].as_str().unwrap().to_owned();

    // User created through Marzban is visible through PasarGuard.
    let (status, created) = request_json(
        &app,
        "POST",
        "/mb/api/user",
        &marzban_auth,
        json!({
            "username": "shared_user",
            "proxies": {"vless": {}},
            "inbounds": {"vless": [access_group_id]},
            "data_limit": 1000,
            "note": "from mb"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let subscription_url = created["subscription_url"].as_str().unwrap().to_owned();
    assert!(subscription_url.contains("/sub/"), "{subscription_url}");
    assert!(!subscription_url.contains("/mb/"), "{subscription_url}");
    assert!(!subscription_url.contains("/pg/"), "{subscription_url}");

    let (status, pg_user) = raw(
        &app,
        "GET",
        "/pg/api/user/by-username/shared_user",
        Some(&pg_auth),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pg_user}");
    assert_eq!(pg_user["username"], "shared_user");
    assert_eq!(pg_user["data_limit"], 1000);
    assert_eq!(pg_user["note"], "from mb");
    let shared_id = pg_user["id"].as_u64().unwrap();
    assert_eq!(pg_user["subscription_url"], subscription_url);

    let (status, updated) = request_json(
        &app,
        "PUT",
        &format!("/pg/api/user/by-id/{shared_id}"),
        &pg_auth,
        json!({"data_limit": 2048, "note": "from pg"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    let (status, mb_user) = raw(
        &app,
        "GET",
        "/mb/api/user/shared_user",
        Some(&marzban_auth),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mb_user}");
    assert_eq!(mb_user["data_limit"], 2048);
    assert_eq!(mb_user["note"], "from pg");
    assert!(mb_user["proxies"]["vless"]["id"].as_str().is_some());

    // User created through PasarGuard is visible through Marzban, including
    // the Access Group-derived inbound view.
    let (status, pg_groups) = raw(
        &app,
        "GET",
        "/pg/api/groups",
        Some(&pg_auth),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pg_groups}");
    let group_id = pg_groups["groups"][0]["id"].as_i64().unwrap();
    let (status, created_pg) = request_json(
        &app,
        "POST",
        "/pg/api/user",
        &pg_auth,
        json!({
            "username": "pg_created",
            "proxy_settings": {"trojan": {"password": "secret"}},
            "group_ids": [group_id],
            "data_limit": 300
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_pg}");
    let (status, from_mb) = raw(
        &app,
        "GET",
        "/mb/api/user/pg_created",
        Some(&marzban_auth),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{from_mb}");
    assert_eq!(from_mb["data_limit"], 300);
    assert_eq!(from_mb["proxies"]["trojan"]["password"], "secret");
    assert_eq!(
        from_mb["inbounds"]["trojan"],
        json!([access_group_id.as_str()])
    );
}
