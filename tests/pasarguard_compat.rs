//! Frozen PasarGuard v5.6.0 compatibility facade tests.

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::StatusCode;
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

async fn raw_with_headers(
    app: &axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    payload: String,
) -> (StatusCode, Value) {
    let mut builder = request(method, path);
    for (name, value) in headers {
        builder = builder.header(*name, value);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(payload)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    (status, body(response).await)
}

async fn raw_text(
    app: &axum::Router,
    path: &str,
    headers: &[(&str, String)],
) -> (StatusCode, String) {
    let mut builder = request("GET", path);
    for (name, value) in headers {
        builder = builder.header(*name, value);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    (status, body_text(response).await)
}

async fn raw(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    content_type: Option<&str>,
    payload: String,
) -> (StatusCode, Value) {
    let mut headers = Vec::new();
    if let Some(token) = token {
        headers.push(("authorization", format!("Bearer {token}")));
    }
    if let Some(content_type) = content_type {
        headers.push(("content-type", content_type.to_owned()));
    }
    raw_with_headers(app, method, path, &headers, payload).await
}

async fn pasarguard_token(app: &axum::Router, username: &str, password: &str) -> String {
    let form = format!(
        "username={}&password={}",
        form_encode(username),
        form_encode(password)
    );
    let (status, value) = raw(
        app,
        "POST",
        "/pg/api/admin/token",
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

async fn group_ids_by_name(
    app: &axum::Router,
    token: &str,
) -> std::collections::BTreeMap<String, i64> {
    let (status, groups) = raw(
        app,
        "GET",
        "/pg/api/groups",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{groups}");
    groups["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| {
            (
                group["name"].as_str().unwrap().to_owned(),
                group["id"].as_i64().unwrap(),
            )
        })
        .collect()
}

async fn create_access_group(
    app: &axum::Router,
    token: &str,
    name: &str,
    inbound_ids: Value,
    outbound_ids: Value,
    enabled: bool,
) -> String {
    let (status, group) = native_action(
        app,
        token,
        "access_groups.import",
        json!({
            "name": name,
            "description": "",
            "inbound_ids": inbound_ids,
            "outbound_ids": outbound_ids,
            "enabled": enabled,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    group["access_group_id"].as_str().unwrap().to_owned()
}

async fn seed_node(app: &axum::Router, token: &str, fingerprint: &str, address: &str) {
    let _ = provision_node(app, token, NODE_ID, fingerprint).await;
    let (status, value) = action(
        app,
        token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": address }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
}

#[sqlx::test(migrations = "./migrations")]
async fn pasarguard_token_admin_meta_groups_and_roles(pool: sqlx::PgPool) {
    let (app, owner_token) = owner_app(&pool).await;
    seed_node(&app, &owner_token, &"11".repeat(32), "vpn.test").await;
    let inbound = import_inbound(
        &app,
        &owner_token,
        json!({
            "name": "compat-ss",
            "protocol": "shadowsocks",
            "settings": {
                "method": "2022-blake3-aes-128-gcm",
                "port": 8388,
                "listen": "0.0.0.0",
                "mtu": 1400
            },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let form = format!("username=root&password={}", form_encode(PASSWORD));
    let (status, token_value) = raw(
        &app,
        "POST",
        "/pg/api/admin/token",
        None,
        Some("application/x-www-form-urlencoded"),
        form,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{token_value}");
    assert_eq!(token_value["token_type"], "bearer");
    let token = token_value["access_token"].as_str().unwrap();
    assert!(token.len() > 16);

    let (status, wrong) = raw(
        &app,
        "POST",
        "/pg/api/admin/token",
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
        "/pg/api/admin/token",
        None,
        Some("application/x-www-form-urlencoded"),
        "username=root".to_owned(),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{missing}");

    let (status, openapi) = raw(&app, "GET", "/pg/openapi.json", None, None, String::new()).await;
    assert_eq!(status, StatusCode::OK, "{openapi}");
    assert_eq!(openapi["info"]["title"], "PasarGuard");

    let (status, admin) = raw(
        &app,
        "GET",
        "/pg/api/admin",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    assert_eq!(admin["username"], "root");
    assert_eq!(admin["is_disabled"], false);
    assert_eq!(admin["is_limited"], false);
    assert_eq!(admin["status"], "active");
    assert_eq!(admin["total_users"], 0);
    assert_eq!(admin["used_traffic"], 0);
    assert_eq!(admin["data_limit"], Value::Null);
    assert_eq!(admin["role"]["id"], 1);
    assert_eq!(admin["role"]["name"], "owner");
    assert_eq!(admin["role"]["is_owner"], true);
    assert_eq!(admin["role"]["limits"]["max_users"], Value::Null);
    assert!(admin.get("is_sudo").is_none());

    // PasarGuard accepts an API key through X-Api-Key.
    let (status, api_admin) = raw_with_headers(
        &app,
        "GET",
        "/pg/api/admin",
        &[("x-api-key", owner_token.clone())],
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{api_admin}");
    assert_eq!(api_admin["username"], "root");

    let (status, admins) = raw(
        &app,
        "GET",
        "/pg/api/admins",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admins}");
    assert_eq!(admins["total"], 1);
    assert_eq!(admins["active"], 1);
    assert_eq!(admins["disabled"], 0);
    assert_eq!(admins["limited"], 0);
    assert_eq!(admins["admins"][0]["username"], "root");
    let (status, admins_simple) = raw(
        &app,
        "GET",
        "/pg/api/admins/simple",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admins_simple}");
    assert_eq!(admins_simple["admins"][0]["username"], "root");

    let (status, roles) = raw(
        &app,
        "GET",
        "/pg/api/admin-roles",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roles}");
    assert_eq!(roles["total"], 3);
    let role_names = roles["roles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|role| role["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(role_names, vec!["owner", "administrator", "operator"]);
    assert_eq!(roles["roles"][1]["permissions"]["users"]["create"], true);
    assert_eq!(
        roles["roles"][2]["permissions"]["users"]["read"]["scope"],
        1
    );
    let (status, roles_simple) = raw(
        &app,
        "GET",
        "/pg/api/admin-roles/simple",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roles_simple}");
    assert_eq!(roles_simple["total"], 3);
    assert_eq!(roles_simple["roles"][2]["name"], "operator");
    let (status, role) = raw(
        &app,
        "GET",
        "/pg/api/admin-role/2",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{role}");
    assert_eq!(role["name"], "administrator");
    let (status, missing_role) = raw(
        &app,
        "GET",
        "/pg/api/admin-role/99",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing_role}");

    let (status, system) = raw(
        &app,
        "GET",
        "/pg/api/system",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{system}");
    assert_eq!(system["version"], "5.6.0");
    for key in [
        "uptime_seconds",
        "mem_total",
        "mem_used",
        "cpu_cores",
        "cpu_usage",
        "total_user",
        "online_users",
        "active_users",
        "on_hold_users",
        "disabled_users",
        "expired_users",
        "limited_users",
        "incoming_bandwidth",
        "outgoing_bandwidth",
    ] {
        assert!(system.get(key).is_some(), "system missing {key}: {system}");
    }
    assert!(system.get("users_active").is_none());
    let (status, users_stats) = raw(
        &app,
        "GET",
        "/pg/api/system/users",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{users_stats}");
    assert_eq!(users_stats["total_user"], 0);
    let (status, resources) = raw(
        &app,
        "GET",
        "/pg/api/system/resources",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resources}");
    assert_eq!(resources["version"], "5.6.0");

    let (status, inbounds) = raw(
        &app,
        "GET",
        "/pg/api/inbounds",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inbounds}");
    assert_eq!(inbounds, json!([inbound_id]));
    let (status, details) = raw(
        &app,
        "GET",
        "/pg/api/inbounds/details",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{details}");
    assert_eq!(details[0]["tag"], inbound_id);
    assert_eq!(details[0]["protocol"], "shadowsocks");

    create_access_group(
        &app,
        &owner_token,
        "Compat Group",
        json!([inbound_id.clone()]),
        json!([]),
        true,
    )
    .await;
    create_access_group(
        &app,
        &owner_token,
        "Second Group",
        json!([inbound_id.clone()]),
        json!([]),
        false,
    )
    .await;
    let (status, groups) = raw(
        &app,
        "GET",
        "/pg/api/groups",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{groups}");
    assert_eq!(groups["total"], 2);
    let first = &groups["groups"][0];
    assert!(first["id"].as_i64().unwrap() > 0);
    assert_eq!(first["name"], "Compat Group");
    assert_eq!(first["inbound_tags"], json!([inbound_id]));
    assert_eq!(first["is_disabled"], false);
    assert_eq!(first["total_users"], 0);
    let second = &groups["groups"][1];
    assert_eq!(second["name"], "Second Group");
    assert_eq!(second["is_disabled"], true);
    let second_group_id = second["id"].as_i64().unwrap();
    let (status, simple) = raw(
        &app,
        "GET",
        "/pg/api/groups/simple",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{simple}");
    assert_eq!(simple["total"], 2);
    assert_eq!(simple["groups"][0]["name"], "Compat Group");
    let (status, group) = raw(
        &app,
        "GET",
        &format!("/pg/api/group/{second_group_id}"),
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    assert_eq!(group["name"], "Second Group");

    assert_removed_marzban_routes(&app, token).await;
}

async fn assert_removed_marzban_routes(app: &axum::Router, token: &str) {
    for path in [
        "/api/core",
        "/api/user/alice/set-owner?admin_username=root",
        "/pg/api/core",
        "/pg/api/user/alice/set-owner?admin_username=root",
    ] {
        let (status, body) = raw(app, "GET", path, Some(token), None, String::new()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
    }
    let (status, old_route) = request_json(
        app,
        "PUT",
        "/api/user/alice/set-owner?admin_username=root",
        token,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{old_route}");
}

#[sqlx::test(migrations = "./migrations")]
async fn pasarguard_user_lifecycle_quota_groups_and_revoke(pool: sqlx::PgPool) {
    let (app, owner_token) = owner_app(&pool).await;
    let token = pasarguard_token(&app, "root", PASSWORD).await;
    let store = PgStore::from_pool(pool.clone());
    seed_node(&app, &owner_token, &"22".repeat(32), "vpn.test").await;
    let first_access = create_access_group(
        &app,
        &owner_token,
        "Alice Group",
        json!([]),
        json!([]),
        true,
    )
    .await;
    create_access_group(
        &app,
        &owner_token,
        "Second Group",
        json!([]),
        json!([]),
        true,
    )
    .await;
    create_access_group(
        &app,
        &owner_token,
        "Disabled Group",
        json!([]),
        json!([]),
        false,
    )
    .await;
    let group_ids = group_ids_by_name(&app, &token).await;
    let first_group = group_ids["Alice Group"];
    let second_group = group_ids["Second Group"];
    let disabled_group = group_ids["Disabled Group"];

    let (status, created) = request_json(
        &app,
        "POST",
        "/pg/api/user",
        &token,
        json!({
            "username": "alice_1",
            "proxy_settings": {"vless": {}},
            "group_ids": [first_group],
            "expire": 0,
            "data_limit": 1000,
            "data_limit_reset_strategy": "no_reset",
            "status": "active",
            "note": "hello",
            "hwid_limit": 2
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["username"], "alice_1");
    assert!(created["id"].as_u64().unwrap() > 0);
    assert_eq!(created["data_limit"], 1000);
    assert!(created["expire"].is_null());
    assert_eq!(created["status"], "active");
    assert_eq!(created["used_traffic"], 0);
    assert_eq!(created["lifetime_used_traffic"], 0);
    assert_eq!(created["note"], "hello");
    assert_eq!(created["hwid_limit"], 2);
    assert_eq!(created["group_ids"], json!([first_group]));
    assert_eq!(created["proxy_settings"]["vless"], json!({}));
    assert_eq!(created["admin"]["username"], "root");
    assert!(
        created["subscription_url"]
            .as_str()
            .unwrap()
            .contains("/sub/")
    );
    assert!(created["created_at"].as_str().unwrap().ends_with('Z'));
    assert!(created["edit_at"].as_str().unwrap().ends_with('Z'));
    assert!(created.get("proxies").is_none());
    assert!(created.get("inbounds").is_none());
    assert!(created.get("links").is_none());
    let subscription_id = created["id"].as_u64().unwrap();
    let first_url = created["subscription_url"].as_str().unwrap().to_owned();

    let (status, duplicate) = request_json(
        &app,
        "POST",
        "/pg/api/user",
        &token,
        json!({ "username": "alice_1", "proxy_settings": {} }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{duplicate}");
    assert_eq!(duplicate["detail"], "User already exists");

    for bad_name in ["ab", "bad__name"] {
        let (status, invalid) = request_json(
            &app,
            "POST",
            "/pg/api/user",
            &token,
            json!({ "username": bad_name, "proxy_settings": {} }),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{invalid}");
    }
    let (status, multi) = request_json(
        &app,
        "POST",
        "/pg/api/user",
        &token,
        json!({
            "username": "multi_group_user",
            "proxy_settings": {},
            "group_ids": [first_group, second_group]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{multi}");
    assert!(
        multi["detail"]
            .as_str()
            .unwrap()
            .contains("one Access Group")
    );
    let (status, unknown) = request_json(
        &app,
        "POST",
        "/pg/api/user",
        &token,
        json!({
            "username": "unknown_group_user",
            "proxy_settings": {},
            "group_ids": [99999]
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
        "/pg/api/user",
        &token,
        json!({
            "username": "disabled_group_user",
            "proxy_settings": {},
            "group_ids": [disabled_group]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{disabled}");
    assert!(disabled["detail"].as_str().unwrap().contains("disabled"));

    exercise_lifecycle_user_update_and_quota(
        &app,
        &token,
        &owner_token,
        &store,
        subscription_id,
        &first_access,
        second_group,
    )
    .await;
    let (status, reseller) = native_action(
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
    assert_eq!(status, StatusCode::OK, "{reseller}");
    let reseller_id = reseller["admin"]["admin_id"].as_u64().unwrap();
    let (status, moved) = request_json(
        &app,
        "PUT",
        &format!("/pg/api/user/by-id/{subscription_id}/set_owner?admin_username=reseller"),
        &token,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(moved["admin"]["username"], "reseller");
    assert_eq!(moved["admin"]["id"], reseller_id);

    let old_password = moved["proxy_settings"]["trojan"]["password"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, revoked) = request_json(
        &app,
        "POST",
        &format!("/pg/api/user/by-id/{subscription_id}/revoke_sub"),
        &token,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_ne!(
        revoked["proxy_settings"]["trojan"]["password"],
        old_password
    );
    assert_ne!(revoked["subscription_url"], first_url);

    let (status, list) = raw(
        &app,
        "GET",
        "/pg/api/users?search=ali&status=active&sort=-username",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["total"], 1);
    assert_eq!(list["users"][0]["username"], "alice_1");
    let (status, simple) = raw(
        &app,
        "GET",
        "/pg/api/users/simple?search=ali",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{simple}");
    assert_eq!(simple["users"][0]["id"], subscription_id);
    let (status, bad_sort) = raw(
        &app,
        "GET",
        "/pg/api/users?sort=bad_field",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{bad_sort}");

    let (status, deleted) = raw(
        &app,
        "DELETE",
        &format!("/pg/api/user/by-id/{subscription_id}"),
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
        "/pg/api/user/alice_1",
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
}

async fn exercise_lifecycle_user_update_and_quota(
    app: &axum::Router,
    token: &str,
    owner_token: &str,
    store: &PgStore,
    subscription_id: u64,
    first_access: &str,
    second_group: i64,
) {
    let (status, native) = native_action(
        app,
        owner_token,
        "subscriptions.get",
        json!({ "subscription_id": subscription_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{native}");
    assert_eq!(native["billing_mode"], "fixed");
    assert_eq!(native["access_group_id"], first_access);
    assert_eq!(native["snapshot"]["quotas"].as_array().unwrap().len(), 1);
    assert_eq!(native["snapshot"]["quotas"][0]["id"], 0);
    assert_eq!(native["snapshot"]["quotas"][0]["terms"]["bytes"], 1000);

    let (status, fetched) = raw(
        app,
        "GET",
        &format!("/pg/api/user/by-id/{subscription_id}"),
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fetched}");
    assert_eq!(fetched["username"], "alice_1");
    assert_eq!(fetched["data_limit"], 1000);

    let expiry = 1_893_456_000u64;
    let (status, updated) = request_json(
        app,
        "PUT",
        &format!("/pg/api/user/by-id/{subscription_id}"),
        token,
        json!({
            "data_limit": 2000,
            "expire": expiry,
            "note": "updated",
            "proxy_settings": {"trojan": {"password": "old-trojan-password"}},
            "group_ids": [second_group],
            "next_plan": null
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["data_limit"], 2000);
    assert_eq!(updated["expire"].as_str(), Some("2030-01-01T00:00:00Z"));
    assert_eq!(updated["note"], "updated");
    assert_eq!(updated["status"], "active");
    assert_eq!(updated["group_ids"], json!([second_group]));
    assert_eq!(
        updated["proxy_settings"]["trojan"]["password"],
        "old-trojan-password"
    );
    assert!(updated["proxy_settings"].get("vless").is_none());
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
        "/pg/api/user/alice_1",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{used}");
    assert_eq!(used["used_traffic"], 400);
    assert_eq!(used["lifetime_used_traffic"], 400);

    let (status, limited) = request_json(
        app,
        "PUT",
        "/pg/api/user/alice_1",
        token,
        json!({ "data_limit": 300 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{limited}");
    assert_eq!(limited["used_traffic"], 400);
    assert_eq!(limited["status"], "limited");
    let (status, unlimited) = request_json(
        app,
        "PUT",
        "/pg/api/user/alice_1",
        token,
        json!({ "data_limit": 0 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unlimited}");
    assert!(unlimited["data_limit"].is_null());
    assert_eq!(unlimited["status"], "active");

    let (status, disabled) = request_json(
        app,
        "PUT",
        &format!("/pg/api/user/by-id/{subscription_id}/disabled"),
        token,
        json!({ "disabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled}");
    assert_eq!(disabled["status"], "disabled");
    let (status, enabled) = request_json(
        app,
        "PUT",
        &format!("/pg/api/user/by-id/{subscription_id}/disabled"),
        token,
        json!({ "disabled": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{enabled}");
    assert_eq!(enabled["status"], "active");

    let (status, reset) = request_json(
        app,
        "POST",
        &format!("/pg/api/user/by-id/{subscription_id}/reset"),
        token,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reset}");
    assert_eq!(reset["used_traffic"], 0);
    assert_eq!(reset["lifetime_used_traffic"], 400);

    let (status, usage) = raw(
        app,
        "GET",
        &format!("/pg/api/user/by-id/{subscription_id}/usage?period=hour"),
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{usage}");
    assert_eq!(usage["period"], "hour");
    assert!(usage["start"].is_string());
    assert!(usage["end"].is_string());
    assert!(usage["stats"].is_object());
    let (status, all_usage) = raw(
        app,
        "GET",
        "/pg/api/users/usage",
        Some(token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{all_usage}");

    let (status, next_plan) = request_json(
        app,
        "PUT",
        &format!("/pg/api/user/by-id/{subscription_id}"),
        token,
        json!({
            "next_plan": {
                "data_limit": 5000,
                "expire": 3600,
                "add_remaining_traffic": false
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{next_plan}");
    assert_eq!(next_plan["next_plan"]["data_limit"], 5000);
    let (status, activated) = request_json(
        app,
        "POST",
        &format!("/pg/api/user/by-id/{subscription_id}/active_next"),
        token,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activated}");
    assert_eq!(activated["data_limit"], 5000);
    assert_eq!(activated["status"], "active");
    assert!(activated["next_plan"].is_null());
    let activated_expiry = activated["expire"].as_str().unwrap();
    assert_eq!(activated_expiry.len(), 20);
    assert!(activated_expiry.ends_with('Z'));
}

#[sqlx::test(migrations = "./migrations")]
async fn pasarguard_scope_admins_bulk_and_expired(pool: sqlx::PgPool) {
    let (app, owner_token) = owner_app(&pool).await;
    let owner_pg = pasarguard_token(&app, "root", PASSWORD).await;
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
    let reseller_pg = pasarguard_token(&app, "reseller", "reseller-password").await;

    let (status, reseller_admin) = raw(
        &app,
        "GET",
        "/pg/api/admin",
        Some(&reseller_pg),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reseller_admin}");
    assert_eq!(reseller_admin["username"], "reseller");
    assert_eq!(reseller_admin["role"]["id"], 3);
    assert_eq!(reseller_admin["role"]["name"], "operator");
    assert_eq!(reseller_admin["role"]["is_owner"], false);
    assert_eq!(
        reseller_admin["role"]["permissions"]["users"]["read"]["scope"],
        1
    );

    let (status, owner_user) = request_json(
        &app,
        "POST",
        "/pg/api/user",
        &owner_pg,
        json!({"username": "owner_user", "proxy_settings": {}, "data_limit": 500}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{owner_user}");
    let owner_user_id = owner_user["id"].as_u64().unwrap();
    let (status, reseller_user) = request_json(
        &app,
        "POST",
        "/pg/api/user",
        &reseller_pg,
        json!({"username": "reseller_user", "proxy_settings": {}, "data_limit": 500}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reseller_user}");
    let reseller_user_id = reseller_user["id"].as_u64().unwrap();
    let (status, expired_user) = request_json(
        &app,
        "POST",
        "/pg/api/user",
        &owner_pg,
        json!({
            "username": "expired_user",
            "proxy_settings": {},
            "expire": "2020-01-01T00:00:00Z"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{expired_user}");

    let (status, visible) = raw(
        &app,
        "GET",
        "/pg/api/users",
        Some(&reseller_pg),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{visible}");
    assert_eq!(visible["total"], 1);
    assert_eq!(visible["users"][0]["username"], "reseller_user");
    let (status, forbidden) = raw(
        &app,
        "GET",
        "/pg/api/user/owner_user",
        Some(&reseller_pg),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{forbidden}");
    let (status, reset_forbidden) =
        request_json(&app, "POST", "/pg/api/users/reset", &reseller_pg, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reset_forbidden}");

    let (status, admins) = raw(
        &app,
        "GET",
        "/pg/api/admins",
        Some(&owner_pg),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admins}");
    assert_eq!(admins["total"], 2);
    let root_admin = admins["admins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|admin| admin["username"] == "root")
        .unwrap();
    assert_eq!(root_admin["total_users"], 2);
    let reseller_admin = admins["admins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|admin| admin["username"] == "reseller")
        .unwrap();
    assert_eq!(reseller_admin["total_users"], 1);

    let (status, filtered) = raw(
        &app,
        "GET",
        "/pg/api/users?admin=reseller",
        Some(&owner_pg),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filtered}");
    assert_eq!(filtered["total"], 1);
    assert_eq!(filtered["users"][0]["username"], "reseller_user");
    let (status, expired) = raw(
        &app,
        "GET",
        "/pg/api/users?status=expired",
        Some(&owner_pg),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{expired}");
    assert_eq!(expired["total"], 1);
    assert_eq!(expired["users"][0]["username"], "expired_user");
    let (status, no_limit) = raw(
        &app,
        "GET",
        "/pg/api/users?no_data_limit=true",
        Some(&owner_pg),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{no_limit}");
    assert_eq!(no_limit["total"], 1);

    let (status, disabled) = request_json(
        &app,
        "POST",
        "/pg/api/users/bulk/disable",
        &owner_pg,
        json!({"ids": [owner_user_id, reseller_user_id]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled}");
    assert_eq!(disabled["count"], 2);
    let (status, disabled_list) = raw(
        &app,
        "GET",
        "/pg/api/users?status=disabled&sort=username",
        Some(&owner_pg),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled_list}");
    assert_eq!(disabled_list["total"], 2);
    let (status, enabled) = request_json(
        &app,
        "POST",
        "/pg/api/users/bulk/enable",
        &owner_pg,
        json!({"ids": [owner_user_id, reseller_user_id]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{enabled}");
    assert_eq!(enabled["count"], 2);
    let (status, reset) = request_json(
        &app,
        "POST",
        "/pg/api/users/bulk/reset",
        &owner_pg,
        json!({"ids": [owner_user_id, reseller_user_id]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reset}");
    let (status, moved) = request_json(
        &app,
        "PUT",
        "/pg/api/users/bulk/set_owner",
        &owner_pg,
        json!({"ids": [owner_user_id], "admin_username": "reseller"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(moved["users"], json!(["owner_user"]));
    let (status, revoked) = request_json(
        &app,
        "POST",
        "/pg/api/users/bulk/revoke_sub",
        &owner_pg,
        json!({"ids": [owner_user_id, reseller_user_id]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["count"], 2);

    let (status, expired_list) = raw(
        &app,
        "GET",
        "/pg/api/users/expired?target=expired&expired_before=2030-01-01T00:00:00Z",
        Some(&owner_pg),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{expired_list}");
    assert_eq!(expired_list, json!(["expired_user"]));
    let (status, deleted) = raw(
        &app,
        "DELETE",
        "/pg/api/users/expired?target=expired&expired_before=2030-01-01T00:00:00Z",
        Some(&owner_pg),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["users"], json!(["expired_user"]));
    assert_eq!(deleted["count"], 1);
    let (status, missing) = raw(
        &app,
        "GET",
        "/pg/api/user/expired_user",
        Some(&owner_pg),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");

    let (status, bulk_deleted) = request_json(
        &app,
        "POST",
        "/pg/api/users/bulk/delete",
        &owner_pg,
        json!({"ids": [owner_user_id]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{bulk_deleted}");
    assert_eq!(bulk_deleted["users"], json!(["owner_user"]));
}

#[sqlx::test(migrations = "./migrations")]
async fn pasarguard_subscription_links_and_update_history(pool: sqlx::PgPool) {
    let (app, owner_token) = owner_app(&pool).await;
    let token = pasarguard_token(&app, "root", PASSWORD).await;
    seed_node(&app, &owner_token, &"33".repeat(32), "vpn.test").await;
    let mut inbound_input = standard_wireguard_inbound();
    inbound_input["users"] = json!([]);
    let inbound = import_inbound(&app, &owner_token, inbound_input).await;
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();
    let outbound_id = import_direct_outbound(&app, &owner_token).await;
    create_access_group(
        &app,
        &owner_token,
        "WG Group",
        json!([inbound_id.clone()]),
        json!([outbound_id]),
        true,
    )
    .await;
    let group_id = group_ids_by_name(&app, &token).await["WG Group"];

    let (status, created) = request_json(
        &app,
        "POST",
        "/pg/api/user",
        &token,
        json!({
            "username": "link_user",
            "proxy_settings": {},
            "group_ids": [group_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let user_id = created["id"].as_u64().unwrap();
    let subscription_url = created["subscription_url"].as_str().unwrap();
    let sub_path = subscription_path(subscription_url);

    let (status, links) = raw_text(
        &app,
        &format!("{sub_path}/links"),
        &[("user-agent", "MirzaBot/1.0".to_owned())],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{links}");
    assert!(links.contains("wireguard://"), "{links}");

    let (status, updates) = raw(
        &app,
        "GET",
        &format!("/pg/api/user/by-id/{user_id}/sub_update?offset=0&limit=1"),
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updates}");
    assert_eq!(updates["count"], 1);
    assert_eq!(updates["updates"][0]["user_agent"], "MirzaBot/1.0");
    assert!(
        updates["updates"][0]["created_at"]
            .as_str()
            .unwrap()
            .ends_with('Z')
    );

    let (status, by_id_links) = raw_text(
        &app,
        &format!("/pg/api/user/{user_id}/subscription/links"),
        &[("authorization", format!("Bearer {token}"))],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_id_links}");
    assert!(by_id_links.contains("wireguard://"), "{by_id_links}");
    let (status, xray_body) = raw_text(
        &app,
        &format!("/pg/api/user/{user_id}/subscription/xray"),
        &[("authorization", format!("Bearer {token}"))],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{xray_body}");
    let configs: Value = serde_json::from_str(&xray_body).unwrap();
    assert!(configs.as_array().is_some_and(|items| !items.is_empty()));

    let (status, unsupported) = raw_text(
        &app,
        &format!("{sub_path}/clash_meta"),
        &[("user-agent", "ClashMeta/1.0".to_owned())],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{unsupported}");

    let (status, hwids) = raw(
        &app,
        "GET",
        &format!("/pg/api/user/{user_id}/hwids"),
        Some(&token),
        None,
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hwids}");
    assert_eq!(hwids["count"], 0);
    let (status, hwids_reset) = request_json(
        &app,
        "POST",
        &format!("/pg/api/user/{user_id}/hwids/reset"),
        &token,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hwids_reset}");
}
