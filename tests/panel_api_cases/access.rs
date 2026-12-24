use super::*;

#[sqlx::test(migrations = "./migrations")]
async fn creating_with_disabled_template_group_leaves_no_orphan(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    let (status, group) = action(
        &app,
        &token,
        "access_groups.import",
        json!({
            "name": "Disabled group",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let group_id = group["access_group_id"].as_str().unwrap().to_owned();
    let (status, template) = action(
        &app,
        &token,
        "provisioning_templates.import",
        json!({
            "access_group_id": group_id,
            "name": "Disabled group template",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    let template_id = template["template_id"].as_str().unwrap().to_owned();
    let (status, rejected) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({ "name": "orphan-check", "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    let (status, listed) = action(&app, &token, "subscriptions.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["total"], 0, "{listed}");

    let (status, missing) = action(
        &app,
        &token,
        "provisioning_templates.import",
        json!({
            "access_group_id": "missing-group",
            "name": "Broken template",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
}

#[sqlx::test(migrations = "./migrations")]
async fn live_metrics_requires_node_or_system_read(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let (status, scoped) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "metrics-own-only",
            "password": "metrics-own-password",
            "permissions": [],
            "own_permissions": ["subscriptions.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scoped}");
    let scoped_id = scoped["admin"]["admin_id"].as_u64().unwrap();
    let scoped_token = store
        .create_api_key(
            scoped_id,
            "metrics-own-client",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;
    let response = app
        .clone()
        .oneshot(
            request("GET", "/api/v1/live/metrics")
                .header(header::AUTHORIZATION, format!("Bearer {scoped_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/events/ticket")
                .header(header::AUTHORIZATION, format!("Bearer {scoped_token}"))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let (status, reader) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "metrics-reader",
            "password": "metrics-reader-password",
            "permissions": ["nodes.read"],
            "own_permissions": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reader}");
    let reader_id = reader["admin"]["admin_id"].as_u64().unwrap();
    let reader_token = store
        .create_api_key(
            reader_id,
            "metrics-reader-client",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;
    let response = app
        .oneshot(
            request("GET", "/api/v1/live/metrics")
                .header(header::AUTHORIZATION, format!("Bearer {reader_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[sqlx::test(migrations = "./migrations")]
async fn scoped_admins_cannot_manage_more_privileged_admins(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());

    let create_admin =
        |username: &'static str, permissions: Vec<&'static str>, own: Vec<&'static str>| {
            let app = app.clone();
            let owner_token = owner_token.clone();
            async move {
                let (status, value) = action(
                    &app,
                    &owner_token,
                    "panel.admins.create",
                    json!({
                        "username": username,
                        "password": "scoped-password",
                        "permissions": permissions,
                        "own_permissions": own
                    }),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{value}");
                value["admin"]["admin_id"].as_u64().unwrap()
            }
        };

    let caller = create_admin(
        "admin-caller",
        vec!["panel.admins.read", "panel.admins.write"],
        vec!["subscriptions.write"],
    )
    .await;
    let own_only = create_admin("admin-own-only", vec![], vec!["subscriptions.read"]).await;
    let all_data = create_admin("admin-all-data", vec!["subscriptions.write"], vec![]).await;
    let caller_token = store
        .create_api_key(caller, "caller-client", "", None, None, 1_800_000_000, None)
        .await
        .unwrap()
        .0;

    let (status, listed) = action(&app, &caller_token, "panel.admins.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let ids: Vec<u64> = listed["admins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|admin| admin["admin_id"].as_u64().unwrap())
        .collect();
    assert!(ids.contains(&caller), "{listed}");
    assert!(!ids.contains(&own_only), "{listed}");
    assert!(!ids.contains(&all_data), "{listed}");

    for target in [own_only, all_data] {
        let (status, denied) = action(
            &app,
            &caller_token,
            "panel.admins.password.reset",
            json!({ "admin_id": target, "new_password": "new-password-123" }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
        let (status, denied) = action(
            &app,
            &caller_token,
            "panel.admins.update",
            json!({ "admin_id": target, "disabled": true }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn api_keys_lifecycle_and_scope_limits(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());

    let (status, created) = action(
        &app,
        &owner_token,
        "api_keys.create",
        json!({
            "name": "restricted",
            "description": "read only",
            "expires_in_days": 30,
            "inherit_permissions": false,
            "permissions": ["subscriptions.read", "api_keys.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let key_id = created["key"]["key_id"].as_u64().unwrap();
    let raw_key = created["token"].as_str().unwrap().to_owned();
    assert_eq!(created["key"]["permissions"][0], "subscriptions.read");

    // The key can list its own metadata but cannot create more keys.
    let (status, listed) = action(&app, &raw_key, "api_keys.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert!(
        listed["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key["key_id"] == key_id)
    );
    let (status, denied) = action(
        &app,
        &raw_key,
        "api_keys.create",
        json!({ "name": "escalated" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

    // Removing api_keys.read from the key immediately removes that access.
    let (status, updated) = action(
        &app,
        &owner_token,
        "api_keys.update",
        json!({
            "key_id": key_id,
            "permissions_mode": "custom",
            "permissions": ["subscriptions.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["key"]["permissions"], json!(["subscriptions.read"]));
    let (status, denied) = action(&app, &raw_key, "api_keys.list", json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

    let (status, inherited) = action(
        &app,
        &owner_token,
        "api_keys.update",
        json!({ "key_id": key_id, "permissions_mode": "inherit" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inherited}");
    assert!(inherited["key"]["permissions"].is_null());
    assert_eq!(inherited["key"]["own_permissions"], json!([]));
    let (status, listed) = action(&app, &raw_key, "api_keys.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");

    let (status, manager_key) = action(
        &app,
        &owner_token,
        "api_keys.create",
        json!({
            "name": "scoped manager",
            "inherit_permissions": false,
            "permissions": ["subscriptions.read", "api_keys.read", "api_keys.create"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{manager_key}");
    let manager_raw = manager_key["token"].as_str().unwrap().to_owned();
    let (status, denied) = action(
        &app,
        &manager_raw,
        "api_keys.create",
        json!({
            "name": "escalated key",
            "inherit_permissions": false,
            "permissions": ["nodes.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{denied}");

    // A custom key cannot exceed its owning admin.
    let (status, admin) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "keys-admin",
            "password": "keys-admin-password",
            "permissions": [
                "subscriptions.read",
                "api_keys.read",
                "api_keys.create",
                "api_keys.update",
                "api_keys.delete"
            ]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    let admin_id = admin["admin"]["admin_id"].as_u64().unwrap();
    let (status, denied) = action(
        &app,
        &owner_token,
        "api_keys.create",
        json!({
            "admin_id": admin_id,
            "name": "too-wide",
            "inherit_permissions": false,
            "permissions": ["nodes.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{denied}");

    let (status, target_key) = action(
        &app,
        &owner_token,
        "api_keys.create",
        json!({
            "admin_id": admin_id,
            "name": "target key",
            "inherit_permissions": false,
            "permissions": ["subscriptions.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{target_key}");
    let target_raw = target_key["token"].as_str().unwrap().to_owned();
    let (status, subscriptions) = action(&app, &target_raw, "subscriptions.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{subscriptions}");
    let (status, denied) = action(&app, &target_raw, "api_keys.list", json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

    // Reducing the owning admin's permissions immediately limits its keys.
    let (status, narrowed) = action(
        &app,
        &owner_token,
        "panel.admins.update",
        json!({ "admin_id": admin_id, "permissions": ["api_keys.read"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{narrowed}");
    let (status, denied) = action(&app, &target_raw, "subscriptions.list", json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

    // A scoped admin cannot manage the owner's keys.
    let admin_token = store
        .create_api_key(
            admin_id,
            "admin-session",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;
    let (status, denied) = action(
        &app,
        &admin_token,
        "api_keys.list",
        json!({ "admin_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");

    // Revocation invalidates the raw key, and deleted metadata disappears.
    let target_key_id = target_key["key"]["key_id"].as_u64().unwrap();
    let (status, revoked) = action(
        &app,
        &owner_token,
        "api_keys.update",
        json!({ "key_id": target_key_id, "revoked": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    let (status, _) = action(&app, &target_raw, "subscriptions.list", json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, deleted) = action(
        &app,
        &owner_token,
        "api_keys.delete",
        json!({ "key_id": target_key_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["deleted"], true);

    let (status, settings) = action(&app, &owner_token, "account.settings.get", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{settings}");
    assert!(settings.get("tokens").is_none());
}
