use super::*;

#[sqlx::test(migrations = "./migrations")]
async fn batch_quota_activation_and_errors(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;
    for id in 1..=2 {
        let _ =
            create_empty_subscription_input(&app, &token, json!({ "subscription_id": id })).await;
    }

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.batch_activate_quota",
        json!({ "subscriptions": [1, 2], "gb": 5, "duration_h": 24 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["applied"], 2);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["summary"]["quotas"], 1);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": 2 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["summary"]["quotas"], 1);

    let (status, value) = action(
        &app,
        &token,
        "subscriptions.batch_activate_quota",
        json!({ "subscriptions": [1, 99], "gb": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
}

#[sqlx::test(migrations = "./migrations")]
async fn create_subscription_allocates_machine_ids(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;

    let (status, first) = action(&app, &token, "subscriptions.create", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let first_id = first["subscription_id"].as_u64().unwrap();
    assert_eq!(first["created"], true);

    let (status, second) = action(&app, &token, "subscriptions.create", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    let second_id = second["subscription_id"].as_u64().unwrap();
    assert_ne!(first_id, second_id);

    let (status, list) = action(&app, &token, "subscriptions.list", json!({ "limit": 10 })).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["total"], 2);
}

#[sqlx::test(migrations = "./migrations")]
async fn create_subscription_accepts_name_and_starter_package(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({
            "name": "alice",
            "gb": 5,
            "duration_h": 24,
            "device_limit": 2,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let id = created["subscription_id"].as_u64().unwrap();
    assert_eq!(created["name"], "alice");
    assert!(created["quota_id"].as_u64().is_some());

    let (status, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["name"], "alice");
    assert_eq!(detail["summary"]["quotas"], 1);
    assert!(detail["summary"]["access_group_id"].is_null());

    let (status, list) = action(
        &app,
        &token,
        "subscriptions.list",
        json!({ "query": "alice" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["total"], 1);
    assert_eq!(list["subscriptions"][0]["name"], "alice");
}

#[sqlx::test(migrations = "./migrations")]
async fn create_subscription_can_issue_a_user_template(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;

    let outbound = import_outbound(
        &app,
        &token,
        json!({
            "name": "direct",
            "protocol": "direct",
            "settings": {},
            "node_ids": [],
        }),
    )
    .await;
    let outbound_id = outbound["outbound_id"].as_str().unwrap();

    let template = import_template_ok(
        &app,
        &token,
        json!({
            "name": "Eco",
            "description": "1 GB test",
            "quota_gb": 1,
            "duration_h": 720,
            "device_limit": 3,
            "burnable": true,
            "inbound_ids": [],
            "outbound_ids": [outbound_id],
        }),
    )
    .await;
    let template_id = template["template_id"].as_str().unwrap();

    let (status, created) = action(
        &app,
        &token,
        "subscriptions.create",
        json!({
            "name": "eco-user",
            "template_id": template_id,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let id = created["subscription_id"].as_u64().unwrap();
    assert_eq!(created["template_id"], template_id);
    assert!(created["subscription_url"].as_str().is_some());
    assert!(created["quota_id"].as_u64().is_some());

    let (status, detail) = action(
        &app,
        &token,
        "subscriptions.get",
        json!({ "subscription_id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["summary"]["quotas"], 1);
    assert_eq!(
        detail["summary"]["access_group_id"],
        template["access_group_id"]
    );
    assert!(detail.get("packages").is_none());

    let (status, access) = action(
        &app,
        &token,
        "subscriptions.access",
        json!({ "subscription_id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{access}");
    assert_eq!(access["routes"].as_array().unwrap().len(), 1);
    assert_eq!(access["routes"][0]["inbound_id"], Value::Null);
    assert_eq!(access["routes"][0]["outbound_id"], outbound_id);
}

#[sqlx::test(migrations = "./migrations")]
async fn change_password_requires_the_current_password(pool: sqlx::PgPool) {
    let (app, token) = owner_app(&pool).await;

    let (status, value) = action(
        &app,
        &token,
        "account.password.change",
        json!({
            "current_password": "wrong password",
            "new_password": "a brand new password",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "account.password.change",
        json!({
            "current_password": PASSWORD,
            "new_password": "a brand new password",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

    let store = PgStore::from_pool(pool);
    assert!(
        store
            .verify_login("root", "a brand new password")
            .await
            .unwrap()
            .is_some()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn own_subscription_scope_filters_users(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());

    let (status, admin) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "own-scope",
            "password": "own-scope-password",
            "permissions": [],
            "own_permissions": ["subscriptions.read", "subscriptions.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    let admin_id = admin["admin"]["admin_id"].as_u64().unwrap();
    assert_eq!(
        admin["admin"]["own_permissions"],
        json!(["subscriptions.read", "subscriptions.write"])
    );
    let admin_token = store
        .create_api_key(
            admin_id,
            "own-scope-client",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;
    // The call above uses the old argument order intentionally caught by
    // the compiler if it changes again.

    let (status, _) = action(
        &app,
        &owner_token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1, "name": "owner-user" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Rows created outside an authenticated panel path are unowned. They stay
    // owner-only: own-scoped admins neither list nor fetch them.
    store
        .insert_subscription_named(
            &sheed::billing::Subscription::new(3),
            Some("unowned-user"),
            1,
            1_800_000_000,
        )
        .await
        .unwrap();
    let (status, created) = action(
        &app,
        &admin_token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 2, "name": "admin-user" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["created"], true);

    let (status, listed) = action(&app, &admin_token, "subscriptions.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let users = listed["subscriptions"].as_array().unwrap();
    assert_eq!(users.len(), 1, "{listed}");
    assert_eq!(users[0]["subscription_id"], 2);

    let (status, denied) = action(
        &app,
        &admin_token,
        "subscriptions.get",
        json!({ "subscription_id": 3 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
    let (status, owner_unowned) = action(
        &app,
        &owner_token,
        "subscriptions.get",
        json!({ "subscription_id": 3 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_unowned}");

    let (status, denied) = action(
        &app,
        &admin_token,
        "subscriptions.get",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
    let (status, denied) = action(
        &app,
        &admin_token,
        "subscriptions.set_devices",
        json!({ "subscription_id": 1, "devices": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
    let (status, credit) = action(
        &app,
        &admin_token,
        "subscriptions.set_devices",
        json!({ "subscription_id": 2, "devices": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{credit}");

    let (status, owner_list) = action(&app, &owner_token, "subscriptions.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{owner_list}");
    assert_eq!(owner_list["subscriptions"].as_array().unwrap().len(), 3);
}

#[sqlx::test(migrations = "./migrations")]
async fn own_scope_cannot_mutate_shared_access_configuration(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let (status, admin) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "own-scope-config",
            "password": "own-scope-password",
            "permissions": [],
            "own_permissions": ["subscriptions.read", "subscriptions.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    let admin_id = admin["admin"]["admin_id"].as_u64().unwrap();
    let admin_token = store
        .create_api_key(
            admin_id,
            "own-scope-config-client",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;

    let (status, group) = action(
        &app,
        &owner_token,
        "access_groups.import",
        json!({
            "name": "owner group",
            "description": "",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let group_id = group["access_group_id"].as_str().unwrap().to_owned();
    let (status, template) = action(
        &app,
        &owner_token,
        "provisioning_templates.import",
        json!({
            "access_group_id": group_id,
            "name": "owner template",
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

    let (status, _) = action(
        &app,
        &admin_token,
        "access_groups.import",
        json!({
            "name": "admin group",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = action(
        &app,
        &admin_token,
        "access_groups.set_access",
        json!({
            "access_group_id": group_id,
            "inbound_ids": [],
            "outbound_ids": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = action(
        &app,
        &admin_token,
        "access_groups.delete",
        json!({ "access_group_id": group_id }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = action(
        &app,
        &admin_token,
        "provisioning_templates.import",
        json!({
            "access_group_id": group_id,
            "name": "admin template",
            "description": "",
            "quota_gb": 0,
            "duration_h": 0,
            "device_limit": 0,
            "burnable": false,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = action(
        &app,
        &admin_token,
        "provisioning_templates.delete",
        json!({ "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, group_after) = action(
        &app,
        &owner_token,
        "access_groups.get",
        json!({ "access_group_id": group_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group_after}");
    assert_eq!(group_after["name"], "owner group");
    assert_eq!(group_after["inbound_ids"], json!([]));
    assert_eq!(group_after["outbound_ids"], json!([]));
}

#[sqlx::test(migrations = "./migrations")]
async fn own_scope_channels_do_not_leak_sibling_subscriptions(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let (status, admin) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "own-scope-channels",
            "password": "own-scope-password",
            "permissions": [],
            "own_permissions": ["subscriptions.read", "subscriptions.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    let admin_id = admin["admin"]["admin_id"].as_u64().unwrap();
    let admin_token = store
        .create_api_key(
            admin_id,
            "own-scope-channels-client",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;

    let _ = create_empty_subscription(&app, &owner_token, 1).await;
    let (status, group) = action(
        &app,
        &owner_token,
        "access_groups.import",
        json!({
            "name": "Shared group",
            "inbound_ids": [],
            "outbound_ids": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let group_id = group["access_group_id"].as_str().unwrap().to_owned();
    let (status, template) = action(
        &app,
        &owner_token,
        "provisioning_templates.import",
        json!({
            "access_group_id": group_id,
            "name": "Shared template",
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
    let (status, owner_granted) = action(
        &app,
        &owner_token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_granted}");
    let owner_url = owner_granted["subscription_url"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _) = action(
        &app,
        &admin_token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 2, "name": "admin-channel" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, admin_granted) = action(
        &app,
        &admin_token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 2, "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin_granted}");
    let admin_url = admin_granted["subscription_url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(owner_url, admin_url);

    // Put both channels under the same public user while keeping distinct managers.
    let (status, moved) = action(
        &app,
        &owner_token,
        "subscriptions.set_user",
        json!({ "subscription_id": 2, "user_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{moved}");

    let (status, channels) = action(
        &app,
        &admin_token,
        "subscriptions.channels",
        json!({ "subscription_id": 2 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{channels}");
    let entries = channels["channels"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{channels}");
    assert_eq!(entries[0]["subscription_id"], 2);
    assert_eq!(entries[0]["subscription_url"], admin_url);
    assert_eq!(channels["canonical_url"], admin_url);
}
