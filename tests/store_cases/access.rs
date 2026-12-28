use super::*;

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
    let remaining_tokens: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM api_tokens WHERE user_id = $1")
            .bind(admin.admin_id as i64)
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(remaining_tokens, 0);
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
                    "interface": { "private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM=", "address": "10.66.0.1/24" }
                }),
                enabled: true,
                nodes: vec![nid(5).to_string()],
                users: vec![InboundUserInput {
                    subscription_id: 1,
                    credentials: serde_json::json!({
                        "public_key": "L/wdBjh++Lt6NDErbGw/aRVQaEUIw85+44iTdaGNb6A=",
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
                settings: serde_json::json!({"interface": {"private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM="}}),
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
                settings: serde_json::json!({"interface": {"private_key": "owg2h+4RGRL32vLQv7NkfHpOyQoFmEy966xCAwNqlzU="}}),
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
                quota_bytes: Some(10 * 1_073_741_824),
                validity_seconds: Some(720 * 3600),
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
async fn direct_assignments_validate_nodes_and_subscriptions(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let node = nid(5);
    store
        .upsert_node(node, "token", [5u8; 32], NOW)
        .await
        .unwrap();
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();

    assert!(store.save_assignment(nid(99), 1).await.is_err());
    assert!(store.save_assignment(node, 999).await.is_err());
    assert!(store.save_assignments(node, &[1, 999]).await.is_err());
    assert!(store.assignments_for(node).await.unwrap().is_empty());
    store.set_node_revoked(node, true).await.unwrap();
    assert!(store.save_assignment(node, 1).await.is_err());
    assert!(store.assignments_for(node).await.unwrap().is_empty());
}

#[sqlx::test]
async fn inbound_node_changes_clean_listener_groups_and_delete_removes_routes(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool.clone());
    let node = nid(5);
    store
        .upsert_node(node, "token", [5u8; 32], NOW)
        .await
        .unwrap();
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    let outbound = store
        .upsert_outbound(
            OutboundInput {
                id: Some("direct".into()),
                name: "direct".into(),
                protocol: "direct".into(),
                settings: json!({}),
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
                id: Some("wg-cleanup".into()),
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: json!({
                    "interface": {
                        "private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM=",
                        "address": "10.66.0.1/24",
                        "listen_port": 51820
                    }
                }),
                enabled: true,
                nodes: vec![node.to_string()],
                users: vec![],
            },
            NOW,
        )
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO subscription_routes
            (subscription_id, inbound_id, outbound_id, updated_at)
         VALUES (1, $1, $2, $3)",
    )
    .bind(&inbound.id)
    .bind(&outbound.id)
    .bind(NOW as i64)
    .execute(&pool)
    .await
    .unwrap();
    let desired = vec![ListenerGroupInput {
        inbound_id: inbound.id.clone(),
        outbound_id: outbound.id.clone(),
        base_port: 51820,
        base_address: Some("10.66.0.0/24".into()),
    }];
    assert_eq!(
        store
            .ensure_listener_groups(node, &desired, NOW)
            .await
            .unwrap()
            .len(),
        1
    );

    store
        .set_inbound_nodes(&inbound.id, &[], NOW + 1)
        .await
        .unwrap();
    assert!(store.list_listener_groups().await.unwrap().is_empty());
    store
        .set_inbound_nodes(&inbound.id, &[node.to_string()], NOW + 2)
        .await
        .unwrap();
    store
        .set_outbound_nodes(&outbound.id, &[], NOW + 3)
        .await
        .unwrap();
    assert!(
        store
            .ensure_listener_groups(node, &desired, NOW + 4)
            .await
            .is_err(),
        "unassigned inbound/outbound pairs must not allocate a listener group"
    );
    store
        .set_outbound_nodes(&outbound.id, &[node.to_string()], NOW + 5)
        .await
        .unwrap();
    assert_eq!(
        store
            .ensure_listener_groups(node, &desired, NOW + 6)
            .await
            .unwrap()
            .len(),
        1
    );
    store.delete_inbound(&inbound.id).await.unwrap();
    let routes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM subscription_routes WHERE inbound_id = $1")
            .bind(&inbound.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(routes, 0, "deleting an inbound must prune its routes");
    assert!(store.list_listener_groups().await.unwrap().is_empty());
}

#[sqlx::test]
async fn inbound_reimport_preserves_provisioned_by(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    let inbound = store
        .upsert_inbound(
            InboundInput {
                id: Some("wg-provenance".into()),
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: json!({"interface": {"private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM="}}),
                enabled: true,
                nodes: vec![],
                users: vec![],
            },
            NOW,
        )
        .await
        .unwrap();
    assert!(
        store
            .ensure_inbound_user(
                &inbound.id,
                1,
                &json!({"public_key": "L/wdBjh++Lt6NDErbGw/aRVQaEUIw85+44iTdaGNb6A=", "allowed_ips": "10.66.0.2/32"}),
                "group-a",
                NOW + 1,
            )
            .await
            .unwrap()
    );
    store
        .upsert_inbound(
            InboundInput {
                id: Some(inbound.id.clone()),
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: json!({"interface": {"private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM="}}),
                enabled: true,
                nodes: vec![],
                users: vec![InboundUserInput {
                    subscription_id: 1,
                    credentials: json!({"public_key": "L/wdBjh++Lt6NDErbGw/aRVQaEUIw85+44iTdaGNb6A=", "allowed_ips": "10.66.0.2/32"}),
                    enabled: true,
                }],
            },
            NOW + 2,
        )
        .await
        .unwrap();
    let provisioned_by: Option<String> = sqlx::query_scalar(
        "SELECT provisioned_by FROM inbound_users
         WHERE inbound_id = $1 AND subscription_id = 1",
    )
    .bind(&inbound.id)
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(provisioned_by.as_deref(), Some("group-a"));
}

#[sqlx::test]
async fn access_group_reconciliation_preserves_manual_assignments(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool.clone());
    for node in [5u128, 6, 7] {
        store
            .upsert_node(nid(node), "token", [node as u8; 32], NOW)
            .await
            .unwrap();
    }
    store
        .insert_subscription(&Subscription::new(1), 1, NOW)
        .await
        .unwrap();
    let inbound = store
        .upsert_inbound(
            InboundInput {
                id: Some("prov-in".into()),
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: json!({
                    "interface": {
                        "private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM=",
                        "address": "10.66.0.1/24",
                        "listen_port": 51820
                    }
                }),
                enabled: true,
                nodes: vec![nid(5).to_string(), nid(6).to_string(), nid(7).to_string()],
                users: Vec::new(),
            },
            NOW,
        )
        .await
        .unwrap();
    // Node 5 is manual before the group is applied.
    store.save_assignment(nid(5), 1).await.unwrap();
    let group = store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: Some("group-prov".into()),
                name: "Provisioned".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: vec![inbound.id.clone()],
                outbound_ids: Vec::new(),
            },
            NOW + 1,
        )
        .await
        .unwrap();
    store
        .set_subscription_access_group(1, &group.access_group_id, None, NOW + 2)
        .await
        .unwrap();
    // Node 7's auto assignment is then taken over manually.
    store.save_assignment(nid(7), 1).await.unwrap();

    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT node_id, provisioned_by FROM assignments
         WHERE subscription_id = 1 ORDER BY node_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(
        rows[0].1, None,
        "pre-existing manual assignment stays manual"
    );
    assert_eq!(rows[1].1.as_deref(), Some("group-prov"));
    assert_eq!(
        rows[2].1, None,
        "explicit assignment clears auto provenance"
    );

    store
        .upsert_access_group(
            AccessGroupInput {
                access_group_id: Some(group.access_group_id.clone()),
                name: "Provisioned".into(),
                description: String::new(),
                enabled: true,
                inbound_ids: Vec::new(),
                outbound_ids: Vec::new(),
            },
            NOW + 3,
        )
        .await
        .unwrap();
    assert_eq!(store.assignments_for(nid(5)).await.unwrap(), vec![1]);
    assert!(
        store.assignments_for(nid(6)).await.unwrap().is_empty(),
        "auto assignment is removed"
    );
    assert_eq!(
        store.assignments_for(nid(7)).await.unwrap(),
        vec![1],
        "manual takeover survives group reconciliation"
    );
}
