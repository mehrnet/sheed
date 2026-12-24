use super::*;

#[sqlx::test(migrations = "./migrations")]
async fn exhausted_subscription_blackholes_all_its_routes(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service
        .store()
        .upsert_node(node_a(), "token", [5u8; 32], T0)
        .await
        .unwrap();

    let inbound = service
        .store()
        .upsert_inbound(
            InboundInput {
                id: None,
                name: "wg".into(),
                protocol: "wireguard".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node_a().to_string()],
                users: vec![],
            },
            T0,
        )
        .await
        .unwrap();
    let vip_out = service
        .store()
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "vip".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node_a().to_string()],
            },
            T0,
        )
        .await
        .unwrap();
    let std_out = service
        .store()
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "standard".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node_a().to_string()],
            },
            T0,
        )
        .await
        .unwrap();
    let template = provisioning_template(
        service.store(),
        "tier",
        vec![inbound.id.clone()],
        vec![vip_out.id.clone(), std_out.id.clone()],
        1,
        0,
        0,
        true,
        T0,
    )
    .await;
    service.assign(node_a(), SUB, T0).await.unwrap();
    service
        .store()
        .apply_provisioning_template(SUB, &template.template_id, "vip-token", T0)
        .await
        .unwrap();
    service
        .store()
        .set_subscription_route(SUB, None, &vip_out.id, T0)
        .await
        .unwrap();
    service
        .store()
        .set_subscription_route(SUB, Some(&inbound.id), &std_out.id, T0)
        .await
        .unwrap();

    let routes = service.store().routes_for_node(node_a()).await.unwrap();
    let vip_mark = routes
        .iter()
        .find(|route| route.outbound_id == vip_out.id)
        .unwrap()
        .fwmark;
    let std_mark = routes
        .iter()
        .find(|route| route.outbound_id == std_out.id)
        .unwrap()
        .fwmark;

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0 + 10)
        .await
        .unwrap();
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref()),
            _ => None,
        })
        .expect("desired policy");
    Message::Policy(Box::new((*policy).clone()))
        .validate()
        .expect("generated node policy must pass semantic validation");
    assert!(
        !policy
            .routes
            .iter()
            .find(|route| route.fwmark == vip_mark)
            .unwrap()
            .blackhole,
        "fresh subscription must stay routed"
    );
    assert!(
        !policy
            .routes
            .iter()
            .find(|route| route.fwmark == std_mark)
            .unwrap()
            .blackhole,
        "fresh subscription must route every allowed outbound"
    );

    service.burn_quota(SUB, 0, T0 + 10).await.unwrap();

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A + 1), T0 + 20)
        .await
        .unwrap();
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref()),
            _ => None,
        })
        .expect("re-planned policy");
    let vip_route = policy
        .routes
        .iter()
        .find(|route| route.fwmark == vip_mark)
        .expect("vip route");
    let std_route = policy
        .routes
        .iter()
        .find(|route| route.fwmark == std_mark)
        .expect("standard route");
    assert!(vip_route.blackhole, "exhausted subscription must blackhole");
    assert!(
        std_route.blackhole,
        "quota exhaustion applies to every route of the subscription"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn direct_quota_top_up_unblocks_an_exhausted_subscription_route(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service
        .store()
        .upsert_node(node_a(), "token", [5u8; 32], T0)
        .await
        .unwrap();
    let outbound = service
        .store()
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node_a().to_string()],
            },
            T0,
        )
        .await
        .unwrap();
    let template = provisioning_template(
        service.store(),
        "legacy",
        vec![],
        vec![outbound.id.clone()],
        1,
        0,
        0,
        true,
        T0,
    )
    .await;
    service.assign(node_a(), SUB, T0).await.unwrap();
    service
        .store()
        .apply_provisioning_template(SUB, &template.template_id, "legacy-token", T0)
        .await
        .unwrap();
    service
        .store()
        .set_subscription_route(SUB, None, &outbound.id, T0)
        .await
        .unwrap();
    service.burn_quota(SUB, 0, T0 + 1).await.unwrap();

    service
        .activate(SUB, quota(100, 720, 10), T0 + 2)
        .await
        .unwrap();

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0 + 10)
        .await
        .unwrap();
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref()),
            _ => None,
        })
        .expect("desired policy");
    let route = policy
        .routes
        .iter()
        .find(|route| route.subscription_id == SUB)
        .expect("subscription route");
    assert!(
        !route.blackhole,
        "direct quota top-up must unblock the route"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn a_later_quota_top_up_keeps_the_route_open(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service
        .store()
        .upsert_node(node_a(), "token", [5u8; 32], T0)
        .await
        .unwrap();
    let outbound = service
        .store()
        .upsert_outbound(
            OutboundInput {
                id: None,
                name: "direct".into(),
                protocol: "direct".into(),
                settings: serde_json::json!({}),
                enabled: true,
                nodes: vec![node_a().to_string()],
            },
            T0,
        )
        .await
        .unwrap();
    let template = provisioning_template(
        service.store(),
        "first",
        vec![],
        vec![outbound.id.clone()],
        1,
        0,
        0,
        true,
        T0,
    )
    .await;
    service.assign(node_a(), SUB, T0).await.unwrap();
    service
        .store()
        .apply_provisioning_template(SUB, &template.template_id, "first-token", T0)
        .await
        .unwrap();
    service
        .activate(SUB, quota(1, 720, 0), T0 + 1)
        .await
        .unwrap();
    service
        .store()
        .set_subscription_route(SUB, None, &outbound.id, T0)
        .await
        .unwrap();
    service.burn_quota(SUB, 0, T0 + 2).await.unwrap();

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0 + 10)
        .await
        .unwrap();
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref()),
            _ => None,
        })
        .expect("desired policy");
    let route = policy
        .routes
        .iter()
        .find(|route| route.subscription_id == SUB)
        .expect("subscription route");
    assert!(
        !route.blackhole,
        "a later quota on the same subscription must keep the route open"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn exhausting_one_subscription_leaves_other_subscriptions_routed(pool: sqlx::PgPool) {
    let mut service = make_service(pool.clone(), key());
    for subscription in [SUB, 43] {
        service
            .insert_empty_subscription(subscription, T0)
            .await
            .unwrap();
    }
    service
        .store()
        .upsert_node(node_a(), "token", [5u8; 32], T0)
        .await
        .unwrap();

    for (subscription, name) in [(SUB, "vip"), (43, "standard")] {
        let outbound = service
            .store()
            .upsert_outbound(
                OutboundInput {
                    id: None,
                    name: name.into(),
                    protocol: "direct".into(),
                    settings: serde_json::json!({}),
                    enabled: true,
                    nodes: vec![node_a().to_string()],
                },
                T0,
            )
            .await
            .unwrap();
        let template = provisioning_template(
            service.store(),
            &format!("{name}-template"),
            vec![],
            vec![outbound.id.clone()],
            1,
            0,
            0,
            true,
            T0,
        )
        .await;
        service.assign(node_a(), subscription, T0).await.unwrap();
        service
            .store()
            .apply_provisioning_template(
                subscription,
                &template.template_id,
                &format!("subscription-token-{subscription}"),
                T0,
            )
            .await
            .unwrap();
        service
            .store()
            .set_subscription_route(subscription, None, &outbound.id, T0)
            .await
            .unwrap();
    }

    let routes = service.store().routes_for_node(node_a()).await.unwrap();
    let vip_mark = routes
        .iter()
        .find(|route| route.subscription_id == SUB)
        .unwrap()
        .fwmark;
    let standard_mark = routes
        .iter()
        .find(|route| route.subscription_id == 43)
        .unwrap()
        .fwmark;

    service.burn_quota(SUB, 0, T0 + 10).await.unwrap();

    let conn = service.connect();
    let out = service
        .handle(conn, hello(node_a(), EPOCH_A), T0 + 10)
        .await
        .unwrap();
    let policy = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Policy(policy) => Some(policy.as_ref()),
            _ => None,
        })
        .expect("desired policy");
    assert!(
        policy
            .routes
            .iter()
            .find(|route| route.fwmark == vip_mark)
            .unwrap()
            .blackhole
    );
    assert!(
        !policy
            .routes
            .iter()
            .find(|route| route.fwmark == standard_mark)
            .unwrap()
            .blackhole
    );
}
