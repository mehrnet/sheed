//! Subscription packaging, profile, and admin API tests.

mod common;
use common::*;

use axum::body::Body;
use axum::http::{StatusCode, header};
use serde_json::json;
use sheed::panel::api::router;
use sheed::store::PgStore;
use tower::ServiceExt;

#[sqlx::test(migrations = "./migrations")]
async fn amneziawg_package_profiles_and_download_are_served(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, _) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = action(
        &app,
        &token,
        "nodes.provision",
        json!({
            "node_id": NODE_ID,
            "token": "node-secret",
            "cert_fingerprint": "55".repeat(32)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "awg.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "awg-main",
            "protocol": "amneziawg",
            "settings": {
                "interface": {
                    "private_key": "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820,
                    "jc": 4,
                    "jmin": 40,
                    "jmax": 70,
                    "s1": 50,
                    "s2": 100,
                    "h1": 1,
                    "h2": 2,
                    "h3": 3,
                    "h4": 4
                }
            },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inbound}");
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, outbound) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "lab-direct",
            "protocol": "direct",
            "settings": {
                "display_name": "Germany · Frankfurt",
                "country": "DE",
                "country_name": "Germany"
            },
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{outbound}");
    let outbound_id = outbound["outbound_id"].as_str().unwrap().to_owned();

    let (status, template) = import_template(
        &app,
        &token,
        json!({
            "name": "AWG package",
            "description": "AmneziaWG only",
            "quota_gb": 1,
            "duration_h": 720,
            "device_limit": 3,
            "burnable": true,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    let template_id = template["template_id"].as_str().unwrap().to_owned();

    let (status, granted) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    let (status, detail) = action(
        &app,
        &token,
        "inbounds.get",
        json!({ "inbound_id": inbound_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["users"][0]["subscription_id"], 1);
    assert!(
        detail["users"][0]["credentials"]["private_key"]
            .as_str()
            .is_some_and(|key| !key.is_empty())
    );

    // Package issuance must create a default route; otherwise the public page
    // has no profile to download.
    let (status, access) = action(
        &app,
        &token,
        "subscriptions.access",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{access}");
    let routes = access["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 1, "{access}");
    assert!(routes[0]["inbound_id"].is_null(), "{access}");
    assert_eq!(routes[0]["outbound_id"], outbound_id);

    let url = granted["subscription_url"].as_str().unwrap();
    let path = url
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default()
        .trim_start_matches('/');
    let base = format!("/{path}");

    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{base}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    let profiles = view["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 1, "{view}");
    let options = profiles[0]["endpoints"][0]["options"].as_array().unwrap();
    assert_eq!(options.len(), 1, "{view}");
    assert_eq!(options[0]["protocol"], "amneziawg");
    let download = options[0]["url"].as_str().unwrap();
    assert!(download.contains("format=wireguard"), "{download}");

    let response = app
        .oneshot(request("GET", download).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/x-wireguard-profile"
    );
    let disposition = response
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        disposition.starts_with("attachment; filename=\"user-1-"),
        "{disposition}"
    );
    assert!(disposition.contains("wireguard"), "{disposition}");
    assert!(disposition.ends_with(".conf\""), "{disposition}");
    let config = body_text(response).await;
    assert!(config.starts_with("[Interface]"), "{config}");
    assert!(config.contains("PrivateKey = "), "{config}");
    assert!(config.contains("Address = 10.66.0.2/32"), "{config}");
    assert!(config.contains("Jc = 4"), "{config}");
    assert!(config.contains("Jmin = 40"), "{config}");
    assert!(config.contains("Jmax = 70"), "{config}");
    assert!(config.contains("S1 = 50"), "{config}");
    assert!(config.contains("S2 = 100"), "{config}");
    assert!(config.contains("H1 = 1"), "{config}");
    assert!(config.contains("Endpoint = awg.test:51820"), "{config}");
    assert!(config.contains("AllowedIPs = 0.0.0.0/0"), "{config}");
}

#[sqlx::test(migrations = "./migrations")]
async fn one_access_group_per_subscription_and_stacked_quotas(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, _) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = action(
        &app,
        &token,
        "nodes.provision",
        json!({
            "node_id": NODE_ID,
            "token": "node-secret",
            "cert_fingerprint": "55".repeat(32)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "vpn.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, economy_inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "economy-wg",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": "server-private-economy",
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
    assert_eq!(status, StatusCode::OK, "{economy_inbound}");
    let economy_inbound_id = economy_inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, vip_inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "vip-wg",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": "server-private-vip",
                    "address": "10.67.0.1/24",
                    "listen_port": 51821
                }
            },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vip_inbound}");
    let vip_inbound_id = vip_inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, economy_outbound) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "economy-exit",
            "protocol": "direct",
            "settings": {
                "display_name": "Germany · Frankfurt",
                "country": "DE",
                "country_name": "Germany"
            },
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{economy_outbound}");
    let economy_outbound_id = economy_outbound["outbound_id"].as_str().unwrap().to_owned();

    let (status, vip_outbound) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "vip-exit",
            "protocol": "direct",
            "settings": {
                "display_name": "United States · New York",
                "country": "US",
                "country_name": "United States"
            },
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vip_outbound}");
    let vip_outbound_id = vip_outbound["outbound_id"].as_str().unwrap().to_owned();

    let (status, economy_template) = import_template(
        &app,
        &token,
        json!({
            "name": "Economy",
            "description": "Everyday browsing",
            "quota_gb": 5,
            "duration_h": 720,
            "device_limit": 3,
            "burnable": false,
            "inbound_ids": [economy_inbound_id.clone()],
            "outbound_ids": [economy_outbound_id.clone()],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{economy_template}");
    let economy_template_id = economy_template["template_id"].as_str().unwrap().to_owned();

    let (status, vip_template) = import_template(
        &app,
        &token,
        json!({
            "name": "VIP",
            "description": "Fast dedicated location",
            "quota_gb": 50,
            "duration_h": 720,
            "device_limit": 5,
            "burnable": false,
            "inbound_ids": [vip_inbound_id.clone()],
            "outbound_ids": [vip_outbound_id.clone()],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vip_template}");
    let vip_template_id = vip_template["template_id"].as_str().unwrap().to_owned();

    let (status, economy_grant) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": economy_template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{economy_grant}");
    let economy_url = economy_grant["subscription_url"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.set_route",
        json!({
            "subscription_id": 1,
            "inbound_id": economy_inbound_id,
            "outbound_id": economy_outbound_id
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // A second Access Group on the same subscription is rejected.
    let (status, rejected) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": vip_template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{rejected}");

    // Re-applying the same template keeps the URL and stacks another quota.
    let (status, stacked) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": economy_template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{stacked}");
    assert_eq!(stacked["subscription_url"], economy_url);

    let path = economy_url
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default()
        .trim_start_matches('/');
    let base = format!("/{path}");
    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{base}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(view["subscription_id"], 1);
    assert_eq!(view["access_group_name"], "Economy");
    assert_eq!(view["total_bytes"].as_u64(), Some(10 * 1_073_741_824));
    let quotas = view["quotas"].as_array().unwrap();
    assert_eq!(quotas.len(), 2, "{view}");
    assert!(quotas.iter().any(|quota| quota["active"] == true));
    assert_eq!(view["profiles"].as_array().unwrap().len(), 1);
    assert_eq!(view["profiles"][0]["display_name"], "Germany · Frankfurt");
    let config = view["profiles"][0]["endpoints"][0]["options"][0]["url"]
        .as_str()
        .unwrap();
    assert!(config.contains(&economy_inbound_id));
    assert!(!config.contains(&vip_inbound_id));

    // Another subscription can own the other Access Group.
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 2 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, vip_grant) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 2, "template_id": vip_template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vip_grant}");
    assert_ne!(vip_grant["subscription_url"], economy_url);
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.set_route",
        json!({
            "subscription_id": 2,
            "inbound_id": vip_inbound_id,
            "outbound_id": vip_outbound_id
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let vip_url = vip_grant["subscription_url"].as_str().unwrap();
    let vip_path = format!(
        "/{}",
        vip_url
            .splitn(4, '/')
            .nth(3)
            .unwrap_or_default()
            .trim_start_matches('/')
    );
    let response = app
        .oneshot(
            request("GET", &format!("{vip_path}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let vip_view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(vip_view["subscription_id"], 2);
    assert_eq!(vip_view["access_group_name"], "VIP");
    assert_eq!(vip_view["total_bytes"].as_u64(), Some(50 * 1_073_741_824));
    assert_eq!(
        vip_view["profiles"][0]["display_name"],
        "United States · New York"
    );
    let vip_config = vip_view["profiles"][0]["endpoints"][0]["options"][0]["url"]
        .as_str()
        .unwrap();
    assert!(vip_config.contains(&vip_inbound_id));
    assert!(!vip_config.contains(&economy_inbound_id));
}

#[sqlx::test(migrations = "./migrations")]
async fn direct_outbound_profiles_use_each_nodes_location(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, _) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    for (node_id, address, display_name, country, country_name) in [
        (NODE_ID, "de.test", "Germany · Frankfurt", "DE", "Germany"),
        (
            SECOND_NODE_ID,
            "fi.test",
            "Finland · Helsinki",
            "FI",
            "Finland",
        ),
    ] {
        let (status, _) = action(
            &app,
            &token,
            "nodes.provision",
            json!({
                "node_id": node_id,
                "token": format!("node-secret-{node_id}"),
                "cert_fingerprint": "66".repeat(32)
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = action(
            &app,
            &token,
            "nodes.set_address",
            json!({ "node_id": node_id, "address": address }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = action(
            &app,
            &token,
            "nodes.set_location",
            json!({
                "node_id": node_id,
                "display_name": display_name,
                "country": country,
                "country_name": country_name
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let (status, inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "lab-wg",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": "server-private",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            },
            "node_ids": [NODE_ID, SECOND_NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "public_key": "client-public",
                    "allowed_ips": "10.66.0.2/32"
                },
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inbound}");
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, outbound) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "lab-direct",
            "protocol": "direct",
            "settings": { "display_name": "Direct" },
            "node_ids": [NODE_ID, SECOND_NODE_ID],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{outbound}");
    let outbound_id = outbound["outbound_id"].as_str().unwrap().to_owned();

    let (status, package) = import_template(
        &app,
        &token,
        json!({
            "name": "Lab",
            "description": "",
            "quota_gb": 10,
            "duration_h": 720,
            "device_limit": 3,
            "burnable": false,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{package}");
    let package_id = package["template_id"].as_str().unwrap().to_owned();

    let (status, granted) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": package_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.set_route",
        json!({ "subscription_id": 1, "outbound_id": outbound_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let url = granted["subscription_url"].as_str().unwrap();
    let path = url
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default()
        .trim_start_matches('/');
    let base = format!("/{path}");
    let response = app
        .oneshot(
            request("GET", &format!("{base}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    let profiles = view["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 2, "{view}");
    let germany = profiles
        .iter()
        .find(|profile| profile["country"] == "DE")
        .unwrap();
    assert_eq!(germany["display_name"], "Germany · Frankfurt");
    assert_eq!(germany["endpoints"][0]["address"], "de.test");
    assert!(
        germany["endpoints"][0]["options"][0]["url"]
            .as_str()
            .unwrap()
            .contains(NODE_ID)
    );
    let finland = profiles
        .iter()
        .find(|profile| profile["country"] == "FI")
        .unwrap();
    assert_eq!(finland["display_name"], "Finland · Helsinki");
    assert_eq!(finland["endpoints"][0]["address"], "fi.test");
    assert!(
        finland["endpoints"][0]["options"][0]["url"]
            .as_str()
            .unwrap()
            .contains(SECOND_NODE_ID)
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn reapplying_template_stacks_quotas_without_changing_access(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, _) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = action(
        &app,
        &token,
        "nodes.provision",
        json!({
            "node_id": NODE_ID,
            "token": "node-secret",
            "cert_fingerprint": "77".repeat(32)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "vpn.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "eco-wg",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": "server-private",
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
    assert_eq!(status, StatusCode::OK, "{inbound}");
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, outbound) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "lab-direct",
            "protocol": "direct",
            "settings": { "display_name": "Direct" },
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{outbound}");
    let outbound_id = outbound["outbound_id"].as_str().unwrap().to_owned();

    let (status, template) = import_template(
        &app,
        &token,
        json!({
            "name": "Eco",
            "description": "5 GB · 7 days",
            "quota_gb": 5,
            "duration_h": 168,
            "device_limit": 3,
            "burnable": true,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{template}");
    let template_id = template["template_id"].as_str().unwrap().to_owned();

    let (status, first) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let url = first["subscription_url"].as_str().unwrap().to_owned();
    let (status, second) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["subscription_url"], url);
    assert_eq!(second["access_group_id"], first["access_group_id"]);
    assert_ne!(second["quota_id"], first["quota_id"]);

    let path = format!(
        "/{}",
        url.splitn(4, '/')
            .nth(3)
            .unwrap_or_default()
            .trim_start_matches('/')
    );
    let response = app
        .oneshot(
            request("GET", &format!("{path}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    let quotas = view["quotas"].as_array().unwrap();
    assert_eq!(quotas.len(), 2, "{view}");
    assert_eq!(quotas[0]["total_bytes"].as_u64(), Some(5 * 1_073_741_824));
    assert_eq!(quotas[1]["total_bytes"].as_u64(), Some(5 * 1_073_741_824));
    assert_eq!(quotas[0]["active"], true);
    assert_eq!(quotas[1]["queued"], true);
    assert_eq!(view["total_bytes"].as_u64(), Some(10 * 1_073_741_824));
    let expected_path = format!("/{}", url.splitn(4, '/').nth(3).unwrap_or_default());
    assert_eq!(view["subscription_url"], expected_path);
}

#[sqlx::test(migrations = "./migrations")]
async fn multi_channel_user_exposes_each_subscription_independently(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, _) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 1, "name": "Eco" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = action(
        &app,
        &token,
        "subscriptions.create_empty",
        json!({ "subscription_id": 2, "user_id": 1, "name": "Pro" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = action(
        &app,
        &token,
        "nodes.provision",
        json!({
            "node_id": NODE_ID,
            "token": "node-secret",
            "cert_fingerprint": "88".repeat(32)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = action(
        &app,
        &token,
        "nodes.set_address",
        json!({ "node_id": NODE_ID, "address": "vpn.test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, inbound) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "shared-wg",
            "protocol": "wireguard",
            "settings": {
                "interface": {
                    "private_key": "server-private",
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
    assert_eq!(status, StatusCode::OK, "{inbound}");
    let inbound_id = inbound["inbound_id"].as_str().unwrap().to_owned();

    let (status, outbound) = action(
        &app,
        &token,
        "outbounds.import",
        json!({
            "name": "lab-direct",
            "protocol": "direct",
            "settings": { "display_name": "Direct" },
            "node_ids": [NODE_ID],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{outbound}");
    let outbound_id = outbound["outbound_id"].as_str().unwrap().to_owned();

    let (status, eco_template) = import_template(
        &app,
        &token,
        json!({
            "name": "Eco",
            "description": "5 GB · 7 days",
            "quota_gb": 5,
            "duration_h": 168,
            "device_limit": 3,
            "burnable": true,
            "inbound_ids": [inbound_id.clone()],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{eco_template}");
    let eco_template_id = eco_template["template_id"].as_str().unwrap().to_owned();

    let (status, pro_template) = import_template(
        &app,
        &token,
        json!({
            "name": "Pro",
            "description": "10 GB · 7 days",
            "quota_gb": 10,
            "duration_h": 168,
            "device_limit": 5,
            "burnable": true,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pro_template}");
    let pro_template_id = pro_template["template_id"].as_str().unwrap().to_owned();

    let (status, eco_grant) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 1, "template_id": eco_template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{eco_grant}");
    let eco_url = eco_grant["subscription_url"].as_str().unwrap().to_owned();

    let (status, pro_grant) = action(
        &app,
        &token,
        "subscriptions.apply_template",
        json!({ "subscription_id": 2, "template_id": pro_template_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pro_grant}");
    let pro_url = pro_grant["subscription_url"].as_str().unwrap().to_owned();

    for subscription_id in [1, 2] {
        let (status, _) = action(
            &app,
            &token,
            "subscriptions.set_route",
            json!({ "subscription_id": subscription_id, "outbound_id": outbound_id }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let eco_path = format!(
        "/{}",
        eco_url
            .splitn(4, '/')
            .nth(3)
            .unwrap_or_default()
            .trim_start_matches('/')
    );
    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{eco_path}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(view["subscription_id"], 1);
    assert_eq!(view["access_group_name"], "Eco");
    assert_eq!(view["total_bytes"].as_u64(), Some(5 * 1_073_741_824));
    assert_eq!(view["profiles"][0]["display_name"], "Direct");
    assert!(
        !view["profiles"][0]["endpoints"][0]["options"][0]["url"]
            .as_str()
            .unwrap()
            .contains("subscription=")
    );

    let pro_path = format!(
        "/{}",
        pro_url
            .splitn(4, '/')
            .nth(3)
            .unwrap_or_default()
            .trim_start_matches('/')
    );
    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{pro_path}?format=json"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let pro_view: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(pro_view["subscription_id"], 2);
    assert_eq!(pro_view["access_group_name"], "Pro");
    assert_eq!(pro_view["total_bytes"].as_u64(), Some(10 * 1_073_741_824));
    assert_ne!(pro_view["subscription_url"], view["subscription_url"]);

    let (status, channels) = action(
        &app,
        &token,
        "subscriptions.channels",
        json!({ "subscription_id": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{channels}");
    assert_eq!(channels["user_id"], 1);
    let entries = channels["channels"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["subscription_url"], channels["canonical_url"]);
    assert_eq!(
        entries[0]["access_group_id"],
        eco_template["access_group_id"]
    );
    assert_eq!(
        entries[1]["access_group_id"],
        pro_template["access_group_id"]
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn panel_admin_management_actions_and_public_docs(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));

    let response = app
        .clone()
        .oneshot(request("GET", "/docs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let docs = body_text(response).await;
    assert!(docs.contains("panel.admins.create"), "{docs}");
    assert!(docs.contains("Panel management API"), "{docs}");
    assert!(docs.contains("Owner and admin accounts"), "{docs}");
    assert!(docs.contains("Users are subscriptions"), "{docs}");
    assert!(docs.contains("backups.write"), "{docs}");

    let response = app
        .clone()
        .oneshot(request("GET", "/api/v1/docs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let docs = body(response).await;
    assert!(
        docs["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|action| { action["id"] == "panel.admins.create" })
    );
    let scopes = docs["scopes"].as_array().unwrap();
    let scope_ids = scopes
        .iter()
        .map(|scope| scope["id"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(scope_ids.contains(&"backups.write"));
    assert!(scope_ids.contains(&"panel.admins.write"));
    assert_eq!(docs["account_model"]["panel_accounts"][1], "admin");
    assert_eq!(docs["contract_hash"], sheed::panel::api_contract::hash());
    for action in docs["actions"].as_array().unwrap() {
        for permission in action["permissions"].as_array().unwrap() {
            let permission = permission.as_str().unwrap();
            assert!(
                scope_ids.contains(&permission),
                "action {} uses undocumented scope {permission}",
                action["id"]
            );
        }
    }

    let token = seed_owner(&pool).await;
    let (status, created) = action(
        &app,
        &token,
        "panel.admins.create",
        json!({
            "username":"ops",
            "password":"ops-password",
            "permissions":["subscriptions.read","nodes.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let admin_id = created["admin"]["admin_id"].as_u64().unwrap();
    assert_eq!(created["admin"]["role"], "admin");
    assert_eq!(created["admin"]["permissions"][0], "subscriptions.read");

    let (status, listed) = action(&app, &token, "panel.admins.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["admins"].as_array().unwrap().len(), 2);

    let response = app
        .clone()
        .oneshot(
            request("GET", "/api/v1/manifest")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let owner_manifest = body(response).await;
    assert!(
        owner_manifest["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|action| { action["id"] == "panel.admins.create" })
    );

    let admin_token = PgStore::from_pool(pool.clone())
        .create_api_key(admin_id, "ops-api", "", None, None, 1_800_000_000, None)
        .await
        .unwrap()
        .0;
    let response = app
        .clone()
        .oneshot(
            request("GET", "/api/v1/manifest")
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let admin_manifest = body(response).await;
    assert!(
        !admin_manifest["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|action| { action["id"] == "panel.admins.create" })
    );

    let (status, updated) = action(
        &app,
        &token,
        "panel.admins.update",
        json!({"admin_id":admin_id,"disabled":true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["admin"]["disabled"], true);

    let (status, deleted) = action(
        &app,
        &token,
        "panel.admins.delete",
        json!({"admin_id":admin_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["deleted"], true);
}

#[sqlx::test(migrations = "./migrations")]
async fn scoped_panel_admins_cannot_escalate_permissions(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let manager_scopes = json!([
        "panel.admins.read",
        "panel.admins.write",
        "subscriptions.read",
        "backups.write"
    ]);
    let (status, manager) = action(
        &app,
        &token,
        "panel.admins.create",
        json!({
            "username":"scoped",
            "password":"scoped-password",
            "permissions":manager_scopes
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{manager}");
    let manager_id = manager["admin"]["admin_id"].as_u64().unwrap();
    let manager_token = PgStore::from_pool(pool.clone())
        .create_api_key(
            manager_id,
            "scoped-api",
            "",
            None,
            None,
            1_800_000_000,
            None,
        )
        .await
        .unwrap()
        .0;

    // A scoped manager sees itself, but not the owner or more-privileged admins.
    let (status, listed) = action(&app, &manager_token, "panel.admins.list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let admins = listed["admins"].as_array().unwrap();
    assert_eq!(admins.len(), 1, "{listed}");
    assert_eq!(admins[0]["admin_id"], manager_id);

    // It can grant scopes it holds.
    let (status, lower) = action(
        &app,
        &manager_token,
        "panel.admins.create",
        json!({
            "username":"lower",
            "password":"lower-password",
            "permissions":["subscriptions.read"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{lower}");

    // It cannot grant a scope it does not hold.
    let (status, denied) = action(
        &app,
        &manager_token,
        "panel.admins.create",
        json!({
            "username":"escalated",
            "password":"escalated-password",
            "permissions":["nodes.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{denied}");

    // It cannot add the missing scope to itself.
    let (status, denied) = action(
        &app,
        &manager_token,
        "panel.admins.update",
        json!({
            "admin_id":manager_id,
            "permissions":[
                "panel.admins.read",
                "panel.admins.write",
                "subscriptions.read",
                "backups.write",
                "nodes.write"
            ]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{denied}");

    // It cannot touch the owner.
    let (status, denied) = action(
        &app,
        &manager_token,
        "panel.admins.delete",
        json!({"admin_id":1}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");

    // The backup scope is independent from other system mutations.
    let response = app
        .clone()
        .oneshot(
            request("GET", "/api/v1/manifest")
                .header(header::AUTHORIZATION, format!("Bearer {manager_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let manifest = body(response).await;
    let actions = manifest["actions"].as_array().unwrap();
    assert!(actions.iter().any(|action| action["id"] == "system.backup"));
    assert!(!actions.iter().any(|action| action["id"] == "journal.prune"));
}
