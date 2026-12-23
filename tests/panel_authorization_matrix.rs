//! Manifest-driven authorization and non-action route policy tests.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{StatusCode, header};
use common::*;
use serde_json::{Map, Value, json};
use sheed::api::Principal;
use sheed::billing::Subscription;
use sheed::panel::api::router;
use sheed::panel::policy::{
    self, ActionClass, HttpRoutePolicy, LIVE_METRICS_PERMISSIONS, RouteAuth,
};
use sheed::panel::{actions, docs};
use sheed::store::{PanelPrincipal, PgStore};
use tower::ServiceExt;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_sub(120)
}

fn normalize_route(path: &str) -> String {
    let expanded = path.replace("{{", "{").replace("}}", "}");
    let mut out = String::new();
    let mut chars = expanded.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '{' {
            out.push(ch);
            continue;
        }
        for next in chars.by_ref() {
            if next == '}' {
                break;
            }
        }
        out.push_str("{}");
    }
    out
}

fn route_index() -> BTreeMap<(String, String), HttpRoutePolicy> {
    policy::HTTP_ROUTES
        .iter()
        .map(|route| {
            (
                (route.method.to_owned(), normalize_route(route.path)),
                *route,
            )
        })
        .collect()
}

async fn policy_principal(store: &PgStore, token: &str) -> Principal {
    let principal: PanelPrincipal = store
        .authenticate_api_token(token)
        .await
        .expect("token lookup")
        .expect("valid token");
    Principal {
        user_id: principal.user_id,
        username: principal.username,
        role: principal.role,
        permissions: principal.permissions,
        own_permissions: principal.own_permissions,
    }
}

async fn get(app: &Router, path: &str, token: Option<&str>) -> (StatusCode, Value) {
    let mut builder = request("GET", path);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    (status, body(response).await)
}

async fn raw_get(app: &Router, path: &str, extra: &[(&str, &str)]) -> (StatusCode, String) {
    let mut builder = request("GET", path);
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    (status, body_text(response).await)
}

async fn post_ticket(app: &Router, token: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            request("POST", "/api/v1/events/ticket")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    (status, body(response).await)
}

fn websocket_headers() -> [(&'static str, &'static str); 4] {
    [
        ("connection", "upgrade"),
        ("upgrade", "websocket"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
    ]
}

fn input_for_fields(fields: &[&str], subscription_id: u64, user_id: u64) -> Map<String, Value> {
    let mut input = Map::new();
    for field in fields {
        match *field {
            "subscription_id" => {
                input.insert("subscription_id".into(), json!(subscription_id));
            }
            "subscriptions" => {
                input.insert("subscriptions".into(), json!([subscription_id]));
            }
            "user_id" => {
                input.insert("user_id".into(), json!(user_id));
            }
            other => panic!("unknown target field {other}"),
        }
    }
    input
}

#[test]
fn every_manifest_action_and_endpoint_has_explicit_policy_metadata() {
    let specs = actions::specs();
    let mut ids = BTreeSet::new();
    for spec in &specs {
        assert!(ids.insert(spec.id.clone()), "duplicate action {}", spec.id);
        let class = policy::classify_action(&spec.id)
            .unwrap_or_else(|| panic!("action `{}` has no explicit policy class", spec.id));
        match class {
            ActionClass::SelfService => {
                assert!(
                    spec.permissions.is_empty(),
                    "self-service action `{}` must not require permissions",
                    spec.id
                );
            }
            ActionClass::SharedConfig => {
                assert!(
                    spec.id.starts_with("access_groups.")
                        || spec.id.starts_with("provisioning_templates."),
                    "shared-config action `{}` has unexpected prefix",
                    spec.id
                );
                assert!(
                    spec.permissions.contains(&"subscriptions.write".to_owned()),
                    "shared-config action `{}` must require subscriptions.write",
                    spec.id
                );
            }
            ActionClass::Subscription => {
                assert!(
                    spec.id.starts_with("subscriptions."),
                    "subscription action `{}` has unexpected prefix",
                    spec.id
                );
                assert!(
                    spec.permissions
                        .iter()
                        .any(|permission| permission == "subscriptions.read"
                            || permission == "subscriptions.write"),
                    "subscription action `{}` must require a subscription scope",
                    spec.id
                );
                for target in policy::target_field_names(&spec.id) {
                    assert!(
                        policy::SUBSCRIPTION_TARGET_FIELDS.contains(&target),
                        "unknown target field `{target}` for `{}`",
                        spec.id
                    );
                    assert!(
                        spec.fields.iter().any(|field| field.name == target),
                        "target field `{target}` for `{}` is not present in its manifest fields",
                        spec.id
                    );
                }
            }
            ActionClass::Global => {
                assert!(
                    !spec.id.starts_with("subscriptions."),
                    "subscription action `{}` is classified global",
                    spec.id
                );
            }
        }
        if spec.permissions.is_empty() {
            assert_eq!(
                class,
                ActionClass::SelfService,
                "permissionless action `{}` must be explicitly self-service",
                spec.id
            );
        }
    }
    for shared in [
        "access_groups.import",
        "access_groups.set_access",
        "access_groups.delete",
        "provisioning_templates.import",
        "provisioning_templates.delete",
    ] {
        assert_eq!(
            policy::classify_action(shared),
            Some(ActionClass::SharedConfig),
            "{shared}"
        );
    }

    let routes = route_index();
    let documented: BTreeSet<(String, String)> = docs::documented_endpoints()
        .iter()
        .map(|(method, path, _, _)| ((*method).to_owned(), normalize_route(path)))
        .collect();
    let metadata: BTreeSet<(String, String)> = routes.keys().cloned().collect();
    assert_eq!(
        metadata, documented,
        "non-action route metadata and documented endpoints must match exactly"
    );

    let auth = |method: &str, path: &str| {
        routes
            .get(&(method.to_owned(), normalize_route(path)))
            .unwrap_or_else(|| panic!("missing route metadata for {method} {path}"))
            .auth
    };
    assert_eq!(
        auth("GET", "/api/v1/live/metrics"),
        RouteAuth::BearerAnyPermission(LIVE_METRICS_PERMISSIONS)
    );
    assert_eq!(
        auth("GET", "/api/v1/live/metrics/ws"),
        RouteAuth::LiveMetricsTicket
    );
    assert_eq!(auth("POST", "/api/v1/events/ticket"), RouteAuth::BearerAny);
    assert_eq!(auth("GET", "/api/v1/events"), RouteAuth::Ticket);
    assert_eq!(auth("GET", "/api/v1/events/poll"), RouteAuth::Ticket);
    assert_eq!(auth("GET", "/sub/{token}"), RouteAuth::PublicToken);
    assert_eq!(auth("GET", "/metrics"), RouteAuth::Metrics);
    assert_eq!(auth("GET", "/readyz"), RouteAuth::Public);
}

#[sqlx::test(migrations = "./migrations")]
async fn action_authorization_matrix_matches_manifest_classes(pool: sqlx::PgPool) {
    let api = state(pool.clone());
    let app = router(api.clone());
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let setup_now = now();

    let (status, partial) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "partial-admin",
            "password": "partial-admin-password",
            "permissions": ["system.read", "audit.read"],
            "own_permissions": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{partial}");
    let partial_id = partial["admin"]["admin_id"].as_u64().unwrap();

    let (status, own) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "own-admin",
            "password": "own-admin-password",
            "permissions": [],
            "own_permissions": ["subscriptions.read", "subscriptions.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{own}");
    let own_id = own["admin"]["admin_id"].as_u64().unwrap();

    let (status, disabled) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "disabled-admin",
            "password": "disabled-admin-password",
            "permissions": ["system.read"],
            "own_permissions": []
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled}");
    let disabled_id = disabled["admin"]["admin_id"].as_u64().unwrap();

    let partial_token = store
        .create_api_key(partial_id, "partial-key", "", None, None, setup_now, None)
        .await
        .unwrap()
        .0;
    let own_token = store
        .create_api_key(own_id, "own-key", "", None, None, setup_now, None)
        .await
        .unwrap()
        .0;
    let disabled_token = store
        .create_api_key(disabled_id, "disabled-key", "", None, None, setup_now, None)
        .await
        .unwrap()
        .0;
    let owner = policy_principal(&store, &owner_token).await;
    let empty_token = store
        .create_api_key(
            owner.user_id,
            "empty-key",
            "",
            Some(&[]),
            Some(&[]),
            setup_now,
            None,
        )
        .await
        .unwrap()
        .0;

    let partial_principal = policy_principal(&store, &partial_token).await;
    let own_principal = policy_principal(&store, &own_token).await;
    assert_eq!(owner.role, "owner");
    assert!(
        partial_principal
            .permissions
            .contains(&"system.read".to_owned())
    );
    assert_eq!(
        own_principal.own_permissions,
        vec![
            "subscriptions.read".to_owned(),
            "subscriptions.write".to_owned()
        ]
    );

    // The owner passes every action authorization.
    for spec in actions::specs() {
        assert!(
            policy::authorize(&api, &owner, &spec, &Map::new())
                .await
                .is_ok(),
            "owner denied `{}`",
            spec.id
        );
    }

    // All-data partial admin follows the manifest permissions exactly.
    for spec in actions::specs() {
        let expected = spec
            .permissions
            .iter()
            .all(|permission| partial_principal.can(permission));
        let result = policy::authorize(&api, &partial_principal, &spec, &Map::new()).await;
        assert_eq!(
            result.is_ok(),
            expected,
            "partial admin capability decision for `{}`",
            spec.id
        );
    }

    // Own-data admin gets capability access only to ownable subscription
    // scopes, and shared configuration mutations remain all-data only.
    for spec in actions::specs() {
        let class = policy::classify_action(&spec.id).expect("classified");
        let capability = spec
            .permissions
            .iter()
            .all(|permission| own_principal.can(permission));
        let expected = capability && class != ActionClass::SharedConfig;
        let result = policy::authorize(&api, &own_principal, &spec, &Map::new()).await;
        assert_eq!(
            result.is_ok(),
            expected,
            "own-data admin capability decision for `{}` ({class:?})",
            spec.id
        );
        if class == ActionClass::SharedConfig {
            let error = result.expect_err("own-data shared config must be denied");
            assert_eq!(error.status, 403, "{}", spec.id);
            assert!(error.denied, "{}", spec.id);
        }
    }

    // Empty-permission keys cannot execute any action except the explicit
    // self-service/notification allowlist.
    let empty = policy_principal(&store, &empty_token).await;
    assert!(empty.permissions.is_empty() && empty.own_permissions.is_empty());
    for spec in actions::specs() {
        let class = policy::classify_action(&spec.id).expect("classified");
        let (status, body) = action(&app, &empty_token, &spec.id, json!({})).await;
        if class == ActionClass::SelfService {
            assert!(
                status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN,
                "self-service action `{}` was denied: {status} {body}",
                spec.id
            );
        } else {
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "empty-permission key reached `{}`: {body}",
                spec.id
            );
        }
    }

    // Disabled admins cannot authenticate at all, regardless of action.
    let (status, _) = action(
        &app,
        &owner_token,
        "panel.admins.update",
        json!({ "admin_id": disabled_id, "disabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for spec in actions::specs() {
        let (status, body) = action(&app, &disabled_token, &spec.id, json!({})).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "disabled admin reached `{}`: {body}",
            spec.id
        );
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn own_data_actions_hide_foreign_subscriptions(pool: sqlx::PgPool) {
    let api = state(pool.clone());
    let app = router(api.clone());
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let setup_now = now();
    let owner = policy_principal(&store, &owner_token).await;

    let (status, own) = action(
        &app,
        &owner_token,
        "panel.admins.create",
        json!({
            "username": "scope-owner",
            "password": "scope-owner-password",
            "permissions": [],
            "own_permissions": ["subscriptions.read", "subscriptions.write"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{own}");
    let own_id = own["admin"]["admin_id"].as_u64().unwrap();
    let own_token = store
        .create_api_key(own_id, "scope-key", "", None, None, setup_now, None)
        .await
        .unwrap()
        .0;
    let own_principal = policy_principal(&store, &own_token).await;

    let foreign_id = 700;
    let owned_id = 800;
    store
        .insert_subscription_named(
            &Subscription::new(foreign_id),
            Some("foreign"),
            1,
            setup_now,
        )
        .await
        .unwrap();
    store
        .set_subscription_manager(foreign_id, owner.user_id)
        .await
        .unwrap();
    store
        .insert_subscription_named(&Subscription::new(owned_id), Some("owned"), 1, setup_now)
        .await
        .unwrap();
    store
        .set_subscription_manager(owned_id, own_id)
        .await
        .unwrap();

    let mut checked = 0usize;
    for spec in actions::specs() {
        if policy::classify_action(&spec.id) != Some(ActionClass::Subscription) {
            continue;
        }
        let targets = policy::target_field_names(&spec.id);
        if targets.is_empty() {
            let result = policy::authorize(&api, &own_principal, &spec, &Map::new()).await;
            assert!(result.is_ok(), "own-data admin denied `{}`", spec.id);
            continue;
        }
        checked += 1;
        let foreign = input_for_fields(&targets, foreign_id, foreign_id);
        let error = policy::authorize(&api, &own_principal, &spec, &foreign)
            .await
            .expect_err("foreign subscription must be hidden");
        assert_eq!(error.status, 404, "{}", spec.id);
        assert_eq!(error.code, "not_found", "{}", spec.id);
        assert!(error.denied, "{}", spec.id);
        assert!(
            error.message.contains("does not exist"),
            "hidden not-found for `{}`: {}",
            spec.id,
            error.message
        );

        let owned = input_for_fields(&targets, owned_id, owned_id);
        assert!(
            policy::authorize(&api, &own_principal, &spec, &owned)
                .await
                .is_ok(),
            "own-data admin denied owned target for `{}`",
            spec.id
        );
    }
    assert!(
        checked >= 20,
        "expected subscription target actions, checked {checked}"
    );

    // The HTTP layer uses the same hidden-not-found response for a foreign row
    // as for a missing row.
    let (status, foreign_body) = action(
        &app,
        &own_token,
        "subscriptions.get",
        json!({ "subscription_id": foreign_id }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{foreign_body}");
    let (status, missing_body) = action(
        &app,
        &own_token,
        "subscriptions.get",
        json!({ "subscription_id": 999_999 }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing_body}");
    assert_eq!(
        foreign_body["error"]["code"], missing_body["error"]["code"],
        "foreign and missing rows must be indistinguishable"
    );
    let (status, owned_body) = action(
        &app,
        &own_token,
        "subscriptions.get",
        json!({ "subscription_id": owned_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owned_body}");
}

#[sqlx::test(migrations = "./migrations")]
async fn non_action_endpoints_enforce_their_route_metadata(pool: sqlx::PgPool) {
    let api = state(pool.clone());
    api.events.publish("test", None);
    let app = router(api.clone());
    let owner_token = seed_owner(&pool).await;
    let store = PgStore::from_pool(pool.clone());
    let setup_now = now();
    let owner = policy_principal(&store, &owner_token).await;

    let subscriptions_key = store
        .create_api_key(
            owner.user_id,
            "subscriptions-key",
            "",
            Some(&["subscriptions.read".to_owned()]),
            Some(&[]),
            setup_now,
            None,
        )
        .await
        .unwrap()
        .0;
    let nodes_key = store
        .create_api_key(
            owner.user_id,
            "nodes-key",
            "",
            Some(&["nodes.read".to_owned()]),
            Some(&[]),
            setup_now,
            None,
        )
        .await
        .unwrap()
        .0;
    let system_key = store
        .create_api_key(
            owner.user_id,
            "system-key",
            "",
            Some(&["system.read".to_owned()]),
            Some(&[]),
            setup_now,
            None,
        )
        .await
        .unwrap()
        .0;
    let empty_key = store
        .create_api_key(
            owner.user_id,
            "empty-key",
            "",
            Some(&[]),
            Some(&[]),
            setup_now,
            None,
        )
        .await
        .unwrap()
        .0;

    // Public routes.
    for path in [
        "/healthz",
        "/readyz",
        "/metrics",
        "/docs",
        "/api/v1/docs",
        "/api/v1/setup",
    ] {
        let (status, body) = get(&app, path, None).await;
        assert_eq!(status, StatusCode::OK, "public route {path}: {body}");
    }

    // Public subscription token route needs no bearer auth and does not reveal
    // token existence through 401.
    let (status, _) = get(&app, "/sub/unknown-token?format=json", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    store
        .insert_subscription_named(&Subscription::new(1), Some("public"), 1, setup_now)
        .await
        .unwrap();
    let public_token = format!("{}{}", sheed::id::new(), sheed::id::new());
    store
        .rotate_subscription_token(1, &public_token, setup_now)
        .await
        .unwrap();
    let (status, _) = get(&app, &format!("/sub/{public_token}?format=json"), None).await;
    assert_eq!(status, StatusCode::OK);

    // Bearer routes require authentication.
    for path in ["/api/v1/me", "/api/v1/manifest", "/api/v1/live/metrics"] {
        let (status, body) = get(&app, path, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
    }

    // Live metrics enforces nodes.read OR system.read.
    for token in [&subscriptions_key, &empty_key] {
        let (status, body) = get(&app, "/api/v1/live/metrics", Some(token)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    for token in [&nodes_key, &system_key, &owner_token] {
        let (status, body) = get(&app, "/api/v1/live/metrics", Some(token)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    // Event tickets require bearer authentication; any principal receives one,
    // but only live-metrics-capable principals get the live-metrics capability.
    let (status, _) = post_ticket(&app, "not-a-token").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, empty_ticket) = post_ticket(&app, &empty_key).await;
    assert_eq!(status, StatusCode::OK, "{empty_ticket}");
    let empty_ticket = empty_ticket["ticket"].as_str().unwrap().to_owned();
    assert!(!api.events.authorize_live_metrics(&empty_ticket));
    assert!(api.events.authorize(&empty_ticket));
    let (status, live_ticket) = post_ticket(&app, &nodes_key).await;
    assert_eq!(status, StatusCode::OK, "{live_ticket}");
    let live_ticket = live_ticket["ticket"].as_str().unwrap().to_owned();
    assert!(api.events.authorize_live_metrics(&live_ticket));
    let (status, system_ticket) = post_ticket(&app, &system_key).await;
    assert_eq!(status, StatusCode::OK, "{system_ticket}");
    assert!(
        api.events
            .authorize_live_metrics(system_ticket["ticket"].as_str().unwrap())
    );

    // Event polling accepts only a valid ticket; the valid event-only ticket
    // can read the published event.
    let (status, body) = get(
        &app,
        &format!("/api/v1/events/poll?ticket={empty_ticket}&since=0"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body["events"].as_array().unwrap().is_empty());
    let (status, _) = get(&app, "/api/v1/events/poll?ticket=bad&since=0", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // WebSocket routes reject invalid tickets before upgrading. A valid
    // event-only ticket must not authorize the live-metrics WebSocket.
    let headers = websocket_headers();
    let (status, _) = raw_get(&app, "/api/v1/events?ticket=bad", &headers).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = raw_get(&app, "/api/v1/live/metrics/ws?ticket=bad", &headers).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = raw_get(
        &app,
        &format!("/api/v1/live/metrics/ws?ticket={empty_ticket}"),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // `/metrics` is public by default; its optional SHEED_METRICS_TOKEN check
    // stays explicitly represented as `RouteAuth::Metrics`.
    let (status, body) = raw_get(&app, "/metrics", &[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
