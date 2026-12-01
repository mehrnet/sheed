//! Owner two-factor login tests.

mod common;

use common::*;
use serde_json::json;
use sheed_master::api::router;

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn login_requires_and_rejects_replayed_totp(pool: sqlx::PgPool) {
    let app = router(state(pool.clone()));
    let token = seed_owner(&pool).await;

    let (status, value) = action(&app, &token, "account.mfa.enroll", json!({})).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    let secret = value["secret"].as_str().unwrap().to_owned();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let step = now / sheed_master::totp::STEP_SECONDS;
    let enable_code = sheed_master::totp::code_at(&secret, step.saturating_sub(1)).unwrap();
    let (status, value) = action(
        &app,
        &token,
        "account.mfa.enable",
        json!({ "code": enable_code }),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");

    let (status, value) = login(&app, json!({ "username": "root", "password": PASSWORD })).await;
    assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(value["error"]["code"], "totp_required");

    let next_code = sheed_master::totp::code_at(&secret, step).unwrap();
    let (status, value) = login(
        &app,
        json!({ "username": "root", "password": PASSWORD, "totp_code": next_code }),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    assert!(value["token"].as_str().is_some());

    let (status, value) = login(
        &app,
        json!({ "username": "root", "password": PASSWORD, "totp_code": next_code }),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(value["error"]["code"], "totp_invalid");

    let disable_code = sheed_master::totp::code_at(&secret, step + 1).unwrap();
    let (status, value) = action(
        &app,
        &token,
        "account.mfa.disable",
        json!({ "code": disable_code }),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    let (status, _) = login(&app, json!({ "username": "root", "password": PASSWORD })).await;
    assert_eq!(status, axum::http::StatusCode::OK);
}
