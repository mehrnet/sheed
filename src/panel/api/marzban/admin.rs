//! Marzban admin authentication and current-admin compatibility endpoints.

use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};

use super::model::{admin_response, used_traffic};
use super::{MarzbanError, authenticate_marzban, is_sudo, parse_form};
use crate::panel::api::{ApiState, RequestMeta};

pub(crate) async fn admin_token(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    body: Bytes,
) -> Result<axum::Json<serde_json::Value>, MarzbanError> {
    let fields = parse_form(&body)?;
    let username = fields.get("username").map(String::as_str).unwrap_or("");
    let password = fields.get("password").map(String::as_str).unwrap_or("");
    if username.is_empty() || password.is_empty() {
        return Err(MarzbanError::unprocessable(
            "username and password are required",
        ));
    }
    let totp_code = fields.get("totp_code").map(String::as_str);
    let response =
        super::super::login::authenticate_credentials(&state, &meta, username, password, totp_code)
            .await
            .map_err(|failure| {
                if failure.status == StatusCode::UNAUTHORIZED {
                    MarzbanError::unauthorized("Incorrect username or password")
                } else if failure.status == StatusCode::FORBIDDEN {
                    MarzbanError::forbidden("your account has been disabled")
                } else {
                    MarzbanError::new(failure.status, failure.message)
                }
            })?;
    Ok(axum::Json(serde_json::json!({
        "access_token": response.token,
        "token_type": "bearer",
    })))
}

pub(crate) async fn get_current_admin(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<axum::Json<serde_json::Value>, MarzbanError> {
    let principal = authenticate_marzban(&state, &headers, &meta).await?;
    let records = state
        .store
        .list_pasarguard_users()
        .await
        .map_err(super::store_error)?;
    let usage = records
        .iter()
        .filter(|record| super::can_read_record(&principal, record))
        .map(used_traffic)
        .fold(0u64, u64::saturating_add);
    Ok(axum::Json(admin_response(
        &principal.username,
        is_sudo(&principal),
        usage,
    )))
}
