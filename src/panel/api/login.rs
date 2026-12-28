//! Password and TOTP login handler.

use super::*;

pub(super) async fn login(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    Json(body): Json<Credentials>,
) -> Result<Json<AuthResponse>, ApiFailure> {
    let response = authenticate_credentials(
        &state,
        &meta,
        &body.username,
        &body.password,
        body.totp_code.as_deref(),
    )
    .await?;
    Ok(Json(response))
}

pub(super) async fn authenticate_credentials(
    state: &ApiState,
    meta: &RequestMeta,
    raw_username: &str,
    password: &str,
    totp_code: Option<&str>,
) -> Result<AuthResponse, ApiFailure> {
    if let Err(message) = validate_login_input(raw_username, password) {
        return Err(ApiFailure::bad_request(message));
    }
    let username = raw_username.trim().to_owned();
    let limiter_keys = vec![
        format!("ip:{}", meta.actor_ip.as_deref().unwrap_or("unknown")),
        format!("user:{}", username.to_ascii_lowercase()),
    ];
    let retry_after = state
        .login_limiter
        .lock()
        .map_err(|_| ApiFailure::internal("login limiter is unavailable"))?
        .check(&limiter_keys);
    if let Some(retry_after) = retry_after {
        Metrics::inc(&state.metrics.auth_failures);
        journal_security(
            state,
            Some(&username),
            "Login rate limited",
            "failure",
            Some("rate_limited"),
            Some("password"),
            meta,
            json!({ "retry_after_seconds": retry_after.as_secs() }),
        )
        .await;
        return Err(ApiFailure::too_many_requests(format!(
            "too many login attempts; retry after {} seconds",
            retry_after.as_secs().max(1)
        )));
    }
    let owner = match state
        .store
        .verify_login(&username, password)
        .await
        .map_err(store_failure)?
    {
        Some(owner) => owner,
        None => {
            if let Ok(mut limiter) = state.login_limiter.lock() {
                limiter.record_failure(&limiter_keys);
            }
            Metrics::inc(&state.metrics.auth_failures);
            tracing::warn!(user = %username, request_id = %meta.request_id, "login failed");
            journal_security(
                state,
                Some(&username),
                "Login failed",
                "failure",
                Some("unauthorized"),
                Some("password"),
                meta,
                json!({ "reason": "invalid credentials" }),
            )
            .await;
            return Err(ApiFailure::unauthorized());
        }
    };
    if let Some(totp) = state
        .store
        .totp_state(owner.user_id)
        .await
        .map_err(store_failure)?
        && totp.enabled
    {
        let Some(secret) = totp.secret else {
            return Err(ApiFailure::internal("TOTP is enabled without a secret"));
        };
        let Some(code) = totp_code.filter(|code| !code.trim().is_empty()) else {
            return Err(ApiFailure::unauthorized_with_code(
                "totp_required",
                "a six-digit authenticator code is required",
            ));
        };
        let now = now_secs();
        let step = match crate::panel::totp::verify(&secret, code, now, totp.last_step) {
            Ok(Some(step)) => step,
            _ => {
                if let Ok(mut limiter) = state.login_limiter.lock() {
                    limiter.record_failure(&limiter_keys);
                }
                Metrics::inc(&state.metrics.auth_failures);
                tracing::warn!(user = %username, request_id = %meta.request_id, "TOTP failed");
                journal_security(
                    state,
                    Some(&owner.username),
                    "Login second factor failed",
                    "failure",
                    Some("unauthorized"),
                    Some("totp"),
                    meta,
                    json!({ "reason": "invalid authenticator code" }),
                )
                .await;
                return Err(ApiFailure::unauthorized_with_code(
                    "totp_invalid",
                    "invalid or replayed authenticator code",
                ));
            }
        };
        if !state
            .store
            .accept_totp_step(owner.user_id, step)
            .await
            .map_err(store_failure)?
        {
            return Err(ApiFailure::unauthorized_with_code(
                "totp_invalid",
                "invalid or replayed authenticator code",
            ));
        }
    }

    let token = state
        .store
        .create_panel_session_if_unchanged(
            owner.user_id,
            "login",
            now_secs(),
            owner.password_changed_at,
        )
        .await
        .map_err(|error| match error {
            crate::store::StoreError::Auth(_) => ApiFailure::unauthorized(),
            other => store_failure(other),
        })?;
    if let Ok(mut limiter) = state.login_limiter.lock() {
        limiter.record_success(&limiter_keys);
    }
    Metrics::inc(&state.metrics.logins);
    tracing::info!(user = %owner.username, request_id = %meta.request_id, "login succeeded");
    journal_security(
        state,
        Some(&owner.username),
        "Login succeeded",
        "success",
        None,
        Some("password"),
        meta,
        json!({ "user_id": owner.user_id, "role": owner.role }),
    )
    .await;
    Ok(AuthResponse {
        token,
        principal: to_principal(owner),
    })
}

fn validate_login_input(username: &str, password: &str) -> Result<(), String> {
    let username = username.trim();
    crate::panel::actions::validate::validate_panel_username(username)?;
    if password.len() < 8 || password.len() > 256 {
        return Err("password must be between 8 and 256 characters".into());
    }
    Ok(())
}
