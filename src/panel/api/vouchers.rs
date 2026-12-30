//! Public subscription-user voucher redemption.
//!
//! The public endpoint authenticates an existing subscription by its private
//! subscription token for top-ups and allows an unauthenticated bootstrap with
//! the same opaque validation envelope. Every invalid voucher, mismatched
//! Access Group, disabled mapping, replay elsewhere, or validation failure is
//! reported as the same `voucher_rejected` error so callers cannot enumerate
//! voucher states or targets.

use super::*;

const PUBLIC_ACTION: &str = "public.vouchers.redeem";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PublicAuth {
    Anonymous,
    Subscription(u64),
}

#[derive(Debug)]
enum PublicAuthFailure {
    Invalid,
    Store(StoreError),
}

fn public_unauthorized() -> ApiFailure {
    ApiFailure::stored(
        StatusCode::UNAUTHORIZED.as_u16(),
        "unauthorized".into(),
        "subscription authentication failed".into(),
    )
}

fn public_rejected() -> ApiFailure {
    ApiFailure::stored(
        StatusCode::BAD_REQUEST.as_u16(),
        "voucher_rejected".into(),
        "voucher could not be redeemed".into(),
    )
}

fn public_rate_limited() -> ApiFailure {
    ApiFailure::stored(
        StatusCode::TOO_MANY_REQUESTS.as_u16(),
        "rate_limited".into(),
        "too many voucher attempts; retry later".into(),
    )
}

fn public_limit_keys(meta: &RequestMeta, authorization: Option<&str>) -> Vec<String> {
    let mut keys = vec![format!(
        "public-voucher-ip:{}",
        meta.actor_ip.as_deref().unwrap_or("unknown")
    )];
    if let Some(token) = authorization.and_then(|value| value.strip_prefix("Bearer ")) {
        let digest = Sha256::digest(token.as_bytes());
        keys.push(format!("public-voucher-auth:{}", hex::encode(digest)));
    }
    keys
}

async fn authenticate_public_subscription(
    state: &ApiState,
    headers: &HeaderMap,
) -> Result<PublicAuth, PublicAuthFailure> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(PublicAuth::Anonymous);
    };
    let Ok(text) = value.to_str() else {
        return Err(PublicAuthFailure::Invalid);
    };
    let Some(token) = text.strip_prefix("Bearer ") else {
        return Err(PublicAuthFailure::Invalid);
    };
    if token.is_empty() || crate::subscription_token::validate(token).is_err() {
        return Err(PublicAuthFailure::Invalid);
    }
    match state.store.subscription_id_for_token(token).await {
        Ok(Some(id)) => Ok(PublicAuth::Subscription(id)),
        Ok(None) => Err(PublicAuthFailure::Invalid),
        Err(error) => Err(PublicAuthFailure::Store(error)),
    }
}

fn parse_voucher_token(body: &Bytes) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let token = value.get("token")?.as_str()?;
    if token.is_empty() || token.len() > 512 {
        return None;
    }
    Some(token.to_owned())
}

fn public_idempotency_key(
    headers: &HeaderMap,
    auth: PublicAuth,
    voucher_token: &str,
) -> Option<String> {
    let raw = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 128)?;
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hasher.update(b"\n");
    match auth {
        PublicAuth::Anonymous => hasher.update(b"anonymous"),
        PublicAuth::Subscription(id) => {
            hasher.update(b"subscription:");
            hasher.update(id.to_string().as_bytes());
        }
    }
    hasher.update(b"\n");
    hasher.update(voucher_token.as_bytes());
    Some(format!("public-voucher:{}", hex::encode(hasher.finalize())))
}

#[allow(clippy::too_many_arguments)]
async fn audit_public_voucher(
    state: &ApiState,
    meta: &RequestMeta,
    actor: Option<&str>,
    message: &str,
    level: &str,
    status: &str,
    error_code: Option<&str>,
    context: Value,
) {
    let mut entry = JournalAppend::new("voucher", level, message, now_secs());
    entry.source_id = Some("public.redeem".into());
    entry.context = Some(context);
    entry.actor = actor.map(str::to_owned);
    entry.request_id = meta.request_id().map(str::to_owned);
    entry.actor_ip = meta.actor_ip.clone();
    entry.user_agent = meta.user_agent.clone();
    entry.auth_method = Some(
        if actor.is_some_and(|name| name.starts_with("subscription-user:")) {
            "subscription-token".into()
        } else {
            "anonymous".into()
        },
    );
    entry.client_type = Some(meta.client_type.clone());
    entry.client_version = meta.client_version.clone();
    entry.status = Some(status.into());
    entry.error_code = error_code.map(str::to_owned);
    let _ = state.store.append_journal(entry).await;
    state
        .events
        .publish("journal", Some("public.vouchers.redeem"));
}

fn outcome_name(outcome: crate::store::RedeemOutcome) -> &'static str {
    match outcome {
        crate::store::RedeemOutcome::Bootstrapped => "bootstrapped",
        crate::store::RedeemOutcome::ToppedUp => "topped_up",
        crate::store::RedeemOutcome::AlreadyRedeemed => "already_redeemed",
    }
}

fn public_redemption_response(
    subscription_base_url: &str,
    allow_already_redeemed: bool,
    result: &crate::store::RedeemResult,
) -> Option<Value> {
    if result.outcome == crate::store::RedeemOutcome::AlreadyRedeemed && !allow_already_redeemed {
        return None;
    }
    let subscription_url = result
        .subscription_token
        .as_deref()
        .map(|token| crate::subscription_token::url_from_base(subscription_base_url, token))
        .unwrap_or_default();
    Some(json!({
        "outcome": outcome_name(result.outcome),
        "subscription_id": result.subscription_id,
        "subscription_url": subscription_url,
    }))
}

enum PublicIdempotencyCheck {
    Proceed { started: bool },
    Replay(Value),
    Reject(ApiFailure),
}

async fn begin_public_idempotency(
    state: &ApiState,
    meta: &RequestMeta,
    actor: Option<&str>,
    key: Option<&str>,
    now: u64,
) -> PublicIdempotencyCheck {
    let Some(key) = key else {
        return PublicIdempotencyCheck::Proceed { started: false };
    };
    match state
        .store
        .begin_idempotent(key, PUBLIC_ACTION, actor, Some(&meta.request_id), now)
        .await
    {
        Ok(IdempotencyState::Started) => PublicIdempotencyCheck::Proceed { started: true },
        Ok(IdempotencyState::InProgress) => {
            audit_public_voucher(
                state,
                meta,
                actor,
                "Public voucher idempotency conflict",
                "warn",
                "failure",
                Some("conflict"),
                json!({ "outcome": "in_progress" }),
            )
            .await;
            PublicIdempotencyCheck::Reject(ApiFailure::stored(
                StatusCode::CONFLICT.as_u16(),
                "conflict".into(),
                "an identical request is already in progress".into(),
            ))
        }
        Ok(IdempotencyState::Conflict { .. }) => {
            audit_public_voucher(
                state,
                meta,
                actor,
                "Public voucher idempotency conflict",
                "warn",
                "failure",
                Some("conflict"),
                json!({ "outcome": "key_conflict" }),
            )
            .await;
            PublicIdempotencyCheck::Reject(ApiFailure::stored(
                StatusCode::CONFLICT.as_u16(),
                "conflict".into(),
                "idempotency key was used for another request".into(),
            ))
        }
        Ok(IdempotencyState::Completed {
            response_body: Some(replayed),
            ..
        }) => {
            audit_public_voucher(
                state,
                meta,
                actor,
                "Public voucher idempotent replay",
                "info",
                "success",
                None,
                json!({
                    "outcome": replayed.get("outcome"),
                    "subscription_id": replayed.get("subscription_id"),
                    "idempotent_replay": true,
                }),
            )
            .await;
            PublicIdempotencyCheck::Replay(replayed)
        }
        Ok(IdempotencyState::Completed {
            response_status,
            error_code,
            error_message,
            ..
        }) => {
            let status = u16::try_from(response_status).unwrap_or(500);
            let code = error_code.unwrap_or_else(|| "voucher_rejected".into());
            let message = error_message.unwrap_or_else(|| "voucher could not be redeemed".into());
            audit_public_voucher(
                state,
                meta,
                actor,
                "Public voucher idempotent replay",
                "warn",
                "failure",
                Some(&code),
                json!({
                    "outcome": "rejected",
                    "status": status,
                    "idempotent_replay": true,
                }),
            )
            .await;
            PublicIdempotencyCheck::Reject(ApiFailure::stored(status, code, message))
        }
        Err(error) => {
            tracing::error!(%error, "public voucher idempotency lookup failed");
            PublicIdempotencyCheck::Reject(ApiFailure::internal("voucher service unavailable"))
        }
    }
}

pub(super) async fn public_redeem(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiFailure> {
    let now = now_secs();
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let keys = public_limit_keys(&meta, authorization.as_deref());
    if let Some(wait_secs) = reserve_voucher_keys(&state, &keys, now).await {
        journal_security(
            &state,
            None,
            "Public voucher rate limited",
            "denied",
            Some("rate_limited"),
            Some("public"),
            &meta,
            json!({ "action": PUBLIC_ACTION, "retry_after_secs": wait_secs }),
        )
        .await;
        audit_public_voucher(
            &state,
            &meta,
            None,
            "Public voucher rate limited",
            "warn",
            "denied",
            Some("rate_limited"),
            json!({ "outcome": "rate_limited" }),
        )
        .await;
        return Err(public_rate_limited());
    }
    let auth = match authenticate_public_subscription(&state, &headers).await {
        Ok(auth) => auth,
        Err(PublicAuthFailure::Invalid) => {
            journal_security(
                &state,
                None,
                "Public voucher authentication failed",
                "failure",
                Some("unauthorized"),
                Some("subscription-token"),
                &meta,
                json!({ "reason": "invalid or unknown subscription token" }),
            )
            .await;
            audit_public_voucher(
                &state,
                &meta,
                None,
                "Public voucher authentication failed",
                "warn",
                "failure",
                Some("unauthorized"),
                json!({ "outcome": "auth_failed" }),
            )
            .await;
            return Err(public_unauthorized());
        }
        Err(PublicAuthFailure::Store(error)) => {
            tracing::warn!(%error, "public voucher authentication store error");
            return Err(ApiFailure::internal("voucher service unavailable"));
        }
    };
    let actor_label = match auth {
        PublicAuth::Anonymous => "anonymous".to_owned(),
        PublicAuth::Subscription(id) => format!("subscription-user:{id}"),
    };
    let actor = Some(actor_label.as_str());
    let target = match auth {
        PublicAuth::Anonymous => crate::store::RedeemTarget::Bootstrap,
        PublicAuth::Subscription(id) => crate::store::RedeemTarget::TopUp(id),
    };
    let expected_subscription_token = match auth {
        PublicAuth::Anonymous => None,
        PublicAuth::Subscription(_) => authorization
            .as_deref()
            .and_then(|value| value.strip_prefix("Bearer ")),
    };
    let Some(voucher_token) = parse_voucher_token(&body) else {
        audit_public_voucher(
            &state,
            &meta,
            actor,
            "Public voucher rejected",
            "warn",
            "failure",
            Some("voucher_rejected"),
            json!({
                "outcome": "rejected",
                "subscription_id": match auth { PublicAuth::Subscription(id) => Some(id), PublicAuth::Anonymous => None },
            }),
        )
        .await;
        return Err(public_rejected());
    };
    let idempotency_key = public_idempotency_key(&headers, auth, &voucher_token);
    let (idempotency_started, replay) =
        match begin_public_idempotency(&state, &meta, actor, idempotency_key.as_deref(), now).await
        {
            PublicIdempotencyCheck::Proceed { started } => (started, None),
            PublicIdempotencyCheck::Replay(replayed) => {
                clear_voucher_keys(&state, &keys).await;
                (false, Some(replayed))
            }
            PublicIdempotencyCheck::Reject(failure) => return Err(failure),
        };
    if let Some(replayed) = replay {
        return Ok(Json(replayed));
    }
    let generator = |subscription_id: u64,
                     protocol: &str,
                     settings: &Value,
                     used: &[Value],
                     existing_private: Option<&str>| {
        crate::panel::actions::generate_group_credentials(
            &state,
            subscription_id,
            protocol,
            settings,
            used,
            existing_private,
        )
    };
    let completion_key = if idempotency_started {
        idempotency_key.as_deref()
    } else {
        None
    };
    let allow_already_redeemed = !matches!(auth, PublicAuth::Anonymous);
    let subscription_base_url = state.subscription_base_url();
    let redeemed = state
        .store
        .redeem_with_generator_checked_idempotent(
            &state.key,
            &voucher_token,
            target,
            now,
            Some(&generator),
            expected_subscription_token,
            completion_key,
            now,
            |result| {
                public_redemption_response(&subscription_base_url, allow_already_redeemed, result)
            },
        )
        .await;
    // Anonymous replays must not reveal an existing subscription URL: a
    // redeemed voucher is only idempotent through the scoped idempotency cache
    // (or by authenticating as that subscription for a safe top-up replay).
    let redeemed = match redeemed {
        Ok(result)
            if result.outcome == crate::store::RedeemOutcome::AlreadyRedeemed
                && matches!(auth, PublicAuth::Anonymous) =>
        {
            Err(StoreError::Conflict("voucher already redeemed"))
        }
        other => other,
    };
    match redeemed {
        Ok(result) => {
            let outcome = outcome_name(result.outcome);
            let Some(value) =
                public_redemption_response(&state.subscription_base_url(), true, &result)
            else {
                return Err(public_rejected());
            };
            clear_voucher_keys(&state, &keys).await;
            audit_public_voucher(
                &state,
                &meta,
                actor,
                "Public voucher redeemed",
                "info",
                "success",
                None,
                json!({
                    "outcome": outcome,
                    "subscription_id": result.subscription_id,
                    "access_group_id": result.access_group_id,
                    "idempotent_replay": false,
                }),
            )
            .await;
            Ok(Json(value))
        }
        Err(error) => {
            tracing::warn!(%error, "public voucher redemption rejected");
            audit_public_voucher(
                &state,
                &meta,
                actor,
                "Public voucher rejected",
                "warn",
                "failure",
                Some("voucher_rejected"),
                json!({
                    "outcome": "rejected",
                    "subscription_id": match auth { PublicAuth::Subscription(id) => Some(id), PublicAuth::Anonymous => None },
                }),
            )
            .await;
            if idempotency_started
                && let Some(key) = idempotency_key.as_deref()
                && let Err(error) = complete_public_idempotency(
                    &state.store,
                    key,
                    "failed",
                    StatusCode::BAD_REQUEST.as_u16() as i32,
                    None,
                    Some("voucher_rejected"),
                    Some("voucher could not be redeemed"),
                    now,
                )
                .await
            {
                tracing::error!(%error, "public voucher idempotency completion failed");
                return Err(ApiFailure::internal("voucher service unavailable"));
            }
            Err(public_rejected())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn complete_public_idempotency(
    store: &PgStore,
    key: &str,
    status: &str,
    response_status: i32,
    response_body: Option<&Value>,
    error_code: Option<&str>,
    error_message: Option<&str>,
    now: u64,
) -> Result<(), StoreError> {
    let mut last_error = None;
    for _ in 0..3 {
        match store
            .complete_idempotent(
                key,
                status,
                response_status,
                response_body,
                error_code,
                error_message,
                now,
            )
            .await
        {
            Ok(()) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or(StoreError::Conflict("idempotency completion failed")))
}
