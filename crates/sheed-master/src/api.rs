//! Action-manifest HTTP API and the static web shell.
//!
//! The API is stateless with respect to the billing ledger: it talks to
//! Postgres directly. The control actor observes the same `NOTIFY` events, so
//! API mutations reach connected nodes without an RPC hop.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{
        ConnectInfo, OriginalUri, Path, Query, Request, State, WebSocketUpgrade,
        ws::{Message as WsMessage, WebSocket},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sheed_api::{ActionSpec, ApiErrorBody, FieldKind, Manifest, Principal};
use sheed_store::{IdempotencyState, JournalAppend, PanelPrincipal, PgStore, StoreError};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::actions::{self, ActionError};
use crate::events::{ApiEvent, EventHub};
use crate::live::{LiveMetrics, LiveSnapshot};
use crate::metrics::Metrics;
use crate::server::{LifecycleState, ServerHandle};
use crate::{MasterKey, ServerError};

const INDEX_HTML: &str = include_str!("../web/dist/index.html");
const APP_JS: &str = include_str!("../web/dist/app.js");
const APP_JS_GZ: &[u8] = include_bytes!("../web/dist/app.js.gz");
const STYLE_CSS: &str = include_str!("../web/dist/style.css");
const STYLE_CSS_GZ: &[u8] = include_bytes!("../web/dist/style.css.gz");
const FAVICON_SVG: &str = include_str!("../web/public/favicon.svg");
const VAZIRMATN_400: &[u8] = include_bytes!("../web/public/fonts/vazirmatn-400.woff2");
const VAZIRMATN_500: &[u8] = include_bytes!("../web/public/fonts/vazirmatn-500.woff2");
const VAZIRMATN_600: &[u8] = include_bytes!("../web/public/fonts/vazirmatn-600.woff2");
const VAZIRMATN_700: &[u8] = include_bytes!("../web/public/fonts/vazirmatn-700.woff2");

#[derive(Clone)]
pub struct ApiState {
    pub store: PgStore,
    pub key: MasterKey,
    pub lifecycle: watch::Receiver<LifecycleState>,
    pub server: Option<ServerHandle>,
    pub started_at: u64,
    pub events: EventHub,
    pub live: LiveMetrics,
    pub metrics: Arc<Metrics>,
    /// Base URL used to build public subscription links.
    pub public_url: String,
    /// Instance certificate directory, used for panel-owned CAs.
    pub certs_dir: std::path::PathBuf,
}

impl ApiState {
    pub fn new(
        store: PgStore,
        key: MasterKey,
        lifecycle: watch::Receiver<LifecycleState>,
        server: Option<ServerHandle>,
    ) -> Self {
        let live = server
            .as_ref()
            .map(|server| server.live_metrics())
            .unwrap_or_default();
        Self {
            store,
            key,
            lifecycle,
            server,
            started_at: now_secs(),
            events: EventHub::new(),
            live,
            metrics: Arc::new(Metrics::new()),
            public_url: "http://127.0.0.1:54330".to_owned(),
            certs_dir: std::path::PathBuf::from("certs"),
        }
    }

    pub fn with_certs_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.certs_dir = dir;
        self
    }

    pub fn with_public_url(mut self, url: Option<String>) -> Self {
        if let Some(url) = url.filter(|url| !url.trim().is_empty()) {
            self.public_url = url.trim_end_matches('/').to_owned();
        }
        self
    }
}

/// Per-request attribution copied into journal rows and job records.
#[derive(Debug, Clone)]
pub struct RequestMeta {
    pub request_id: String,
    pub actor_ip: Option<String>,
    pub user_agent: Option<String>,
    pub client_type: String,
    pub client_version: Option<String>,
    pub method: String,
    pub path: String,
}

impl RequestMeta {
    fn request_id(&self) -> Option<&str> {
        Some(self.request_id.as_str())
    }
}

async fn request_context(mut request: Request, next: Next) -> Response {
    let headers = request.headers();
    let direct_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| address.ip().to_string());
    let has_peer = direct_ip.is_some();
    let inbound_request_id = if trust_inbound_request_id() || !has_peer {
        headers
            .get("x-request-id")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty() && value.len() <= 128)
            .map(str::to_owned)
    } else {
        None
    };
    let request_id = inbound_request_id.unwrap_or_else(generate_request_id);
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let forwarded_ip = headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        });
    let actor_ip = if trust_proxy_headers() {
        forwarded_ip.or(direct_ip)
    } else {
        direct_ip.or(forwarded_ip)
    }
    .map(|ip| {
        if hash_actor_ip() {
            let mut hasher = Sha256::new();
            hasher.update(ip.as_bytes());
            format!("sha256:{}", hex::encode(hasher.finalize()))
        } else {
            ip
        }
    });
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.chars().take(256).collect::<String>());
    let client_type = detect_client_type(headers, user_agent.as_deref());
    let client_version = headers
        .get("x-sheed-client-version")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.chars().take(64).collect::<String>());
    request.extensions_mut().insert(RequestMeta {
        request_id: request_id.clone(),
        actor_ip,
        user_agent,
        client_type,
        client_version,
        method,
        path,
    });
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert("x-request-id", value);
    }
    response
}

fn trust_proxy_headers() -> bool {
    std::env::var("SHEED_TRUST_PROXY_HEADERS")
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false)
}

fn hash_actor_ip() -> bool {
    std::env::var("SHEED_HASH_ACTOR_IP")
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false)
}

fn trust_inbound_request_id() -> bool {
    std::env::var("SHEED_TRUST_INBOUND_REQUEST_ID")
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false)
}

fn detect_client_type(headers: &HeaderMap, user_agent: Option<&str>) -> String {
    if let Some(value) = headers
        .get("x-sheed-client")
        .and_then(|value| value.to_str().ok())
    {
        let normalized = value
            .trim()
            .to_ascii_lowercase()
            .chars()
            .take(32)
            .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
            .collect::<String>();
        return match normalized.as_str() {
            "web" | "browser" => "browser".into(),
            "cli" | "sheed" | "sheedctl" => "cli".into(),
            "api" | "automation" => "api".into(),
            "" => "unknown".into(),
            other => other.into(),
        };
    }
    match user_agent {
        Some(agent) if agent.contains("Mozilla/") || agent.contains("AppleWebKit/") => {
            "browser".into()
        }
        Some(agent) if agent.to_ascii_lowercase().contains("sheed") || agent.contains("curl") => {
            "cli".into()
        }
        Some(_) => "api".into(),
        None => "unknown".into(),
    }
}

fn generate_request_id() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    hex::encode(bytes)
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/style.css", get(style_css))
        .route("/favicon.svg", get(favicon))
        .route("/fonts/{name}", get(font))
        .route("/api/v1/setup", get(setup_status))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/me", get(me))
        .route("/api/v1/manifest", get(manifest))
        .route("/api/v1/actions/{id}", post(run_action))
        .route("/api/v1/actions/{id}/preview", post(preview_action))
        .route("/api/v1/events/ticket", post(event_ticket))
        .route("/api/v1/events", get(events_socket))
        .route("/api/v1/events/poll", get(events_poll))
        .route("/api/v1/live/metrics", get(live_metrics))
        .route("/sub/{grant_id}/{token}", get(subscription_grant))
        .route("/api/v1/live/metrics/ws", get(live_metrics_socket))
        .fallback(spa_fallback)
        .layer(middleware::from_fn(request_context))
        .with_state(state)
}

pub async fn serve_api<F>(
    listener: TcpListener,
    state: ApiState,
    shutdown: F,
) -> Result<(), ServerError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let store = state.store.clone();
    tokio::spawn(async move {
        loop {
            match store.process_jobs(now_secs()).await {
                Ok(0) => tokio::time::sleep(Duration::from_millis(300)).await,
                Ok(_) => {}
                Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
            }
        }
    });
    let mut entry = JournalAppend::new("system", "info", "API started", now_secs());
    entry.status = Some("serving".into());
    entry.context = Some(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "pid": std::process::id(),
    }));
    let _ = state.store.append_journal(entry).await;
    crate::alerts::spawn(state.store.clone(), state.events.clone());
    crate::rollups::spawn(state.store.clone());
    crate::sinks::spawn(state.store.clone());
    crate::checkpoints::spawn(state.store.clone());
    let retention_store = state.store.clone();
    tokio::spawn(async move {
        let days = std::env::var("SHEED_JOURNAL_RETENTION_DAYS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(30);
        if days == 0 {
            return;
        }
        let max_rows = std::env::var("SHEED_JOURNAL_MAX_ROWS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let source_retention = std::env::var("SHEED_JOURNAL_SOURCE_RETENTION")
            .ok()
            .and_then(|value| {
                serde_json::from_str::<std::collections::BTreeMap<String, u64>>(&value).ok()
            })
            .unwrap_or_default();
        tokio::time::sleep(Duration::from_secs(60)).await;
        loop {
            let now = now_secs();
            let _ = retention_store.ensure_journal_partitions(now).await;
            let _ = retention_store
                .prune_journal_with_limit(days, max_rows, now)
                .await;
            for (source, source_days) in &source_retention {
                let _ = retention_store
                    .prune_journal_source(source, *source_days, now)
                    .await;
            }
            tokio::time::sleep(Duration::from_secs(6 * 60 * 60)).await;
        }
    });
    let _ = state.store.ensure_journal_partitions(now_secs()).await;
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await?;
    Ok(())
}

async fn healthz() -> &'static str {
    "ok"
}

async fn metrics(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Ok(expected) = std::env::var("SHEED_METRICS_TOKEN")
        && !expected.trim().is_empty()
    {
        let supplied = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        if supplied != Some(expected.as_str()) {
            return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        }
    }
    let body = crate::metrics::render(&state, now_secs()).await;
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

async fn readyz(State(state): State<ApiState>) -> Response {
    let serving = *state.lifecycle.borrow() == LifecycleState::Serving;
    let database = serving
        && tokio::time::timeout(Duration::from_secs(1), state.store.ping())
            .await
            .map(|result| result.is_ok())
            .unwrap_or(false);
    if serving && database {
        (StatusCode::OK, "ready").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready").into_response()
    }
}

async fn index() -> Response {
    ([(header::CACHE_CONTROL, "no-cache")], Html(INDEX_HTML)).into_response()
}

async fn app_js(headers: HeaderMap) -> Response {
    static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        APP_JS.as_bytes(),
        APP_JS_GZ,
    )
}

async fn style_css(headers: HeaderMap) -> Response {
    static_asset(
        &headers,
        "text/css; charset=utf-8",
        STYLE_CSS.as_bytes(),
        STYLE_CSS_GZ,
    )
}

fn static_asset(
    headers: &HeaderMap,
    content_type: &'static str,
    plain: &'static [u8],
    compressed: &'static [u8],
) -> Response {
    let gzip = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().to_ascii_lowercase().starts_with("gzip"))
        });
    let cache = "public, max-age=300";
    if gzip {
        (
            [
                (header::CONTENT_TYPE, content_type),
                (header::CONTENT_ENCODING, "gzip"),
                (header::CACHE_CONTROL, cache),
                (header::VARY, "Accept-Encoding"),
            ],
            compressed,
        )
            .into_response()
    } else {
        (
            [
                (header::CONTENT_TYPE, content_type),
                (header::CACHE_CONTROL, cache),
                (header::VARY, "Accept-Encoding"),
            ],
            plain,
        )
            .into_response()
    }
}

async fn favicon() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/svg+xml")], FAVICON_SVG)
}

async fn font(Path(name): Path<String>) -> Response {
    let bytes = match name.as_str() {
        "vazirmatn-400.woff2" => VAZIRMATN_400,
        "vazirmatn-500.woff2" => VAZIRMATN_500,
        "vazirmatn-600.woff2" => VAZIRMATN_600,
        "vazirmatn-700.woff2" => VAZIRMATN_700,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    (
        [
            (header::CONTENT_TYPE, "font/woff2"),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        bytes,
    )
        .into_response()
}

#[derive(Debug, Serialize)]
struct SetupStatus {
    needs_setup: bool,
}

#[derive(Debug, Deserialize)]
struct Credentials {
    username: String,
    password: String,
}

#[derive(Debug, Serialize)]
struct AuthResponse {
    token: String,
    principal: Principal,
}

async fn setup_status(State(state): State<ApiState>) -> Result<Json<SetupStatus>, ApiFailure> {
    let needs_setup = !state.store.owner_exists().await.map_err(store_failure)?;
    Ok(Json(SetupStatus { needs_setup }))
}

async fn login(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    Json(body): Json<Credentials>,
) -> Result<Json<AuthResponse>, ApiFailure> {
    let username = body.username.trim().to_owned();
    if let Err(error) = validate_credentials(&body) {
        journal_security(
            &state,
            Some(&username),
            "Login rejected",
            "failure",
            Some(error.code.as_str()),
            Some("password"),
            &meta,
            json!({ "reason": error.message }),
        )
        .await;
        return Err(error);
    }
    let owner = match state
        .store
        .verify_login(&username, &body.password)
        .await
        .map_err(store_failure)?
    {
        Some(owner) => owner,
        None => {
            Metrics::inc(&state.metrics.auth_failures);
            tracing::warn!(user = %username, request_id = %meta.request_id, "login failed");
            journal_security(
                &state,
                Some(&username),
                "Login failed",
                "failure",
                Some("unauthorized"),
                Some("password"),
                &meta,
                json!({ "reason": "invalid credentials" }),
            )
            .await;
            return Err(ApiFailure::unauthorized());
        }
    };
    let token = state
        .store
        .create_panel_session(owner.user_id, "login", now_secs())
        .await
        .map_err(store_failure)?;
    Metrics::inc(&state.metrics.logins);
    tracing::info!(user = %owner.username, request_id = %meta.request_id, "login succeeded");
    journal_security(
        &state,
        Some(&owner.username),
        "Login succeeded",
        "success",
        None,
        Some("password"),
        &meta,
        json!({ "user_id": owner.user_id, "role": owner.role }),
    )
    .await;
    Ok(Json(AuthResponse {
        token,
        principal: to_principal(owner),
    }))
}

async fn me(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<Json<Principal>, ApiFailure> {
    let principal = authenticate(&state, &headers, &meta).await?;
    Ok(Json(principal))
}

async fn manifest(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<Json<Manifest>, ApiFailure> {
    let principal = authenticate(&state, &headers, &meta).await?;
    Ok(Json(actions::manifest(&principal, now_secs())))
}

async fn run_action(
    State(state): State<ApiState>,
    Path(action_id): Path<String>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiFailure> {
    let principal = authenticate(&state, &headers, &meta).await?;
    let Some(spec) = actions::find(&action_id) else {
        journal_security(
            &state,
            Some(&principal.username),
            "Unknown action",
            "denied",
            Some("not_found"),
            Some("bearer"),
            &meta,
            json!({ "action": action_id }),
        )
        .await;
        return Err(ApiFailure::not_found(format!(
            "unknown action `{action_id}`"
        )));
    };
    if !spec.can(&principal) {
        journal_security(
            &state,
            Some(&principal.username),
            "Permission denied",
            "denied",
            Some("forbidden"),
            Some("bearer"),
            &meta,
            json!({ "action": action_id, "role": principal.role }),
        )
        .await;
        return Err(ApiFailure::forbidden(
            "your role cannot execute this action",
        ));
    }
    let input = if body.is_empty() {
        Value::Object(serde_json::Map::new())
    } else {
        serde_json::from_slice(&body).map_err(|error| {
            ApiFailure::bad_request(format!("request body is not valid JSON: {error}"))
        })?
    };
    let normalized = spec
        .validate_input(&input)
        .map_err(ApiFailure::bad_request)?;
    let idempotency_key = if spec.safe {
        None
    } else {
        headers
            .get("idempotency-key")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty() && value.len() <= 128)
            .map(str::to_owned)
    };
    if let Some(key) = idempotency_key.as_deref() {
        match state
            .store
            .begin_idempotent(
                key,
                &action_id,
                Some(&principal.username),
                meta.request_id(),
                now_secs(),
            )
            .await
        {
            Ok(IdempotencyState::Started) => {}
            Ok(IdempotencyState::InProgress) => {
                return Err(ApiFailure::conflict(
                    "an identical request is already in progress",
                ));
            }
            Ok(IdempotencyState::Conflict { action_id }) => {
                return Err(ApiFailure::conflict(format!(
                    "idempotency key was used for action `{action_id}`"
                )));
            }
            Ok(IdempotencyState::Completed {
                response_status,
                response_body,
                error_code,
                error_message,
                ..
            }) => {
                if let Some(body) = response_body {
                    return Ok(Json(body));
                }
                return Err(ApiFailure::stored(
                    u16::try_from(response_status).unwrap_or(500),
                    error_code.unwrap_or_else(|| "idempotent_replay".into()),
                    error_message.unwrap_or_else(|| "replayed failure".into()),
                ));
            }
            Err(error) => {
                tracing::warn!(%error, "idempotency lookup failed; proceeding");
            }
        }
    }
    let now = now_secs();
    let started = Instant::now();
    Metrics::inc(&state.metrics.actions_started);
    tracing::info!(
        request_id = %meta.request_id,
        action = %action_id,
        actor = %principal.username,
        "action started"
    );
    if !spec.safe {
        journal_action(
            &state,
            &principal,
            &meta,
            &action_id,
            "info",
            "Action started",
            Some("running"),
            None,
            Some(0),
            json!({"input": redacted_input(&spec, &normalized)}),
            true,
        )
        .await;
    }
    let context = sheed_store::RequestContext {
        request_id: Some(meta.request_id.clone()),
        actor: Some(principal.username.clone()),
        actor_ip: meta.actor_ip.clone(),
        user_agent: meta.user_agent.clone(),
        client_type: Some(meta.client_type.clone()),
        client_version: meta.client_version.clone(),
    };
    if !spec.safe {
        let _ = state.store.record_request_context(&context, now).await;
    }
    match sheed_store::with_request_context(
        context,
        actions::execute(
            &state,
            &principal,
            &action_id,
            &normalized,
            meta.request_id(),
            now,
        ),
    )
    .await
    {
        Ok(value) => {
            Metrics::inc(&state.metrics.actions_completed);
            state
                .metrics
                .observe_action(&action_id, elapsed_ms(started));
            crate::otlp::export_action(
                &meta.request_id,
                &action_id,
                &principal.username,
                &meta.client_type,
                "success",
                elapsed_ms(started),
                None,
            );
            tracing::info!(
                request_id = %meta.request_id,
                action = %action_id,
                duration_ms = elapsed_ms(started),
                "action completed"
            );
            if spec.safe && spec.audit_read {
                journal_action(
                    &state,
                    &principal,
                    &meta,
                    &action_id,
                    "info",
                    "Action read",
                    Some("success"),
                    None,
                    Some(elapsed_ms(started)),
                    json!({"result": redacted_value(&value)}),
                    false,
                )
                .await;
            }
            if !spec.safe {
                let duration_ms = elapsed_ms(started);
                journal_action(
                    &state,
                    &principal,
                    &meta,
                    &action_id,
                    "info",
                    "Action completed",
                    Some("success"),
                    None,
                    Some(duration_ms),
                    json!({"result": redacted_value(&value)}),
                    true,
                )
                .await;
                if action_id == "access.token.create" {
                    journal_security(
                        &state,
                        Some(&principal.username),
                        "API token created",
                        "success",
                        None,
                        Some("bearer"),
                        &meta,
                        json!({ "name": value.get("name") }),
                    )
                    .await;
                }
                state.events.publish("action", Some(&action_id));
            }
            if let Some(key) = idempotency_key.as_deref() {
                let _ = state
                    .store
                    .complete_idempotent(
                        key,
                        "completed",
                        200,
                        Some(&value),
                        None,
                        None,
                        now_secs(),
                    )
                    .await;
            }
            Ok(Json(value))
        }
        Err(error) => {
            Metrics::inc(&state.metrics.actions_failed);
            state
                .metrics
                .observe_action(&action_id, elapsed_ms(started));
            crate::otlp::export_action(
                &meta.request_id,
                &action_id,
                &principal.username,
                &meta.client_type,
                "failure",
                elapsed_ms(started),
                Some(error.code),
            );
            tracing::warn!(
                request_id = %meta.request_id,
                action = %action_id,
                code = %error.code,
                "action failed"
            );
            if spec.safe && spec.audit_read {
                journal_action(
                    &state,
                    &principal,
                    &meta,
                    &action_id,
                    "warn",
                    "Action read",
                    Some("failure"),
                    Some(error.code),
                    Some(elapsed_ms(started)),
                    json!({"code": error.code, "message": error.message}),
                    false,
                )
                .await;
            }
            if !spec.safe {
                journal_action(
                    &state,
                    &principal,
                    &meta,
                    &action_id,
                    "error",
                    "Action failed",
                    Some("failure"),
                    Some(error.code),
                    Some(elapsed_ms(started)),
                    json!({"code": error.code, "message": error.message}),
                    true,
                )
                .await;
            }
            if let Some(key) = idempotency_key.as_deref() {
                let code = error.code.to_owned();
                let message = error.message.clone();
                let _ = state
                    .store
                    .complete_idempotent(
                        key,
                        "failed",
                        i32::from(error.status),
                        None,
                        Some(&code),
                        Some(&message),
                        now_secs(),
                    )
                    .await;
            }
            Err(ApiFailure::from(error))
        }
    }
}

async fn preview_action(
    State(state): State<ApiState>,
    Path(action_id): Path<String>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiFailure> {
    let principal = authenticate(&state, &headers, &meta).await?;
    let spec = actions::find(&action_id)
        .ok_or_else(|| ApiFailure::not_found(format!("unknown action `{action_id}`")))?;
    if !spec.can(&principal) {
        journal_security(
            &state,
            Some(&principal.username),
            "Permission denied",
            "denied",
            Some("forbidden"),
            Some("bearer"),
            &meta,
            json!({ "action": action_id, "role": principal.role }),
        )
        .await;
        return Err(ApiFailure::forbidden(
            "your role cannot execute this action",
        ));
    }
    if !spec.previewable {
        return Err(ApiFailure::bad_request(format!(
            "action `{action_id}` does not support preview"
        )));
    }
    let input = if body.is_empty() {
        Value::Object(serde_json::Map::new())
    } else {
        serde_json::from_slice(&body).map_err(|error| {
            ApiFailure::bad_request(format!("request body is not valid JSON: {error}"))
        })?
    };
    let normalized = spec
        .validate_input(&input)
        .map_err(ApiFailure::bad_request)?;
    let started = Instant::now();
    Metrics::inc(&state.metrics.previews);
    let context = sheed_store::RequestContext {
        request_id: Some(meta.request_id.clone()),
        actor: Some(principal.username.clone()),
        actor_ip: meta.actor_ip.clone(),
        user_agent: meta.user_agent.clone(),
        client_type: Some(meta.client_type.clone()),
        client_version: meta.client_version.clone(),
    };
    let _ = state
        .store
        .record_request_context(&context, now_secs())
        .await;
    let value = actions::preview(&state, &action_id, &normalized, now_secs())
        .await
        .map_err(ApiFailure::from)?;
    journal_action(
        &state,
        &principal,
        &meta,
        &action_id,
        "info",
        "Action previewed",
        Some("preview"),
        None,
        Some(elapsed_ms(started)),
        json!({
            "input": redacted_input(&spec, &normalized),
            "preview": redacted_value(&value),
        }),
        true,
    )
    .await;
    Ok(Json(value))
}

#[allow(clippy::too_many_arguments)]
async fn journal_action(
    state: &ApiState,
    principal: &Principal,
    meta: &RequestMeta,
    action_id: &str,
    level: &str,
    message: &str,
    status: Option<&str>,
    error_code: Option<&str>,
    duration_ms: Option<u64>,
    context: Value,
    publish: bool,
) {
    let mut entry = JournalAppend::new("action", level, message, now_secs());
    entry.source_id = Some(action_id.to_owned());
    entry.context = Some(context);
    entry.actor = Some(principal.username.clone());
    entry.request_id = meta.request_id().map(str::to_owned);
    entry.actor_ip = meta.actor_ip.clone();
    entry.user_agent = meta.user_agent.clone();
    entry.auth_method = Some("bearer".into());
    entry.client_type = Some(meta.client_type.clone());
    entry.client_version = meta.client_version.clone();
    entry.status = status.map(str::to_owned);
    entry.duration_ms = duration_ms;
    entry.error_code = error_code.map(str::to_owned);
    let _ = state.store.append_journal(entry).await;
    Metrics::inc(&state.metrics.journal_events);
    // Read audits must not wake realtime clients: a page that refreshes on
    // events would otherwise audit its own read and loop forever.
    if publish {
        state.events.publish("journal", Some(action_id));
    }
}

#[allow(clippy::too_many_arguments)]
async fn journal_security(
    state: &ApiState,
    actor: Option<&str>,
    message: &str,
    status: &str,
    error_code: Option<&str>,
    auth_method: Option<&str>,
    meta: &RequestMeta,
    context: Value,
) {
    let level = if status == "success" { "info" } else { "warn" };
    let mut entry = JournalAppend::new("security", level, message, now_secs());
    entry.actor = actor.map(str::to_owned);
    entry.request_id = meta.request_id().map(str::to_owned);
    entry.actor_ip = meta.actor_ip.clone();
    entry.user_agent = meta.user_agent.clone();
    entry.auth_method = auth_method.map(str::to_owned);
    entry.client_type = Some(meta.client_type.clone());
    entry.client_version = meta.client_version.clone();
    entry.status = Some(status.to_owned());
    entry.error_code = error_code.map(str::to_owned);
    let mut context = context;
    if let Value::Object(ref mut map) = context {
        map.insert("method".into(), Value::String(meta.method.clone()));
        map.insert("path".into(), Value::String(meta.path.clone()));
    } else {
        context = json!({
            "method": meta.method,
            "path": meta.path,
            "detail": context,
        });
    }
    entry.context = Some(context);
    let _ = state.store.append_journal(entry).await;
    state.events.publish("journal", None);
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn redacted_input(spec: &ActionSpec, input: &serde_json::Map<String, Value>) -> Value {
    let mut out = serde_json::Map::new();
    for (name, value) in input {
        let secret = spec
            .fields
            .iter()
            .any(|field| field.name == *name && field.kind == FieldKind::Secret);
        out.insert(
            name.clone(),
            if secret {
                Value::String("[redacted]".into())
            } else {
                redacted_value(value)
            },
        );
    }
    Value::Object(out)
}

pub(crate) fn redacted_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| {
                    let lower = key.to_ascii_lowercase();
                    let secret = lower.contains("token")
                        || lower.contains("secret")
                        || lower.contains("password")
                        || lower.contains("credentials")
                        || lower.contains("private_key")
                        || lower.contains("preshared_key");
                    (
                        key.clone(),
                        if secret {
                            Value::String("[redacted]".into())
                        } else {
                            redacted_value(value)
                        },
                    )
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(redacted_value).collect()),
        other => other.clone(),
    }
}

async fn authenticate(
    state: &ApiState,
    headers: &HeaderMap,
    meta: &RequestMeta,
) -> Result<Principal, ApiFailure> {
    let token = match headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    {
        Some(token) => token,
        None => {
            Metrics::inc(&state.metrics.auth_failures);
            journal_security(
                state,
                None,
                "Authentication failed",
                "failure",
                Some("unauthorized"),
                Some("bearer"),
                meta,
                json!({ "reason": "missing bearer token" }),
            )
            .await;
            return Err(ApiFailure::unauthorized());
        }
    };
    match state
        .store
        .authenticate_api_token(token)
        .await
        .map_err(store_failure)?
    {
        Some(principal) => Ok(to_principal(principal)),
        None => {
            Metrics::inc(&state.metrics.auth_failures);
            journal_security(
                state,
                None,
                "Authentication failed",
                "failure",
                Some("unauthorized"),
                Some("bearer"),
                meta,
                json!({ "reason": "invalid or revoked token" }),
            )
            .await;
            Err(ApiFailure::unauthorized())
        }
    }
}

fn validate_credentials(credentials: &Credentials) -> Result<(), ApiFailure> {
    let username = credentials.username.trim();
    if username.len() < 3 || username.len() > 64 {
        return Err(ApiFailure::bad_request(
            "username must be between 3 and 64 characters",
        ));
    }
    if credentials.password.len() < 8 || credentials.password.len() > 256 {
        return Err(ApiFailure::bad_request(
            "password must be between 8 and 256 characters",
        ));
    }
    Ok(())
}

fn to_principal(principal: PanelPrincipal) -> Principal {
    Principal {
        user_id: principal.user_id,
        username: principal.username,
        role: principal.role,
        permissions: principal.permissions,
    }
}

async fn spa_fallback(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    OriginalUri(uri): OriginalUri,
    method: Method,
) -> Response {
    if method == Method::GET && !uri.path().starts_with("/api/") {
        Html(INDEX_HTML).into_response()
    } else {
        journal_security(
            &state,
            None,
            "Unknown route",
            "denied",
            Some("not_found"),
            Some("bearer"),
            &meta,
            json!({ "method": method.as_str(), "path": uri.path() }),
        )
        .await;
        ApiFailure::not_found("route not found").into_response()
    }
}

#[derive(Debug, serde::Serialize)]
struct EventTicket {
    ticket: String,
    expires_in: u64,
}

async fn event_ticket(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<Json<EventTicket>, ApiFailure> {
    let _ = authenticate(&state, &headers, &meta).await?;
    Ok(Json(EventTicket {
        ticket: state.events.ticket(),
        expires_in: 60,
    }))
}

/// Public per-grant subscription endpoint.
///
/// The grant id and token together are the bearer secret. A revoked grant, a
/// wrong token, and an unknown id all return the same 404 so the endpoint
/// cannot be used to enumerate grants.
#[derive(Debug, Deserialize)]
struct GrantQuery {
    #[serde(default)]
    format: Option<String>,
    /// Optional channel subscription id for a multi-channel user.
    #[serde(default)]
    subscription: Option<u64>,
    /// Optional inbound id for a single-endpoint profile.
    #[serde(default)]
    inbound: Option<String>,
    /// Optional node id for a single-endpoint profile.
    #[serde(default)]
    node: Option<String>,
    /// Optional proxy scheme (`socks` or `http`) for a mixed listener.
    #[serde(default)]
    scheme: Option<String>,
}

/// Group a package's reachable inbounds/nodes by their exit outbound and then
/// by endpoint. This is the end-user view: one file per endpoint, labeled by
/// the exit country/name. `inbound_ids`/`outbound_ids` scope the result to one
/// package so two packages on the same subscription can expose different
/// locations and protocols.
fn build_profiles(
    inbounds: &[Value],
    outbounds: &[Value],
    routes: &[sheed_store::SubscriptionRoute],
    inbound_ids: &[String],
    outbound_ids: &[String],
    base_path: &str,
    channel_id: u64,
) -> Vec<Value> {
    let mut profile_map: std::collections::BTreeMap<String, serde_json::Map<String, Value>> =
        std::collections::BTreeMap::new();
    for inbound in inbounds {
        let Some(inbound_id) = inbound.get("id").and_then(Value::as_str) else {
            continue;
        };
        if !inbound_ids.iter().any(|id| id == inbound_id) {
            continue;
        }
        if inbound.get("enabled").and_then(Value::as_bool) == Some(false) {
            continue;
        }
        let Some(protocol) = inbound.get("protocol").and_then(Value::as_str) else {
            continue;
        };
        let format = match protocol {
            "openvpn" => "openvpn",
            "wireguard" | "amneziawg" => "wireguard",
            "shadowsocks" | "hysteria2" | "socks" | "http" | "mixed" => "link",
            _ => continue,
        };
        let route = routes
            .iter()
            .find(|route| route.inbound_id.as_deref() == Some(inbound_id))
            .or_else(|| routes.iter().find(|route| route.inbound_id.is_none()));
        let Some(route) = route else {
            continue;
        };
        // A package with its own outbounds must only show locations it can
        // actually exit through. Packages without outbounds inherit the
        // subscription-wide route plan.
        if !outbound_ids.is_empty() && !outbound_ids.iter().any(|id| id == &route.outbound_id) {
            continue;
        }
        let Some(outbound) = outbounds.iter().find(|outbound| {
            outbound.get("id").and_then(Value::as_str) == Some(route.outbound_id.as_str())
        }) else {
            continue;
        };
        let direct = outbound.get("protocol").and_then(Value::as_str) == Some("direct");
        let nodes = inbound
            .get("nodes")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for node in nodes {
            let Some(node_id) = node.get("id").and_then(Value::as_str) else {
                continue;
            };
            let Some(address) = node.get("address").and_then(Value::as_str) else {
                continue;
            };
            // A direct outbound exits on the node itself, so its location is
            // the node's location. A shared direct outbound can therefore
            // expose Germany on one node and Finland on another.
            let (profile_key, display_name, country, country_name) = if direct {
                (
                    format!("{}:{}", route.outbound_id, node_id),
                    node.get("display_name")
                        .filter(|value| !value.is_null())
                        .cloned()
                        .or_else(|| outbound.get("display_name").cloned())
                        .unwrap_or(Value::Null),
                    node.get("country")
                        .filter(|value| !value.is_null())
                        .cloned()
                        .or_else(|| outbound.get("country").cloned())
                        .unwrap_or(Value::Null),
                    node.get("country_name")
                        .filter(|value| !value.is_null())
                        .cloned()
                        .or_else(|| outbound.get("country_name").cloned())
                        .unwrap_or(Value::Null),
                )
            } else {
                (
                    route.outbound_id.clone(),
                    outbound.get("display_name").cloned().unwrap_or(Value::Null),
                    outbound.get("country").cloned().unwrap_or(Value::Null),
                    outbound.get("country_name").cloned().unwrap_or(Value::Null),
                )
            };
            let entry = profile_map.entry(profile_key.clone()).or_insert_with(|| {
                let mut profile = serde_json::Map::new();
                profile.insert("id".into(), Value::String(profile_key.clone()));
                profile.insert(
                    "name".into(),
                    outbound.get("name").cloned().unwrap_or(Value::Null),
                );
                profile.insert("display_name".into(), display_name);
                profile.insert("country".into(), country);
                profile.insert("country_name".into(), country_name);
                profile.insert("endpoints".into(), serde_json::json!([]));
                profile
            });
            let Some(endpoints) = entry.get_mut("endpoints").and_then(Value::as_array_mut) else {
                continue;
            };
            let position = endpoints.iter().position(|endpoint| {
                endpoint.get("node_id").and_then(Value::as_str) == Some(node_id)
            });
            let endpoint = match position {
                Some(index) => &mut endpoints[index],
                None => {
                    endpoints.push(serde_json::json!({
                        "node_id": node_id,
                        "address": address,
                        "options": [],
                    }));
                    endpoints.last_mut().expect("endpoint was just pushed")
                }
            };
            let Some(options) = endpoint.get_mut("options").and_then(Value::as_array_mut) else {
                continue;
            };
            let variants: &[(&str, Option<&str>)] = match protocol {
                "mixed" => &[("socks", Some("socks")), ("http", Some("http"))],
                _ => &[(protocol, None)],
            };
            for (option_protocol, scheme) in variants {
                let mut url = format!(
                    "{base_path}?format={format}&subscription={channel_id}&inbound={inbound_id}&node={node_id}"
                );
                if let Some(scheme) = scheme {
                    url.push_str("&scheme=");
                    url.push_str(scheme);
                }
                if options.iter().any(|option| {
                    option.get("protocol").and_then(Value::as_str) == Some(*option_protocol)
                        && option.get("url").and_then(Value::as_str) == Some(url.as_str())
                }) {
                    continue;
                }
                options.push(serde_json::json!({
                    "protocol": option_protocol,
                    "url": url,
                }));
            }
        }
    }
    profile_map
        .into_values()
        .filter(|profile| {
            profile
                .get("endpoints")
                .and_then(Value::as_array)
                .is_some_and(|endpoints| !endpoints.is_empty())
        })
        .map(Value::Object)
        .collect()
}

fn filter_access_inbounds(all: &[Value], access: &sheed_store::SubscriptionAccess) -> Vec<Value> {
    all.iter()
        .filter(|inbound| {
            inbound
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| access.inbound_ids.iter().any(|candidate| candidate == id))
        })
        .cloned()
        .collect()
}

fn filter_access_outbounds(all: &[Value], access: &sheed_store::SubscriptionAccess) -> Vec<Value> {
    all.iter()
        .filter(|outbound| {
            outbound
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| access.outbound_ids.iter().any(|candidate| candidate == id))
        })
        .cloned()
        .collect()
}

/// Build the package cards for one channel subscription. Each channel has its
/// own billing state, so Eco/Pro/Max can each have an active quota while
/// additional quotas of the same brand queue.
#[allow(clippy::too_many_arguments)]
fn build_channel_packages(
    channel_id: u64,
    channel_name: Option<String>,
    access: &sheed_store::SubscriptionAccess,
    persisted: Option<&sheed_store::PersistedSubscription>,
    catalogs: &[sheed_store::PackageRecord],
    inbounds: &[Value],
    outbounds: &[Value],
    canonical_url: &str,
    now: u64,
) -> Vec<Value> {
    let brand_of = |package_id: &str| -> String {
        catalogs
            .iter()
            .find(|package| package.id == package_id)
            .map(|package| package.name.clone())
            .unwrap_or_else(|| package_id.to_owned())
    };
    let active_package_id = persisted
        .and_then(|persisted| persisted.subscription.active())
        .map(|package| package.id());
    let billing_package =
        |id: u64| persisted.and_then(|persisted| persisted.subscription.package(id));
    // Direct `activate_quota` packages are not tied to a catalog grant. They
    // are account-level top-ups and must be visible on the subscription page.
    let bound_billing_ids: std::collections::BTreeSet<u64> = access
        .grants
        .iter()
        .filter_map(|grant| grant.billing_package_id)
        .collect();
    let direct_packages: Vec<&sheed_billing::PackageState> = persisted
        .map(|persisted| {
            persisted
                .subscription
                .packages()
                .iter()
                .filter(|package| !bound_billing_ids.contains(&package.id()))
                .collect()
        })
        .unwrap_or_default();
    let mut groups: Vec<(String, Vec<&sheed_store::PackageGrant>)> = Vec::new();
    for grant in access.grants.iter().filter(|grant| !grant.revoked) {
        let brand = brand_of(&grant.package_id);
        if let Some((_, grants)) = groups.iter_mut().find(|(key, _)| key == &brand) {
            grants.push(grant);
        } else {
            groups.push((brand, vec![grant]));
        }
    }

    if groups.is_empty() && !direct_packages.is_empty() {
        groups.push((String::new(), Vec::new()));
    }
    let mut packages = Vec::with_capacity(groups.len());
    for (index, (_brand, grants)) in groups.into_iter().enumerate() {
        let direct: &[&sheed_billing::PackageState] =
            if index == 0 { &direct_packages } else { &[] };
        let direct_only = grants.is_empty() && !direct.is_empty();
        let primary = grants
            .iter()
            .min_by_key(|grant| (grant.created_at, grant.grant_id.clone()))
            .copied();
        let canonical_package_id = primary
            .map(|grant| grant.package_id.clone())
            .unwrap_or_default();
        let catalog = catalogs
            .iter()
            .find(|package| package.id == canonical_package_id);
        let (inbound_ids, outbound_ids) = if direct_only {
            (access.inbound_ids.clone(), access.outbound_ids.clone())
        } else {
            (
                catalog
                    .map(|package| package.inbound_ids.clone())
                    .unwrap_or_default(),
                catalog
                    .map(|package| package.outbound_ids.clone())
                    .unwrap_or_default(),
            )
        };
        let plans = grants
            .iter()
            .filter_map(|grant| {
                catalogs
                    .iter()
                    .find(|package| package.id == grant.package_id)
            })
            .collect::<Vec<_>>();
        let mut description = match plans.first() {
            Some(first)
                if plans
                    .iter()
                    .all(|plan| plan.description == first.description) =>
            {
                first.description.clone()
            }
            Some(_) => format!("{} quotas", grants.len()),
            None => String::new(),
        };
        let direct_live = direct.iter().any(|package| {
            !package.burned()
                && !package.exhausted()
                && (package.queued() || package.expires_at() > now)
        });
        if direct_live {
            if description.is_empty() {
                description = format!("{} direct quota", direct.len());
            } else {
                description.push_str(" + top-up");
            }
        }
        let quota_gb = plans
            .first()
            .map(|plan| plan.quota_gb)
            .filter(|quota| plans.iter().all(|plan| plan.quota_gb == *quota))
            .unwrap_or(0);
        let duration_h = plans
            .first()
            .map(|plan| plan.duration_h)
            .filter(|duration| plans.iter().all(|plan| plan.duration_h == *duration))
            .unwrap_or(0);
        let device_limit = plans.first().map(|plan| plan.device_limit).unwrap_or(0);
        let burnable = plans.first().map(|plan| plan.burnable).unwrap_or(false);
        let mut total_bytes = 0u64;
        let mut remaining_bytes = 0u64;
        let mut expires_at: Option<u64> = None;
        let mut any_active = false;
        let mut any_live = false;
        let mut all_revoked = true;
        let mut all_burned = true;
        let mut grant_views = Vec::with_capacity(grants.len());
        for grant in &grants {
            let billing = grant.billing_package_id.and_then(billing_package);
            let total = billing.and_then(|package| package.terms().quota_bytes());
            let remaining = billing.map(|package| package.remaining_bytes());
            let queued = billing.is_some_and(|package| package.queued());
            let expires =
                billing.and_then(|package| (!package.queued()).then_some(package.expires_at()));
            let exhausted = billing.map(|package| package.exhausted());
            let burned = billing.map(|package| package.burned());
            let expired = expires.is_some_and(|expiry| expiry <= now);
            let active = billing.is_some_and(|package| Some(package.id()) == active_package_id);
            let plan = catalogs
                .iter()
                .find(|package| package.id == grant.package_id);
            if active {
                any_active = true;
            }
            if !grant.revoked {
                all_revoked = false;
                if !burned.unwrap_or(false) {
                    all_burned = false;
                    if let Some(quota) = total {
                        total_bytes = total_bytes.saturating_add(quota);
                        if let Some(expiry) = expires {
                            expires_at =
                                Some(expires_at.map_or(expiry, |current| current.max(expiry)));
                        }
                        if !expired {
                            remaining_bytes =
                                remaining_bytes.saturating_add(remaining.unwrap_or(0));
                            any_live = true;
                        }
                    } else {
                        // Access-only packages have no byte quota but are
                        // still usable.
                        any_live = true;
                    }
                }
            }
            grant_views.push(serde_json::json!({
                "grant_id": grant.grant_id,
                "billing_package_id": grant.billing_package_id,
                "created_at": grant.created_at,
                "revoked": grant.revoked,
                "queued": queued,
                "plan": plan.map(|package| package.description.clone()),
                "quota_gb": plan.map(|package| package.quota_gb),
                "duration_h": plan.map(|package| package.duration_h),
                "device_limit": plan.map(|package| package.device_limit),
                "total_bytes": total,
                "remaining_bytes": remaining,
                "used_bytes": total
                    .zip(remaining)
                    .map(|(total, remaining)| total.saturating_sub(remaining)),
                "expires_at": expires,
                "exhausted": exhausted,
                "burned": burned,
                "expired": expired,
                "active": active,
            }));
        }
        for package in direct {
            let total = package.terms().quota_bytes();
            let remaining = package.remaining_bytes();
            let queued = package.queued();
            let expires = (!queued).then_some(package.expires_at());
            let expired = expires.is_some_and(|expiry| expiry <= now);
            let active = Some(package.id()) == active_package_id;
            if active {
                any_active = true;
            }
            all_revoked = false;
            if !package.burned() {
                all_burned = false;
                if let Some(quota) = total {
                    total_bytes = total_bytes.saturating_add(quota);
                    if let Some(expiry) = expires {
                        expires_at = Some(expires_at.map_or(expiry, |current| current.max(expiry)));
                    }
                    if !expired {
                        remaining_bytes = remaining_bytes.saturating_add(remaining);
                        any_live = true;
                    }
                } else {
                    any_live = true;
                }
            }
        }
        let revoked = all_revoked;
        let burned = !revoked && all_burned;
        let expired = expires_at.is_some_and(|expiry| expiry <= now) && !any_live;
        let exhausted = !revoked && !burned && !expired && total_bytes > 0 && remaining_bytes == 0;
        let active = any_active
            || (!revoked && !burned && !expired && !exhausted && total_bytes == 0 && any_live);
        let card_package_id = if canonical_package_id.is_empty() {
            direct
                .first()
                .map(|package| format!("billing-{}", package.id()))
                .unwrap_or_default()
        } else {
            canonical_package_id
        };
        let card_name = catalog.map(|package| package.name.clone()).or_else(|| {
            direct_only.then(|| {
                channel_name
                    .clone()
                    .unwrap_or_else(|| "Quota top-up".to_owned())
            })
        });
        let profiles = build_profiles(
            inbounds,
            outbounds,
            &access.routes,
            &inbound_ids,
            &outbound_ids,
            canonical_url,
            channel_id,
        );
        packages.push(serde_json::json!({
            "channel_id": channel_id,
            "channel_name": channel_name,
            "package_id": card_package_id,
            "name": card_name,
            "description": description,
            "quota_gb": quota_gb,
            "duration_h": duration_h,
            "device_limit": device_limit,
            "burnable": burnable,
            "total_bytes": total_bytes,
            "remaining_bytes": remaining_bytes,
            "used_bytes": total_bytes.saturating_sub(remaining_bytes),
            "expires_at": expires_at,
            "active": active,
            "revoked": revoked,
            "burned": burned,
            "exhausted": exhausted,
            "expired": expired,
            "grants": grant_views,
            "profiles": profiles,
        }));
    }
    packages
}

async fn subscription_grant(
    State(state): State<ApiState>,
    Path((grant_id, token)): Path<(String, String)>,
    Query(query): Query<GrantQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    let grant = state
        .store
        .package_grant(&grant_id)
        .await
        .map_err(|error| ApiFailure::internal(format!("reading grant: {error}")))?
        .filter(|grant| !grant.revoked && token_matches(&grant.token, &token))
        .ok_or_else(|| ApiFailure::not_found("unknown subscription"))?;
    // A browser opening the subscription URL gets the web page; subscription
    // clients keep getting the profile/JSON they ask for via `?format=`.
    if query.format.is_none() && wants_html(&headers) {
        return Ok((
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            INDEX_HTML,
        )
            .into_response());
    }
    let catalogs = state
        .store
        .list_packages()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading packages: {error}")))?;
    let user_id = state
        .store
        .user_id_for_subscription(grant.subscription_id)
        .await
        .map_err(|error| ApiFailure::internal(format!("reading user: {error}")))?
        .unwrap_or(grant.subscription_id);
    let mut channel_ids = state
        .store
        .subscription_ids_for_user(user_id)
        .await
        .map_err(|error| ApiFailure::internal(format!("reading channels: {error}")))?;
    if channel_ids.is_empty() {
        channel_ids.push(grant.subscription_id);
    }
    let current_access = state
        .store
        .subscription_access(grant.subscription_id)
        .await
        .map_err(|error| ApiFailure::internal(format!("reading access: {error}")))?;
    let nodes = state
        .store
        .list_nodes()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading nodes: {error}")))?;
    let all_inbounds = state
        .store
        .list_inbounds()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading inbounds: {error}")))?
        .into_iter()
        .map(|inbound| {
            let endpoints = inbound
                .nodes
                .iter()
                .filter_map(|node_id| {
                    let node = nodes.iter().find(|node| node.id.to_string() == *node_id)?;
                    let address = node
                        .address
                        .clone()
                        .filter(|address| !address.trim().is_empty())?;
                    Some(serde_json::json!({
                        "id": node_id,
                        "address": address,
                        "display_name": node.display_name,
                        "country": node.country,
                        "country_name": node.country_name,
                    }))
                })
                .collect::<Vec<_>>();
            serde_json::json!({
                "id": inbound.id,
                "name": inbound.name,
                "protocol": inbound.protocol,
                "enabled": inbound.enabled,
                "nodes": endpoints,
            })
        })
        .collect::<Vec<_>>();
    let all_outbounds = state
        .store
        .list_outbounds()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading outbounds: {error}")))?
        .into_iter()
        .map(|outbound| {
            serde_json::json!({
                "id": outbound.id,
                "name": outbound.name,
                "protocol": outbound.protocol,
                "display_name": outbound.settings.get("display_name"),
                "country": outbound.settings.get("country"),
                "country_name": outbound.settings.get("country_name"),
            })
        })
        .collect::<Vec<_>>();
    let selected_access = match query.subscription {
        Some(channel_id) => {
            if !channel_ids.contains(&channel_id) {
                return Err(ApiFailure::not_found("unknown channel"));
            }
            if channel_id == grant.subscription_id {
                current_access.clone()
            } else {
                state
                    .store
                    .subscription_access(channel_id)
                    .await
                    .map_err(|error| {
                        ApiFailure::internal(format!("reading channel access: {error}"))
                    })?
            }
        }
        None => current_access.clone(),
    };
    match query.format.as_deref() {
        Some("wireguard") => {
            let config = wireguard_config(
                &state,
                &selected_access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )
            .await?;
            return Ok((
                [
                    (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"sheed.conf\"",
                    ),
                ],
                config,
            )
                .into_response());
        }
        Some("link") => {
            let links = subscription_links(
                &state,
                &selected_access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )
            .await?;
            let link = match query.scheme.as_deref() {
                Some("socks") => links.into_iter().find(|link| link.starts_with("socks5://")),
                Some("http") => links.into_iter().find(|link| link.starts_with("http://")),
                _ => links.into_iter().next(),
            };
            let Some(link) = link else {
                return Err(ApiFailure::not_found("no share link for this inbound"));
            };
            return Ok((
                [
                    (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                link,
            )
                .into_response());
        }
        Some("links" | "base64") => {
            let ids = match query.subscription {
                Some(channel_id) => vec![channel_id],
                None => channel_ids.clone(),
            };
            let mut links = Vec::new();
            for channel_id in ids {
                let access = if channel_id == grant.subscription_id {
                    current_access.clone()
                } else {
                    state
                        .store
                        .subscription_access(channel_id)
                        .await
                        .map_err(|error| {
                            ApiFailure::internal(format!("reading channel access: {error}"))
                        })?
                };
                links.extend(
                    subscription_links(
                        &state,
                        &access,
                        query.inbound.as_deref(),
                        query.node.as_deref(),
                    )
                    .await?,
                );
            }
            if links.is_empty() {
                return Err(ApiFailure::not_found("this grant has no shareable inbound"));
            }
            return Ok((
                [
                    (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                crate::links::encode_subscription(&links),
            )
                .into_response());
        }
        Some("openvpn") => {
            let profile = openvpn_profile(
                &state,
                &selected_access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )
            .await?;
            return Ok((
                [
                    (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"sheed.ovpn\"",
                    ),
                ],
                profile,
            )
                .into_response());
        }
        Some("auto") => {
            if let Ok(config) = wireguard_config(&state, &selected_access, None, None).await {
                return Ok((
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    config,
                )
                    .into_response());
            }
            if let Ok(profile) = openvpn_profile(&state, &selected_access, None, None).await {
                return Ok((
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    profile,
                )
                    .into_response());
            }
            return Err(ApiFailure::not_found(
                "this grant has no renderable inbound",
            ));
        }
        _ => {}
    }

    let now = now_secs();
    let mut channels = Vec::with_capacity(channel_ids.len());
    for channel_id in channel_ids {
        let access = if channel_id == grant.subscription_id {
            current_access.clone()
        } else {
            state
                .store
                .subscription_access(channel_id)
                .await
                .map_err(|error| ApiFailure::internal(format!("reading channel access: {error}")))?
        };
        let persisted = state
            .store
            .load_subscription(channel_id)
            .await
            .map_err(|error| {
                ApiFailure::internal(format!("reading channel subscription: {error}"))
            })?;
        let channel_name = state
            .store
            .subscription_name(channel_id)
            .await
            .map_err(|error| ApiFailure::internal(format!("reading channel name: {error}")))?;
        let inbounds = filter_access_inbounds(&all_inbounds, &access);
        let outbounds = filter_access_outbounds(&all_outbounds, &access);
        channels.push((
            channel_id,
            channel_name,
            access,
            persisted,
            inbounds,
            outbounds,
        ));
    }
    let canonical = channels
        .iter()
        .flat_map(|(_, _, access, _, _, _)| access.grants.iter())
        .filter(|grant| !grant.revoked)
        .min_by_key(|grant| (grant.created_at, grant.grant_id.clone()));
    let (canonical_grant_id, canonical_token) = canonical
        .map(|grant| (grant.grant_id.as_str(), grant.token.as_str()))
        .unwrap_or((grant_id.as_str(), token.as_str()));
    let canonical_url = format!("/sub/{canonical_grant_id}/{canonical_token}");
    let canonical_channel_id = canonical.map(|grant| grant.subscription_id);
    let name = canonical_channel_id
        .and_then(|id| {
            channels
                .iter()
                .find(|(channel_id, _, _, _, _, _)| *channel_id == id)
                .and_then(|(_, name, _, _, _, _)| name.clone())
        })
        .or_else(|| {
            channels
                .iter()
                .find(|(channel_id, _, _, _, _, _)| *channel_id == grant.subscription_id)
                .and_then(|(_, name, _, _, _, _)| name.clone())
        });
    let mut packages = Vec::new();
    for (channel_id, channel_name, access, persisted, inbounds, outbounds) in &channels {
        packages.extend(build_channel_packages(
            *channel_id,
            channel_name.clone(),
            access,
            persisted.as_ref(),
            &catalogs,
            inbounds,
            outbounds,
            &canonical_url,
            now,
        ));
    }
    Ok(Json(serde_json::json!({
        "subscription_id": grant.subscription_id,
        "user_id": user_id,
        "grant_id": grant.grant_id,
        "name": name,
        "subscription_url": canonical_url,
        "packages": packages,
    }))
    .into_response())
}

fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().to_ascii_lowercase().starts_with("text/html"))
        })
}

/// Render an OpenVPN client profile with the panel CA and the client
/// certificate embedded.
async fn openvpn_profile(
    state: &ApiState,
    access: &sheed_store::SubscriptionAccess,
    inbound_filter: Option<&str>,
    node_filter: Option<&str>,
) -> Result<String, ApiFailure> {
    let inbounds = state
        .store
        .list_inbounds()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading inbounds: {error}")))?;
    let nodes = state
        .store
        .list_nodes()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading nodes: {error}")))?;
    for inbound in inbounds.iter().filter(|inbound| {
        inbound.protocol == "openvpn" && inbound.enabled && access.inbound_ids.contains(&inbound.id)
    }) {
        if inbound_filter.is_some_and(|filter| filter != inbound.id.as_str()) {
            continue;
        }
        let settings = &inbound.settings;
        let Some(port) = settings.get("port").and_then(Value::as_u64) else {
            continue;
        };
        let Some(ca_pem) = settings
            .get("ca_pem")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
        else {
            continue;
        };
        let tls_crypt = settings
            .get("tls_crypt_key")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty());
        let mode = crate::openvpn::AuthMode::from_settings(settings);
        let (username, password, cert, key) = if mode == crate::openvpn::AuthMode::None {
            (None, None, None, None)
        } else {
            let Some(user) = inbound
                .users
                .iter()
                .find(|user| user.subscription_id == access.subscription_id && user.enabled)
            else {
                continue;
            };
            let username = user.credentials.get("username").and_then(Value::as_str);
            let password = if mode.needs_user_pass() {
                user.credentials.get("password").and_then(Value::as_str)
            } else {
                None
            };
            let cert = user
                .credentials
                .get("client_cert_pem")
                .and_then(Value::as_str);
            let key = user
                .credentials
                .get("client_key_pem")
                .and_then(Value::as_str);
            if mode.needs_user_pass() && (username.is_none() || password.is_none()) {
                continue;
            }
            if mode.needs_client_cert() && (cert.is_none() || key.is_none()) {
                continue;
            }
            (username, password, cert, key)
        };
        let Some((node_id, address)) = inbound.nodes.iter().find_map(|node_id| {
            if node_filter.is_some_and(|filter| filter != node_id.as_str()) {
                return None;
            }
            nodes
                .iter()
                .find(|node| node.id.to_string() == *node_id)
                .and_then(|node| {
                    node.address
                        .clone()
                        .filter(|address| !address.trim().is_empty())
                        .map(|address| (node.id, address))
                })
        }) else {
            continue;
        };
        let outbound = route_outbound(access, &inbound.id);
        let groups = state
            .store
            .listener_groups_for_node(node_id)
            .await
            .map_err(|error| ApiFailure::internal(format!("reading listener groups: {error}")))?;
        let port = groups
            .iter()
            .find(|group| {
                group.inbound_id == inbound.id && Some(group.outbound_id.as_str()) == outbound
            })
            .map(|group| u64::from(group.port))
            .unwrap_or(port);
        let proto = settings
            .get("proto")
            .and_then(Value::as_str)
            .unwrap_or("udp");
        // The client does not need to match the server's device name, and
        // `tun` is the portable choice across desktop and mobile clients.
        let dev = settings
            .get("client_dev")
            .and_then(Value::as_str)
            .unwrap_or("tun");
        let mut profile = String::new();
        profile.push_str(&format!("# sheed grant {}\n", access.subscription_id));
        if let Some(username) = username {
            profile.push_str(&format!("# username: {username}\n"));
        }
        if let Some(password) = password {
            profile.push_str(&format!("# password: {password}\n"));
        }
        profile.push_str("client\n");
        profile.push_str(&format!("dev {dev}\n"));
        profile.push_str(&format!("proto {proto}\n"));
        profile.push_str(&format!("remote {address} {port}\n"));
        profile.push_str("resolv-retry infinite\n");
        profile.push_str("nobind\n");
        profile.push_str("persist-key\n");
        profile.push_str("persist-tun\n");
        if proto.eq_ignore_ascii_case("udp") {
            profile.push_str("explicit-exit-notify\n");
        }
        profile.push_str("remote-cert-tls server\n");
        profile.push_str(&format!(
            "verify-x509-name \"{}\" name\n",
            inbound.name.replace('"', "")
        ));
        // Match the server so negotiation cannot fall back to a different
        // cipher or digest.
        if let Some(cipher) = settings.get("cipher").and_then(Value::as_str) {
            profile.push_str(&format!("data-ciphers {cipher}\n"));
        }
        if let Some(auth) = settings.get("auth").and_then(Value::as_str) {
            profile.push_str(&format!("auth {auth}\n"));
        }
        if mode.needs_user_pass() {
            profile.push_str("auth-user-pass\n");
        }
        if cert.is_none() || key.is_none() {
            // OpenVPN Connect otherwise asks for a client certificate even
            // when the server is configured with `verify-client-cert none`.
            profile.push_str("setenv CLIENT_CERT 0\n");
        }
        profile.push_str(&format!("<ca>\n{}\n</ca>\n", ca_pem.trim()));
        if let (Some(cert), Some(key)) = (cert, key) {
            profile.push_str(&format!("<cert>\n{}\n</cert>\n", cert.trim()));
            profile.push_str(&format!("<key>\n{}\n</key>\n", key.trim()));
        }
        if let Some(tls_crypt) = tls_crypt {
            profile.push_str(&format!(
                "<tls-crypt>\n{}\n</tls-crypt>\n",
                tls_crypt.trim()
            ));
        }
        return Ok(profile);
    }
    Err(ApiFailure::not_found(
        "this grant has no provisioned OpenVPN inbound",
    ))
}

/// Render one WireGuard/AmneziaWG profile for a grant, inbound, and node.
///
/// Each public node gets its own config: WireGuard identifies peers by public
/// key, and a node without an address is private (control/testing only) and is
/// never rendered to subscribers.
async fn wireguard_config(
    state: &ApiState,
    access: &sheed_store::SubscriptionAccess,
    inbound_filter: Option<&str>,
    node_filter: Option<&str>,
) -> Result<String, ApiFailure> {
    let inbounds = state
        .store
        .list_inbounds()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading inbounds: {error}")))?;
    let nodes = state
        .store
        .list_nodes()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading nodes: {error}")))?;
    for inbound in inbounds.iter().filter(|inbound| {
        matches!(inbound.protocol.as_str(), "wireguard" | "amneziawg")
            && inbound.enabled
            && access.inbound_ids.contains(&inbound.id)
    }) {
        if inbound_filter.is_some_and(|filter| filter != inbound.id.as_str()) {
            continue;
        }
        let interface = inbound.settings.get("interface");
        let Some(server_private) = interface
            .and_then(|interface| interface.get("private_key"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let Some(server_public) = crate::provision::wireguard_public_key(server_private) else {
            continue;
        };
        let Some(port) = interface
            .and_then(|interface| interface.get("listen_port"))
            .and_then(Value::as_u64)
        else {
            continue;
        };
        let Some(user) = inbound
            .users
            .iter()
            .find(|user| user.subscription_id == access.subscription_id)
        else {
            continue;
        };
        let Some(client_private) = user.credentials.get("private_key").and_then(Value::as_str)
        else {
            continue;
        };
        let Some(allowed) = user.credentials.get("allowed_ips").and_then(Value::as_str) else {
            continue;
        };
        let Some((node_id, address)) = inbound.nodes.iter().find_map(|node_id| {
            if node_filter.is_some_and(|filter| filter != node_id.as_str()) {
                return None;
            }
            nodes
                .iter()
                .find(|node| node.id.to_string() == *node_id)
                .and_then(|node| {
                    node.address
                        .clone()
                        .filter(|address| !address.trim().is_empty())
                        .map(|address| (node.id, address))
                })
        }) else {
            continue;
        };
        let outbound = route_outbound(access, &inbound.id);
        let groups = state
            .store
            .listener_groups_for_node(node_id)
            .await
            .map_err(|error| ApiFailure::internal(format!("reading listener groups: {error}")))?;
        let group = groups.iter().find(|group| {
            group.inbound_id == inbound.id && Some(group.outbound_id.as_str()) == outbound
        });
        let port = group.map(|group| u64::from(group.port)).unwrap_or(port);
        let client_address = match group
            .and_then(|group| (!group.address.trim().is_empty()).then_some(group.address.as_str()))
        {
            Some(group_address) => crate::links::remap_allowed_ips(
                allowed,
                interface
                    .and_then(|interface| interface.get("address"))
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                group_address,
            ),
            None => allowed.to_owned(),
        };
        let endpoint = format!("{address}:{port}");
        // AmneziaWG clients need the same obfuscation parameters as the server.
        let mut extra = String::new();
        if inbound.protocol == "amneziawg"
            && let Some(interface) = interface.and_then(Value::as_object)
        {
            for (key, label) in [
                ("jc", "Jc"),
                ("jmin", "Jmin"),
                ("jmax", "Jmax"),
                ("s1", "S1"),
                ("s2", "S2"),
                ("h1", "H1"),
                ("h2", "H2"),
                ("h3", "H3"),
                ("h4", "H4"),
            ] {
                if let Some(value) = interface.get(key) {
                    match value {
                        Value::Number(number) => extra.push_str(&format!("{label} = {number}\n")),
                        Value::String(text) => extra.push_str(&format!("{label} = {text}\n")),
                        _ => {}
                    }
                }
            }
        }
        // Mobile networks commonly need a smaller MTU than the 1420 default.
        let mtu = interface
            .and_then(|interface| interface.get("mtu"))
            .and_then(Value::as_u64)
            .unwrap_or(1280);
        return Ok(format!(
            "[Interface]\nPrivateKey = {client_private}\nAddress = {client_address}\nMTU = {mtu}\nDNS = 1.1.1.1\n{extra}\n[Peer]\nPublicKey = {server_public}\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
        ));
    }
    Err(ApiFailure::not_found(
        "no public WireGuard node serves this grant",
    ))
}

/// Collect share links for every granted inbound on every public node.
///
/// Only protocols with a share-link generator contribute. A node without an
/// advertised address is private (control/testing only) and is skipped.
async fn subscription_links(
    state: &ApiState,
    access: &sheed_store::SubscriptionAccess,
    inbound_filter: Option<&str>,
    node_filter: Option<&str>,
) -> Result<Vec<String>, ApiFailure> {
    let inbounds = state
        .store
        .list_inbounds()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading inbounds: {error}")))?;
    let nodes = state
        .store
        .list_nodes()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading nodes: {error}")))?;
    let mut links = Vec::new();
    for inbound in inbounds
        .iter()
        .filter(|inbound| inbound.enabled && access.inbound_ids.contains(&inbound.id))
    {
        if inbound_filter.is_some_and(|filter| filter != inbound.id.as_str()) {
            continue;
        }
        for node_id in &inbound.nodes {
            if node_filter.is_some_and(|filter| filter != node_id.as_str()) {
                continue;
            }
            let Some(node) = nodes.iter().find(|node| node.id.to_string() == *node_id) else {
                continue;
            };
            let Some(address) = node
                .address
                .clone()
                .filter(|address| !address.trim().is_empty())
            else {
                continue;
            };
            let remark = match node.display_name.as_deref().map(str::trim) {
                Some(name) if !name.is_empty() => format!("{} · {name}", inbound.name),
                _ => inbound.name.clone(),
            };
            let outbound = route_outbound(access, &inbound.id);
            let groups = state
                .store
                .listener_groups_for_node(node.id)
                .await
                .map_err(|error| {
                    ApiFailure::internal(format!("reading listener groups: {error}"))
                })?;
            let endpoint = groups
                .iter()
                .find(|group| {
                    group.inbound_id == inbound.id && Some(group.outbound_id.as_str()) == outbound
                })
                .map(|group| crate::links::GroupEndpoint {
                    port: group.port,
                    address: (!group.address.trim().is_empty()).then_some(group.address.as_str()),
                });
            if let Some(link) = crate::links::wireguard_link_with_group(
                inbound,
                access.subscription_id,
                &address,
                &remark,
                endpoint,
            ) {
                links.push(link);
            }
            if let Some(link) = crate::links::shadowsocks_link_with_group(
                inbound,
                access.subscription_id,
                &address,
                &remark,
                endpoint,
            ) {
                links.push(link);
            }
            if let Some(link) = crate::links::hysteria2_link_with_group(
                inbound,
                access.subscription_id,
                &address,
                &remark,
                endpoint,
            ) {
                links.push(link);
            }
            if let Some(link) = crate::links::socks_link_with_group(
                inbound,
                access.subscription_id,
                &address,
                &remark,
                endpoint,
            ) {
                links.push(link);
            }
            if let Some(link) = crate::links::http_link_with_group(
                inbound,
                access.subscription_id,
                &address,
                &remark,
                endpoint,
            ) {
                links.push(link);
            }
        }
    }
    Ok(links)
}

/// Effective outbound for a subscription on one inbound.
fn route_outbound<'a>(
    access: &'a sheed_store::SubscriptionAccess,
    inbound_id: &str,
) -> Option<&'a str> {
    access
        .routes
        .iter()
        .find(|route| route.inbound_id.as_deref() == Some(inbound_id))
        .or_else(|| {
            access
                .routes
                .iter()
                .find(|route| route.inbound_id.is_none())
        })
        .map(|route| route.outbound_id.as_str())
}

/// Constant-time comparison for the subscription token.
fn token_matches(expected: &str, presented: &str) -> bool {
    expected.len() == presented.len()
        && expected
            .bytes()
            .zip(presented.bytes())
            .fold(0u8, |acc, (left, right)| acc | (left ^ right))
            == 0
}

async fn live_metrics(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<Json<LiveSnapshot>, ApiFailure> {
    let _ = authenticate(&state, &headers, &meta).await?;
    Ok(Json(state.live.snapshot()))
}

#[derive(Debug, serde::Deserialize)]
struct LiveQuery {
    ticket: String,
}

async fn live_metrics_socket(
    State(state): State<ApiState>,
    Query(query): Query<LiveQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiFailure> {
    if !state.events.authorize(&query.ticket) {
        return Err(ApiFailure::unauthorized());
    }
    Ok(ws.on_upgrade(move |socket| live_metrics_loop(state, socket)))
}

async fn live_metrics_loop(state: ApiState, mut socket: WebSocket) {
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let snapshot = state.live.snapshot();
                let Ok(text) = serde_json::to_string(&snapshot) else {
                    break;
                };
                if socket.send(WsMessage::Text(text.into())).await.is_err() {
                    break;
                }
            }
            message = socket.recv() => match message {
                Some(Ok(WsMessage::Close(_))) | None => break,
                Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
        }
    }
}

#[derive(Debug, serde::Deserialize)]
struct EventQuery {
    ticket: String,
    #[serde(default)]
    since: u64,
}

async fn events_socket(
    State(state): State<ApiState>,
    Query(query): Query<EventQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiFailure> {
    if !state.events.authorize(&query.ticket) {
        return Err(ApiFailure::unauthorized());
    }
    let cursor = query.since;
    Ok(ws.on_upgrade(move |socket| events_loop(state, socket, cursor)))
}

async fn events_loop(state: ApiState, mut socket: WebSocket, cursor: u64) {
    let mut receiver = state.events.subscribe();
    for event in state.events.after(cursor) {
        if send_event(&mut socket, &event).await.is_err() {
            return;
        }
    }
    loop {
        tokio::select! {
            incoming = receiver.recv() => match incoming {
                Ok(event) => {
                    if send_event(&mut socket, &event).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    let resync = ApiEvent {
                        id: state.events.cursor(),
                        kind: "resync".into(),
                        action: None,
                        at: now_secs(),
                    };
                    if send_event(&mut socket, &resync).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            },
            message = socket.recv() => match message {
                Some(Ok(WsMessage::Close(_))) | None => break,
                Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
        }
    }
}

async fn send_event(socket: &mut WebSocket, event: &ApiEvent) -> Result<(), ()> {
    let text = serde_json::to_string(event).map_err(|_| ())?;
    socket
        .send(WsMessage::Text(text.into()))
        .await
        .map_err(|_| ())
}

#[derive(Debug, serde::Serialize)]
struct EventBatch {
    events: Vec<ApiEvent>,
    cursor: u64,
}

async fn events_poll(
    State(state): State<ApiState>,
    Query(query): Query<EventQuery>,
) -> Result<Json<EventBatch>, ApiFailure> {
    if !state.events.authorize(&query.ticket) {
        return Err(ApiFailure::unauthorized());
    }
    let events = state
        .events
        .wait_after(query.since, Duration::from_secs(25))
        .await;
    let cursor = events.last().map(|event| event.id).unwrap_or(query.since);
    Ok(Json(EventBatch { events, cursor }))
}

#[derive(Debug)]
pub struct ApiFailure {
    status: StatusCode,
    code: String,
    message: String,
}

impl ApiFailure {
    fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
        }
    }

    fn stored(status: u16, code: String, message: String) -> Self {
        Self {
            status: StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            code,
            message,
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", message)
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }

    fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing or invalid bearer token",
        )
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", message)
    }
}

impl From<ActionError> for ApiFailure {
    fn from(error: ActionError) -> Self {
        let status =
            StatusCode::from_u16(error.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Self::new(status, error.code, error.message)
    }
}

impl IntoResponse for ApiFailure {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ApiErrorBody::new(self.code, self.message)),
        )
            .into_response()
    }
}

fn store_failure(error: StoreError) -> ApiFailure {
    eprintln!("sheed-api storage error: {error}");
    ApiFailure::internal("internal storage error")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::redacted_value;
    use serde_json::json;

    #[test]
    fn data_plane_secrets_are_redacted_recursively() {
        let value = json!({
            "name": "wg-main",
            "settings": {
                "interface": { "private_key": "key-material", "address": "10.66.0.1/24" }
            },
            "users": [{
                "subscription_id": 1,
                "credentials": { "public_key": "peer", "preshared_key": "psk" }
            }],
            "token_hint": "keep-out",
        });
        let redacted = redacted_value(&value);
        assert_eq!(redacted["name"], "wg-main");
        assert_eq!(
            redacted["settings"]["interface"]["private_key"],
            "[redacted]"
        );
        assert_eq!(redacted["settings"]["interface"]["address"], "10.66.0.1/24");
        assert_eq!(redacted["users"][0]["credentials"], "[redacted]");
        assert_eq!(redacted["token_hint"], "[redacted]");
    }
}
