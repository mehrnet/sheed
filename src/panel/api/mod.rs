//! Action-manifest HTTP API and the static web shell.
//!
//! The API is stateless with respect to the billing ledger: it talks to
//! Postgres directly. The control actor observes the same `NOTIFY` events, so
//! API mutations reach connected nodes without an RPC hop.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::api::{ActionSpec, ApiErrorBody, FieldKind, Manifest, Principal};
use crate::panel::subscription_links::{openvpn_profile, subscription_links};
use crate::store::{IdempotencyState, JournalAppend, PanelPrincipal, PgStore, StoreError};
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{
        ConnectInfo, DefaultBodyLimit, OriginalUri, Path, Query, Request, State, WebSocketUpgrade,
        ws::{Message as WsMessage, WebSocket},
    },
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

use crate::muv::MasterKey;
use crate::panel::ServerError;
use crate::panel::actions::{self, ActionError};
use crate::panel::events::{ApiEvent, EventHub};
use crate::panel::live::{LiveMetrics, LiveSnapshot};
use crate::panel::metrics::Metrics;
use crate::panel::ratelimit::LoginLimiter;
use crate::panel::server::{LifecycleState, ServerHandle};
use crate::url_util::PublicUrl;

mod assets;
mod audit;
mod events;
mod login;
mod marzban;
mod pasarguard;
mod subscription;
mod vouchers;

use assets::*;
use events::{
    can_view_live_metrics, events_poll, events_socket, live_metrics, live_metrics_socket,
};
use subscription::subscription_token;
use vouchers::public_redeem;

use audit::{journal_action, journal_authorization_change, journal_denied, journal_security};
use marzban::{
    activate_next_plan as mz_active_next, admin_token as mz_admin_token, core_stats as mz_core,
    create_user as mz_create_user, delete_expired_users as mz_delete_expired,
    delete_user as mz_delete_user, get_current_admin as mz_current_admin,
    get_expired_users as mz_expired, get_user as mz_get_user, get_user_usage as mz_user_usage,
    get_users as mz_get_users, get_users_usage as mz_users_usage, inbounds as mz_inbounds,
    modify_user as mz_modify_user, reset_all_users_usage as mz_reset_all,
    reset_user_usage as mz_reset_usage, revoke_user_subscription as mz_revoke_sub,
    set_user_owner as mz_set_owner, system_stats as mz_system,
};
use pasarguard::{
    activate_next_plan as pg_active_next, admin_token as pg_admin_token,
    bulk_delete as pg_bulk_delete, bulk_disable as pg_bulk_disable, bulk_enable as pg_bulk_enable,
    bulk_reset as pg_bulk_reset, bulk_revoke_subs as pg_bulk_revoke,
    bulk_set_owner as pg_bulk_set_owner, create_user as pg_create_user,
    delete_expired_users as pg_delete_expired, delete_user as pg_delete_user,
    get_current_admin as pg_current_admin, get_expired_users as pg_expired,
    get_role as pg_get_role, get_user as pg_get_user, get_user_hwids as pg_user_hwids,
    get_user_sub_update as pg_user_sub_update, get_user_subscription as pg_user_subscription,
    get_user_usage as pg_user_usage, get_users as pg_get_users,
    get_users_simple as pg_get_users_simple, get_users_usage as pg_users_usage, group as pg_group,
    groups as pg_groups, groups_simple as pg_groups_simple, inbound_details as pg_inbound_details,
    inbounds as pg_inbounds, list_admins as pg_list_admins,
    list_admins_simple as pg_list_admins_simple, list_roles as pg_list_roles,
    list_roles_simple as pg_list_roles_simple, modify_user as pg_modify_user,
    openapi as pg_openapi, reset_all_users_usage as pg_reset_all,
    reset_user_hwids as pg_reset_user_hwids, reset_user_usage as pg_reset_usage,
    revoke_user_subscription as pg_revoke_sub, set_user_disabled as pg_set_user_disabled,
    set_user_owner as pg_set_owner, system_resources as pg_system_resources,
    system_stats as pg_system, system_users as pg_system_users,
};

pub(super) const CUSTOM_PAGE_CSP: &str = crate::subscription_render::PAGE_CSP;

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
    /// Validated panel base URL. Its path is the panel base path.
    pub public_url: PublicUrl,
    /// Subscription base path relative to the panel origin (no slashes around it).
    pub subscription_base_path: String,
    /// Instance certificate directory, used for panel-owned CAs.
    pub certs_dir: std::path::PathBuf,
    /// Writable directory for staged panel/nodes update artifacts.
    pub updates_dir: std::path::PathBuf,
    /// Per-process login and password-spray limiter.
    pub login_limiter: Arc<Mutex<LoginLimiter>>,
    /// Per-process limiter for voucher redemption/preview attempts.
    pub voucher_limiter: Arc<Mutex<LoginLimiter>>,
    /// Bounds concurrent action execution so one client cannot exhaust the
    /// panel's database/CPU budget.
    pub action_slots: Arc<Semaphore>,
    /// Per-process public subscription request limiter.
    pub public_subscription_limiter: Arc<Mutex<LoginLimiter>>,
    /// Bounds concurrent public subscription renders.
    pub subscription_render_slots: Arc<Semaphore>,
    /// Wall-clock budget for one subscription render on the blocking pool.
    pub subscription_render_timeout: Duration,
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
            public_url: PublicUrl::parse("http://127.0.0.1:54330")
                .expect("default public URL is valid"),
            subscription_base_path: crate::subscription_token::DEFAULT_BASE_PATH
                .trim_matches('/')
                .to_owned(),
            certs_dir: std::path::PathBuf::from("certs"),
            updates_dir: std::path::PathBuf::from("updates"),
            login_limiter: Arc::new(Mutex::new(LoginLimiter::from_env())),
            voucher_limiter: Arc::new(Mutex::new(LoginLimiter::from_env_named(
                "SHEED_VOUCHER_WINDOW_SECS",
                "SHEED_VOUCHER_MAX_ATTEMPTS",
                "SHEED_VOUCHER_BLOCK_SECS",
                300,
                20,
                300,
            ))),
            action_slots: Arc::new(Semaphore::new(
                std::env::var("SHEED_ACTION_CONCURRENCY")
                    .ok()
                    .and_then(|value| value.parse::<usize>().ok())
                    .filter(|value| *value > 0)
                    .unwrap_or(64),
            )),
            public_subscription_limiter: Arc::new(Mutex::new(LoginLimiter::from_env_named(
                "SHEED_PUBLIC_SUBSCRIPTION_WINDOW_SECS",
                "SHEED_PUBLIC_SUBSCRIPTION_MAX_ATTEMPTS",
                "SHEED_PUBLIC_SUBSCRIPTION_BLOCK_SECS",
                60,
                600,
                60,
            ))),
            subscription_render_slots: Arc::new(Semaphore::new(
                std::env::var("SHEED_SUBSCRIPTION_RENDER_CONCURRENCY")
                    .ok()
                    .and_then(|value| value.parse::<usize>().ok())
                    .filter(|value| *value > 0)
                    .unwrap_or(32),
            )),
            subscription_render_timeout: Duration::from_millis(
                std::env::var("SHEED_SUBSCRIPTION_RENDER_TIMEOUT_MS")
                    .ok()
                    .and_then(|value| value.parse::<u64>().ok())
                    .filter(|value| *value > 0)
                    .unwrap_or(5_000),
            ),
        }
    }

    pub fn with_certs_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.certs_dir = dir;
        self
    }

    pub fn with_updates_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.updates_dir = dir;
        self
    }

    pub fn with_login_limiter(mut self, limiter: LoginLimiter) -> Self {
        self.login_limiter = Arc::new(Mutex::new(limiter));
        self
    }

    pub fn with_voucher_limiter(mut self, limiter: LoginLimiter) -> Self {
        self.voucher_limiter = Arc::new(Mutex::new(limiter));
        self
    }

    pub fn with_public_subscription_limiter(mut self, limiter: LoginLimiter) -> Self {
        self.public_subscription_limiter = Arc::new(Mutex::new(limiter));
        self
    }

    pub fn with_public_url(mut self, url: Option<PublicUrl>) -> Self {
        if let Some(url) = url {
            self.public_url = url;
        }
        self
    }

    pub fn with_subscription_base_path(mut self, value: &str) -> Result<Self, &'static str> {
        self.subscription_base_path = crate::subscription_token::normalize_base_path(value)?;
        Ok(self)
    }

    /// Public path for one subscription token under the configured base path.
    pub fn subscription_path(&self, token: &str) -> String {
        crate::subscription_token::path_at(&self.subscription_base_path, token)
    }

    /// Absolute base URL for subscription links (`https://host/<base>`).
    pub fn subscription_base_url(&self) -> String {
        crate::subscription_token::base_url(&self.public_url.origin(), &self.subscription_base_path)
    }

    /// Absolute public subscription URL for one token, independent of the panel path.
    pub fn subscription_url(&self, token: &str) -> String {
        crate::subscription_token::url_from_base(&self.subscription_base_url(), token)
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

async fn request_context(
    State(state): State<ApiState>,
    mut request: Request,
    next: Next,
) -> Response {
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
    let path = audit_request_path(request.uri().path(), &state.subscription_base_path);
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

fn audit_request_path(path: &str, subscription_base_path: &str) -> String {
    let mut bases = vec!["sub"];
    if subscription_base_path != "sub" {
        bases.push(subscription_base_path);
    }
    for base in bases {
        let prefix = format!("/{base}/");
        if path.starts_with(&prefix) {
            return format!("/{base}/[redacted]");
        }
    }
    path.to_owned()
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
            "cli" | "sheed" | "sheed-panel" | "sheedctl" => "cli".into(),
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

#[rustfmt::skip]
pub fn router(state: ApiState) -> Router {
    let custom_subscription_route = (state.subscription_base_path != "sub")
        .then(|| format!("/{}/{{*token}}", state.subscription_base_path));
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/", get(index))
        .route("/docs", get(api_docs))
        .route("/api/v1/docs", get(api_docs_json))
        .route("/app.js", get(app_js))
        .route("/style.css", get(style_css))
        .route("/favicon.svg", get(favicon))
        .route("/fonts/{name}", get(font))
        .route("/api/v1/setup", get(setup_status))
        .route("/api/v1/auth/login", post(login::login))
        .route("/api/v1/me", get(me))
        .route("/api/v1/manifest", get(manifest))
        .route("/api/v1/actions/{id}", post(run_action))
        .route("/api/v1/actions/{id}/preview", post(preview_action))
        .route("/api/v1/vouchers/redeem", post(public_redeem))
        .route("/pg/api/admin/token", post(pg_admin_token))
        .route("/pg/api/admin", get(pg_current_admin))
        .route("/pg/api/admins", get(pg_list_admins))
        .route("/pg/api/admins/simple", get(pg_list_admins_simple))
        .route("/pg/api/admin-roles", get(pg_list_roles))
        .route("/pg/api/admin-roles/simple", get(pg_list_roles_simple))
        .route("/pg/api/admin-role/{role_id}", get(pg_get_role))
        .route("/pg/api/system", get(pg_system))
        .route("/pg/api/system/users", get(pg_system_users))
        .route("/pg/api/system/resources", get(pg_system_resources))
        .route("/pg/api/inbounds", get(pg_inbounds))
        .route("/pg/api/inbounds/details", get(pg_inbound_details))
        .route("/pg/api/groups", get(pg_groups))
        .route("/pg/api/groups/simple", get(pg_groups_simple))
        .route("/pg/api/group/{group_id}", get(pg_group))
        .route("/pg/api/user", post(pg_create_user))
        .route("/pg/api/user/{username}", get(pg_get_user))
        .route("/pg/api/user/{username}", put(pg_modify_user))
        .route("/pg/api/user/{username}", delete(pg_delete_user))
        .route("/pg/api/user/by-username/{username}", get(pg_get_user))
        .route("/pg/api/user/by-username/{username}", put(pg_modify_user))
        .route("/pg/api/user/by-username/{username}", delete(pg_delete_user))
        .route("/pg/api/user/by-id/{user_id}", get(pg_get_user))
        .route("/pg/api/user/by-id/{user_id}", put(pg_modify_user))
        .route("/pg/api/user/by-id/{user_id}", delete(pg_delete_user))
        .route("/pg/api/user/{username}/disabled", put(pg_set_user_disabled))
        .route("/pg/api/user/by-username/{username}/disabled", put(pg_set_user_disabled))
        .route("/pg/api/user/by-id/{user_id}/disabled", put(pg_set_user_disabled))
        .route("/pg/api/user/{username}/reset", post(pg_reset_usage))
        .route("/pg/api/user/by-username/{username}/reset", post(pg_reset_usage))
        .route("/pg/api/user/by-id/{user_id}/reset", post(pg_reset_usage))
        .route("/pg/api/user/{username}/revoke_sub", post(pg_revoke_sub))
        .route("/pg/api/user/by-username/{username}/revoke_sub", post(pg_revoke_sub))
        .route("/pg/api/user/by-id/{user_id}/revoke_sub", post(pg_revoke_sub))
        .route("/pg/api/user/{username}/active_next", post(pg_active_next))
        .route("/pg/api/user/by-username/{username}/active_next", post(pg_active_next))
        .route("/pg/api/user/by-id/{user_id}/active_next", post(pg_active_next))
        .route("/pg/api/user/{username}/set_owner", put(pg_set_owner))
        .route("/pg/api/user/by-username/{username}/set_owner", put(pg_set_owner))
        .route("/pg/api/user/by-id/{user_id}/set_owner", put(pg_set_owner))
        .route("/pg/api/user/{username}/usage", get(pg_user_usage))
        .route("/pg/api/user/by-username/{username}/usage", get(pg_user_usage))
        .route("/pg/api/user/by-id/{user_id}/usage", get(pg_user_usage))
        .route("/pg/api/user/{username}/sub_update", get(pg_user_sub_update))
        .route("/pg/api/user/by-username/{username}/sub_update", get(pg_user_sub_update))
        .route("/pg/api/user/by-id/{user_id}/sub_update", get(pg_user_sub_update))
        .route("/pg/api/user/{user_id}/subscription/{client_type}", get(pg_user_subscription))
        .route("/pg/api/user/{user_id}/hwids", get(pg_user_hwids))
        .route("/pg/api/user/{user_id}/hwids/reset", post(pg_reset_user_hwids))
        .route("/pg/api/users", get(pg_get_users))
        .route("/pg/api/users/simple", get(pg_get_users_simple))
        .route("/pg/api/users/reset", post(pg_reset_all))
        .route("/pg/api/users/usage", get(pg_users_usage))
        .route("/pg/api/users/expired", get(pg_expired))
        .route("/pg/api/users/expired", delete(pg_delete_expired))
        .route("/pg/api/users/bulk/delete", post(pg_bulk_delete))
        .route("/pg/api/users/bulk/reset", post(pg_bulk_reset))
        .route("/pg/api/users/bulk/disable", post(pg_bulk_disable))
        .route("/pg/api/users/bulk/enable", post(pg_bulk_enable))
        .route("/pg/api/users/bulk/revoke_sub", post(pg_bulk_revoke))
        .route("/pg/api/users/bulk/set_owner", put(pg_bulk_set_owner))
        .route("/pg/openapi.json", get(pg_openapi))
        .route("/mb/api/admin/token", post(mz_admin_token))
        .route("/mb/api/admin", get(mz_current_admin))
        .route("/mb/api/system", get(mz_system))
        .route("/mb/api/inbounds", get(mz_inbounds))
        .route("/mb/api/core", get(mz_core))
        .route("/mb/api/user", post(mz_create_user))
        .route("/mb/api/user/{username}", get(mz_get_user))
        .route("/mb/api/user/{username}", put(mz_modify_user))
        .route("/mb/api/user/{username}", delete(mz_delete_user))
        .route("/mb/api/user/{username}/reset", post(mz_reset_usage))
        .route("/mb/api/user/{username}/revoke_sub", post(mz_revoke_sub))
        .route("/mb/api/user/{username}/usage", get(mz_user_usage))
        .route("/mb/api/user/{username}/active-next", post(mz_active_next))
        .route("/mb/api/user/{username}/set-owner", put(mz_set_owner))
        .route("/mb/api/users", get(mz_get_users))
        .route("/mb/api/users/reset", post(mz_reset_all))
        .route("/mb/api/users/usage", get(mz_users_usage))
        .route("/mb/api/users/expired", get(mz_expired))
        .route("/mb/api/users/expired", delete(mz_delete_expired))
        .route("/api/v1/events/ticket", post(event_ticket))
        .route("/api/v1/events", get(events_socket))
        .route("/api/v1/events/poll", get(events_poll))
        .route("/api/v1/live/metrics", get(live_metrics))
        .route("/sub/{*token}", get(subscription_token))
        .route("/api/v1/live/metrics/ws", get(live_metrics_socket))
        ;
    if let Some(path) = custom_subscription_route {
        router = router.route(&path, get(subscription_token));
    }
    router
        .fallback(spa_fallback)
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(middleware::from_fn(security_headers))
        .layer(middleware::from_fn_with_state(state.clone(), request_context))
        .with_state(state)
}

fn forwarded_https(headers: &HeaderMap, trusted: bool) -> bool {
    trusted
        && headers
            .get("x-forwarded-proto")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.eq_ignore_ascii_case("https"))
}

async fn security_headers(request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    let https = forwarded_https(request.headers(), trust_proxy_headers());
    let mut response = next.run(request).await;
    let sensitive_api = path.starts_with("/api/v1/auth/")
        || path.starts_with("/api/v1/vouchers/")
        || path == "/api/v1/events/ticket"
        || path.starts_with("/api/v1/actions/")
        || path == "/pg/openapi.json"
        || path.starts_with("/pg/api/")
        || path.starts_with("/mb/api/");
    if sensitive_api || response.status().is_client_error() || response.status().is_server_error() {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        let csp = if path == "/docs" {
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        } else {
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        };
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(csp),
        );
    }
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if https {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    response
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
        "version": crate::update::VERSION,
        "pid": std::process::id(),
    }));
    let _ = state.store.append_journal(entry).await;
    crate::panel::backup::spawn(state.store.clone());
    crate::panel::alerts::spawn(
        state.store.clone(),
        state.events.clone(),
        state.live.clone(),
        state.certs_dir.clone(),
    );
    crate::panel::rollups::spawn(state.store.clone());
    crate::panel::sinks::spawn(state.store.clone());
    crate::panel::checkpoints::spawn(state.store.clone());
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
    let body = crate::panel::metrics::render(&state, now_secs()).await;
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

async fn api_docs() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        Html(crate::panel::docs::render_html()),
    )
        .into_response()
}

async fn api_docs_json() -> Json<Value> {
    Json(crate::panel::docs::render_json())
}

#[derive(Debug, Serialize)]
struct SetupStatus {
    needs_setup: bool,
}

#[derive(Debug, Deserialize)]
struct Credentials {
    username: String,
    password: String,
    totp_code: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct AuthResponse {
    pub(super) token: String,
    principal: Principal,
}

async fn setup_status(State(state): State<ApiState>) -> Result<Json<SetupStatus>, ApiFailure> {
    let needs_setup = !state.store.owner_exists().await.map_err(store_failure)?;
    Ok(Json(SetupStatus { needs_setup }))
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

async fn authorized_action(
    state: &ApiState,
    principal: &Principal,
    meta: &RequestMeta,
    action_id: &str,
) -> Result<ActionSpec, ApiFailure> {
    let Some(spec) = actions::find(action_id) else {
        journal_security(
            state,
            Some(&principal.username),
            "Unknown action",
            "denied",
            Some("not_found"),
            Some("bearer"),
            meta,
            json!({ "action": action_id }),
        )
        .await;
        return Err(ApiFailure::not_found(format!(
            "unknown action `{action_id}`"
        )));
    };
    if !crate::panel::policy::can(&spec, principal) {
        journal_security(
            state,
            Some(&principal.username),
            "Permission denied",
            "denied",
            Some("forbidden"),
            Some("bearer"),
            meta,
            json!({ "action": action_id, "role": principal.role }),
        )
        .await;
        return Err(ApiFailure::forbidden(
            "your role cannot execute this action",
        ));
    }
    Ok(spec)
}

fn parse_action_body(body: &Bytes) -> Result<Value, ApiFailure> {
    if body.is_empty() {
        return Ok(Value::Object(serde_json::Map::new()));
    }
    serde_json::from_slice(body).map_err(|error| {
        ApiFailure::bad_request(format!("request body is not valid JSON: {error}"))
    })
}

fn action_idempotency_key(spec: &ActionSpec, headers: &HeaderMap) -> Option<String> {
    if spec.safe {
        return None;
    }
    headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .map(str::to_owned)
}

async fn begin_idempotent_action(
    state: &ApiState,
    principal: &Principal,
    meta: &RequestMeta,
    action_id: &str,
    key: Option<&str>,
    allow_stale_takeover: bool,
) -> Result<Option<Json<Value>>, ApiFailure> {
    let Some(key) = key else {
        return Ok(None);
    };
    let state = if allow_stale_takeover {
        state
            .store
            .begin_idempotent(
                key,
                action_id,
                Some(&principal.username),
                meta.request_id(),
                now_secs(),
            )
            .await
    } else {
        state
            .store
            .begin_idempotent_no_takeover(
                key,
                action_id,
                Some(&principal.username),
                meta.request_id(),
                now_secs(),
            )
            .await
    };
    match state {
        Ok(IdempotencyState::Started) => Ok(None),
        Ok(IdempotencyState::InProgress) => Err(ApiFailure::conflict(
            "an identical request is already in progress",
        )),
        Ok(IdempotencyState::Conflict { action_id }) => Err(ApiFailure::conflict(format!(
            "idempotency key was used for action `{action_id}`"
        ))),
        Ok(IdempotencyState::Completed {
            response_status,
            response_body,
            error_code,
            error_message,
            ..
        }) => {
            if let Some(body) = response_body {
                return Ok(Some(Json(body)));
            }
            Err(ApiFailure::stored(
                u16::try_from(response_status).unwrap_or(500),
                error_code.unwrap_or_else(|| "idempotent_replay".into()),
                error_message.unwrap_or_else(|| "replayed failure".into()),
            ))
        }
        Err(error) => {
            tracing::error!(%error, "idempotency lookup failed");
            Err(ApiFailure::internal("idempotency service unavailable"))
        }
    }
}

struct ActionRun<'a> {
    state: &'a ApiState,
    principal: &'a Principal,
    meta: &'a RequestMeta,
    spec: &'a ActionSpec,
    action_id: &'a str,
    normalized: &'a serde_json::Map<String, Value>,
    idempotency_key: Option<&'a str>,
    started: Instant,
}

impl ActionRun<'_> {
    async fn complete_success(&self, value: &Value) -> Result<(), ApiFailure> {
        if self.action_id == "vouchers.redeem" {
            record_voucher_success(self.state, self.principal, self.meta).await;
        }
        let elapsed = elapsed_ms(self.started);
        Metrics::inc(&self.state.metrics.actions_completed);
        self.state.metrics.observe_action(self.action_id, elapsed);
        crate::panel::otlp::export_action(
            &self.meta.request_id,
            self.action_id,
            &self.principal.username,
            &self.meta.client_type,
            "success",
            elapsed,
            None,
        );
        tracing::info!(
            request_id = %self.meta.request_id,
            action = self.action_id,
            duration_ms = elapsed,
            "action completed"
        );
        if self.spec.safe && self.spec.audit_read {
            journal_action(
                self.state,
                self.principal,
                self.meta,
                self.action_id,
                "info",
                "Action read",
                Some("success"),
                None,
                Some(elapsed),
                json!({"result": redacted_value(value)}),
                false,
            )
            .await;
        }
        if !self.spec.safe {
            journal_action(
                self.state,
                self.principal,
                self.meta,
                self.action_id,
                "info",
                "Action completed",
                Some("success"),
                None,
                Some(elapsed),
                json!({"result": redacted_value(value)}),
                true,
            )
            .await;
            journal_authorization_change(
                self.state,
                self.principal,
                self.meta,
                self.action_id,
                self.normalized,
                value,
            )
            .await;
            self.state.events.publish("action", Some(self.action_id));
        }
        if let Some(key) = self.idempotency_key
            && let Err(error) = complete_action_idempotency(
                &self.state.store,
                key,
                "completed",
                200,
                Some(value),
                None,
                None,
            )
            .await
        {
            tracing::error!(%error, "action idempotency completion failed");
            return Err(ApiFailure::internal(
                "idempotency record could not be completed",
            ));
        }
        Ok(())
    }

    async fn complete_failure(&self, error: ActionError) -> ApiFailure {
        let elapsed = elapsed_ms(self.started);
        Metrics::inc(&self.state.metrics.actions_failed);
        self.state.metrics.observe_action(self.action_id, elapsed);
        crate::panel::otlp::export_action(
            &self.meta.request_id,
            self.action_id,
            &self.principal.username,
            &self.meta.client_type,
            "failure",
            elapsed,
            Some(error.code),
        );
        tracing::warn!(
            request_id = %self.meta.request_id,
            action = self.action_id,
            code = %error.code,
            "action failed"
        );
        if error.denied {
            journal_denied(
                self.state,
                self.principal,
                self.meta,
                self.action_id,
                &error,
            )
            .await;
        }
        if self.spec.safe && self.spec.audit_read {
            journal_action(
                self.state,
                self.principal,
                self.meta,
                self.action_id,
                "warn",
                "Action read",
                Some("failure"),
                Some(error.code),
                Some(elapsed),
                json!({"code": error.code, "message": error.message}),
                false,
            )
            .await;
        }
        if !self.spec.safe {
            journal_action(
                self.state,
                self.principal,
                self.meta,
                self.action_id,
                "error",
                "Action failed",
                Some("failure"),
                Some(error.code),
                Some(elapsed),
                json!({"code": error.code, "message": error.message}),
                true,
            )
            .await;
        }
        if let Some(key) = self.idempotency_key {
            let code = error.code.to_owned();
            let message = error.message.clone();
            if let Err(store_error) = complete_action_idempotency(
                &self.state.store,
                key,
                "failed",
                i32::from(error.status),
                None,
                Some(&code),
                Some(&message),
            )
            .await
            {
                tracing::error!(%store_error, "action idempotency failure record could not be saved");
                return ApiFailure::internal("idempotency record could not be completed");
            }
        }
        ApiFailure::from(error)
    }
}

async fn run_action(
    State(state): State<ApiState>,
    Path(action_id): Path<String>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiFailure> {
    let principal = authenticate(&state, &headers, &meta).await?;
    let _permit = state
        .action_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiFailure::too_many_requests("too many concurrent actions"))?;
    let spec = authorized_action(&state, &principal, &meta, &action_id).await?;
    let input = parse_action_body(&body)?;
    let normalized = spec
        .validate_input(&input)
        .map_err(ApiFailure::bad_request)?;
    if action_id == "vouchers.redeem"
        && let Some(wait_secs) =
            reserve_voucher_attempt(&state, &principal, &meta, now_secs()).await
    {
        journal_security(
            &state,
            Some(&principal.username),
            "Voucher redemption rate limited",
            "denied",
            Some("rate_limited"),
            Some("bearer"),
            &meta,
            json!({ "action": action_id, "retry_after_secs": wait_secs }),
        )
        .await;
        return Err(ApiFailure::too_many_requests(format!(
            "too many voucher attempts; retry in {wait_secs}s"
        )));
    }
    let idempotency_key = action_idempotency_key(&spec, &headers);
    if let Some(replay) = begin_idempotent_action(
        &state,
        &principal,
        &meta,
        &action_id,
        idempotency_key.as_deref(),
        spec.safe || action_id == "vouchers.redeem",
    )
    .await?
    {
        return Ok(replay);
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
    let context = crate::store::RequestContext {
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
    let run = ActionRun {
        state: &state,
        principal: &principal,
        meta: &meta,
        spec: &spec,
        action_id: &action_id,
        normalized: &normalized,
        idempotency_key: idempotency_key.as_deref(),
        started,
    };
    match crate::store::with_request_context(
        context,
        actions::execute(
            &state,
            &principal,
            &spec,
            &normalized,
            meta.request_id(),
            idempotency_key.as_deref(),
            now,
        ),
    )
    .await
    {
        Ok(value) => {
            run.complete_success(&value).await?;
            Ok(Json(value))
        }
        Err(error) => Err(run.complete_failure(error).await),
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
    let _permit = state
        .action_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiFailure::too_many_requests("too many concurrent actions"))?;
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
    if action_id == "vouchers.redeem"
        && let Some(wait_secs) =
            reserve_voucher_attempt(&state, &principal, &meta, now_secs()).await
    {
        journal_security(
            &state,
            Some(&principal.username),
            "Voucher preview rate limited",
            "denied",
            Some("rate_limited"),
            Some("bearer"),
            &meta,
            json!({ "action": action_id, "retry_after_secs": wait_secs }),
        )
        .await;
        return Err(ApiFailure::too_many_requests(format!(
            "too many voucher attempts; retry in {wait_secs}s"
        )));
    }
    if let Err(error) =
        crate::panel::policy::authorize(&state, &principal, &spec, &normalized).await
    {
        if error.denied {
            journal_denied(&state, &principal, &meta, &action_id, &error).await;
        }
        return Err(ApiFailure::from(error));
    }
    let started = Instant::now();
    Metrics::inc(&state.metrics.previews);
    let context = crate::store::RequestContext {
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
    let value = match actions::preview(&state, &action_id, &normalized, now_secs()).await {
        Ok(value) => {
            if action_id == "vouchers.redeem" {
                record_voucher_success(&state, &principal, &meta).await;
            }
            value
        }
        Err(error) => return Err(ApiFailure::from(error)),
    };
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

fn voucher_limit_keys(principal: &Principal, meta: &RequestMeta) -> Vec<String> {
    let mut keys = vec![format!("voucher-admin:{}", principal.user_id)];
    if let Some(ip) = &meta.actor_ip {
        keys.push(format!("voucher-ip:{ip}"));
    }
    keys
}

async fn reserve_voucher_attempt(
    state: &ApiState,
    principal: &Principal,
    meta: &RequestMeta,
    now: u64,
) -> Option<u64> {
    let keys = voucher_limit_keys(principal, meta);
    reserve_voucher_keys(state, &keys, now).await
}

pub(super) async fn reserve_voucher_keys(
    state: &ApiState,
    keys: &[String],
    now: u64,
) -> Option<u64> {
    let (policy, local_wait) = {
        let mut limiter = crate::sync::lock_or_recover(&state.voucher_limiter);
        let policy = limiter.policy();
        let wait = limiter.try_acquire(keys);
        (policy, wait)
    };
    if let Some(wait) = local_wait {
        return Some(wait.as_secs().max(1));
    }
    match state
        .store
        .reserve_voucher_attempt(keys, policy.0.as_secs(), policy.1, policy.2.as_secs(), now)
        .await
    {
        Ok(wait) => wait,
        Err(error) => {
            tracing::warn!(%error, "shared voucher rate limiter update failed");
            None
        }
    }
}

pub(super) async fn clear_voucher_keys(state: &ApiState, keys: &[String]) {
    crate::sync::lock_or_recover(&state.voucher_limiter).record_success(keys);
    if let Err(error) = state.store.clear_voucher_failures(keys).await {
        tracing::warn!(%error, "shared voucher rate limiter clear failed");
    }
}

async fn record_voucher_success(state: &ApiState, principal: &Principal, meta: &RequestMeta) {
    let keys = voucher_limit_keys(principal, meta);
    clear_voucher_keys(state, &keys).await;
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("otpauth")
        || lower.contains("subscription_url")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("credentials")
        || lower.contains("private_key")
        || lower.contains("preshared_key")
}

fn redacted_input(spec: &ActionSpec, input: &serde_json::Map<String, Value>) -> Value {
    let mut out = serde_json::Map::new();
    for (name, value) in input {
        let secret = spec
            .fields
            .iter()
            .any(|field| field.name == *name && field.kind == FieldKind::Secret)
            || sensitive_key(name);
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
                    (
                        key.clone(),
                        if sensitive_key(key) {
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

fn to_principal(principal: PanelPrincipal) -> Principal {
    Principal {
        user_id: principal.user_id,
        username: principal.username,
        role: principal.role,
        permissions: principal.permissions,
        own_permissions: principal.own_permissions,
    }
}

fn is_api_path(path: &str) -> bool {
    path == "/api"
        || path.starts_with("/api/")
        || path == "/pg"
        || path.starts_with("/pg/")
        || path == "/mb"
        || path.starts_with("/mb/")
}

async fn spa_fallback(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    OriginalUri(uri): OriginalUri,
    method: Method,
) -> Response {
    if method == Method::GET && !is_api_path(uri.path()) {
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
            json!({ "method": method.as_str(), "path": audit_request_path(uri.path(), &state.subscription_base_path) }),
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
    let principal = authenticate(&state, &headers, &meta).await?;
    Ok(Json(EventTicket {
        ticket: state.events.ticket_for(can_view_live_metrics(&principal)),
        expires_in: 60,
    }))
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

    fn unauthorized_with_code(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code, message)
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }

    fn too_many_requests(message: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", message)
    }

    pub(crate) fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    pub(crate) fn internal(message: impl Into<String>) -> Self {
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
mod tests;

#[allow(clippy::too_many_arguments)]
async fn complete_action_idempotency(
    store: &PgStore,
    key: &str,
    status: &str,
    response_status: i32,
    response_body: Option<&Value>,
    error_code: Option<&str>,
    error_message: Option<&str>,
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
                now_secs(),
            )
            .await
        {
            Ok(()) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or(StoreError::Conflict("idempotency completion failed")))
}
