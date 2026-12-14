//! Journal/audit helpers for HTTP actions and authorization changes.

use crate::api::Principal;
use crate::store::JournalAppend;
use serde_json::{Value, json};

use super::{ApiState, RequestMeta, now_secs};
use crate::panel::actions::ActionError;
use crate::panel::metrics::Metrics;

#[allow(clippy::too_many_arguments)]
pub(super) async fn journal_action(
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
pub(super) async fn journal_security(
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

pub(super) async fn journal_denied(
    state: &ApiState,
    principal: &Principal,
    meta: &RequestMeta,
    action_id: &str,
    error: &ActionError,
) {
    journal_security(
        state,
        Some(&principal.username),
        "Data scope denied",
        "denied",
        Some(error.code),
        Some("bearer"),
        meta,
        json!({
            "action": action_id,
            "role": principal.role,
            "message": error.message,
        }),
    )
    .await;
}

/// Journal authorization-state changes explicitly. Generic action auditing
/// records the request, but these events answer "who changed whose access?"
/// without requiring a reader to diff successive action results.
pub(super) async fn journal_authorization_change(
    state: &ApiState,
    principal: &Principal,
    meta: &RequestMeta,
    action_id: &str,
    input: &serde_json::Map<String, Value>,
    value: &Value,
) {
    let (message, context) = match action_id {
        "api_keys.create" => {
            let key = value.get("key").cloned().unwrap_or(Value::Null);
            (
                "API key created".to_owned(),
                json!({
                    "key_id": key.get("key_id"),
                    "admin_id": key.get("admin_id"),
                    "name": key.get("name"),
                    "permissions": key.get("permissions"),
                    "own_permissions": key.get("own_permissions"),
                    "expires_at": key.get("expires_at"),
                    "inherits": key.get("permissions").is_some_and(Value::is_null),
                }),
            )
        }
        "api_keys.update" => {
            let key = value.get("key").cloned().unwrap_or(Value::Null);
            let revoked = key.get("revoked").and_then(Value::as_bool).unwrap_or(false);
            (
                if revoked {
                    "API key revoked".to_owned()
                } else {
                    "API key updated".to_owned()
                },
                json!({
                    "key_id": key.get("key_id"),
                    "admin_id": key.get("admin_id"),
                    "name": key.get("name"),
                    "permissions": key.get("permissions"),
                    "own_permissions": key.get("own_permissions"),
                    "revoked": key.get("revoked"),
                    "expires_at": key.get("expires_at"),
                }),
            )
        }
        "api_keys.delete" => (
            "API key deleted".to_owned(),
            json!({ "key_id": input.get("key_id") }),
        ),
        "panel.admins.create" => {
            let admin = value.get("admin").cloned().unwrap_or(Value::Null);
            (
                "Panel admin created".to_owned(),
                json!({
                    "admin_id": admin.get("admin_id"),
                    "username": admin.get("username"),
                    "permissions": admin.get("permissions"),
                    "own_permissions": admin.get("own_permissions"),
                }),
            )
        }
        "panel.admins.update" => {
            let admin = value.get("admin").cloned().unwrap_or(Value::Null);
            let message =
                if input.contains_key("permissions") || input.contains_key("own_permissions") {
                    "Panel admin scopes changed"
                } else {
                    "Panel admin updated"
                };
            (
                message.to_owned(),
                json!({
                    "admin_id": admin.get("admin_id"),
                    "username": admin.get("username"),
                    "disabled": admin.get("disabled"),
                    "permissions": admin.get("permissions"),
                    "own_permissions": admin.get("own_permissions"),
                }),
            )
        }
        "panel.admins.password.reset" => (
            "Panel admin password reset".to_owned(),
            json!({
                "admin_id": input.get("admin_id"),
                "tokens_revoked": value.get("tokens_revoked"),
            }),
        ),
        "panel.admins.delete" => (
            "Panel admin deleted".to_owned(),
            json!({ "admin_id": input.get("admin_id") }),
        ),
        _ => return,
    };
    journal_security(
        state,
        Some(&principal.username),
        &message,
        "success",
        None,
        Some("bearer"),
        meta,
        context,
    )
    .await;
}
