//! Per-recipient notifications and outbound notification hooks.
//!
//! Notifications are fanned out to every enabled panel user (scope `panel`) or
//! to a single subscription (scope `subscription`). Read/ack state lives in
//! `notification_recipients`, so acknowledging a panel notification never
//! changes another admin's state.
//!
//! Hooks are user-defined webhooks stored in `notification_hooks`. A hook can
//! match one scope (`panel`, `subscription`, `all`) and optionally one kind. If
//! a secret is configured the payload is signed with
//! `X-Sheed-Signature: sha256=<hex>` (HMAC-SHA256).

use std::time::Duration;

use crate::store::{Notification, NotificationHook, NotificationInput, PgStore, StoreError};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::panel::events::EventHub;

pub async fn create_panel(
    store: &PgStore,
    events: &EventHub,
    input: NotificationInput,
) -> Result<Notification, StoreError> {
    let users = store.panel_admin_ids().await?;
    let notification = store.create_notification(&input, &users, &[]).await?;
    after_create(store, events, &notification).await;
    Ok(notification)
}

pub async fn create_subscription(
    store: &PgStore,
    events: &EventHub,
    input: NotificationInput,
) -> Result<Notification, StoreError> {
    let Some(subscription_id) = input.subscription_id else {
        return Err(StoreError::Conflict(
            "subscription notifications need a subscription id",
        ));
    };
    // Keep a subscription recipient (for the customer side) and fan out to
    // panel admins so they still get independent read/ack state.
    let users = store.panel_admin_ids().await?;
    let notification = store
        .create_notification(&input, &users, &[subscription_id])
        .await?;
    after_create(store, events, &notification).await;
    Ok(notification)
}

async fn after_create(store: &PgStore, events: &EventHub, notification: &Notification) {
    events.publish("notification", None);
    let hooks = match store
        .enabled_notification_hooks(&notification.scope, &notification.kind)
        .await
    {
        Ok(hooks) => hooks,
        Err(_) => return,
    };
    if hooks.is_empty() {
        return;
    }
    let payload = json!({
        "id": notification.id,
        "scope": notification.scope,
        "kind": notification.kind,
        "severity": notification.severity,
        "title": notification.title,
        "body": notification.body,
        "context": notification.context,
        "source": notification.source,
        "source_id": notification.source_id,
        "subscription_id": notification.subscription_id,
        "created_at": notification.created_at,
        "service": "sheed",
    });
    for hook in hooks {
        let payload = payload.clone();
        tokio::spawn(async move {
            deliver(&hook, payload).await;
        });
    }
}

async fn deliver(hook: &NotificationHook, payload: Value) {
    let body = payload.to_string();
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
    else {
        return;
    };
    let mut request = client
        .post(&hook.url)
        .header("content-type", "application/json");
    if let Some(secret) = hook.secret.as_deref().filter(|value| !value.is_empty()) {
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
            return;
        };
        mac.update(body.as_bytes());
        request = request.header(
            "x-sheed-signature",
            format!("sha256={}", hex::encode(mac.finalize().into_bytes())),
        );
    }
    let _ = request.body(body).send().await;
}
