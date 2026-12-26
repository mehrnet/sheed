//! Per-recipient notifications and durable outbound notification hooks.
//!
//! Notifications are fanned out to every enabled panel user (scope `panel`) or
//! to a single subscription (scope `subscription`). Read/ack state lives in
//! `notification_recipients`, so acknowledging a panel notification never
//! changes another admin's state.
//!
//! Webhook delivery is persisted in `notification_outbox` in the same
//! transaction as the notification. A worker claims due rows, delivers them
//! asynchronously, and retries failures with bounded backoff until the row is
//! delivered or marked failed.

use std::time::Duration;

use crate::store::{Notification, NotificationInput, NotificationOutboxEntry, PgStore, StoreError};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::panel::events::EventHub;

pub async fn create_panel(
    store: &PgStore,
    events: &EventHub,
    input: NotificationInput,
) -> Result<Notification, StoreError> {
    let notification = store.create_notification_scoped(&input).await?;
    after_create(store, events, &notification).await;
    Ok(notification)
}

pub async fn create_subscription(
    store: &PgStore,
    events: &EventHub,
    input: NotificationInput,
) -> Result<Notification, StoreError> {
    let Some(_subscription_id) = input.subscription_id else {
        return Err(StoreError::Conflict(
            "subscription notifications need a subscription id",
        ));
    };
    let notification = store.create_notification_scoped(&input).await?;
    after_create(store, events, &notification).await;
    Ok(notification)
}

async fn after_create(store: &PgStore, events: &EventHub, notification: &Notification) {
    events.publish("notification", None);
    spawn_pending(store.clone(), notification.created_at);
}

/// Process-wide single-flight gate for outbox deliveries. Multiple master
/// ticks and notification-creation callbacks skip while one delivery task is
/// already running, so HTTP timeouts cannot accumulate unbounded tasks.
static OUTBOX_DRAIN_SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

fn try_outbox_drain_permit() -> Option<tokio::sync::SemaphorePermit<'static>> {
    OUTBOX_DRAIN_SLOT.try_acquire().ok()
}

/// Trigger a non-blocking outbox drain. The master tick calls this so failed
/// or delayed deliveries are retried across panel processes and restarts.
pub fn spawn_pending(store: PgStore, now: u64) {
    let Some(permit) = try_outbox_drain_permit() else {
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        if let Err(error) = deliver_pending(&store, now).await {
            eprintln!("notification outbox drain failed: {error}");
        }
    });
}

async fn deliver_pending(store: &PgStore, now: u64) -> Result<(), StoreError> {
    let entries = store.claim_notification_outbox(16, now).await?;
    for entry in entries {
        match deliver(&entry).await {
            Ok(()) => {
                store
                    .finish_notification_outbox(entry.id, true, None, now)
                    .await?
            }
            Err(error) => {
                store
                    .finish_notification_outbox(entry.id, false, Some(&error), now)
                    .await?;
            }
        }
    }
    Ok(())
}

async fn deliver(entry: &NotificationOutboxEntry) -> Result<(), String> {
    let body = entry.payload.to_string();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|error| error.to_string())?;
    let mut request = client
        .post(&entry.url)
        .header("content-type", "application/json");
    if let Some(secret) = entry.secret.as_deref().filter(|value| !value.is_empty()) {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|error| error.to_string())?;
        mac.update(body.as_bytes());
        request = request.header(
            "x-sheed-signature",
            format!("sha256={}", hex::encode(mac.finalize().into_bytes())),
        );
    }
    let response = request
        .body(body)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(format!("webhook returned HTTP {}", response.status()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbox_drain_is_single_flight() {
        let first = try_outbox_drain_permit().expect("outbox slot should start free");
        assert!(try_outbox_drain_permit().is_none());
        drop(first);
        assert!(try_outbox_drain_permit().is_some());
    }
}
