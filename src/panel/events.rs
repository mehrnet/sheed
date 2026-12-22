//! Panel UI invalidation events.
//!
//! The web UI keeps a cursor over a small in-memory event history. Mutating
//! actions publish an event; the browser reloads the current view. WebSocket is
//! the primary transport, with HTTP long-polling as the fallback. Events are
//! intentionally just invalidation hints: they never carry authoritative data.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio::time::timeout;

const HISTORY_LIMIT: usize = 512;
const TICKET_TTL_SECONDS: u64 = 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiEvent {
    pub id: u64,
    /// Event family, currently `action` or `resync`.
    pub kind: String,
    /// Action id for `action` events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub at: u64,
}

#[derive(Clone)]
pub struct EventHub {
    inner: Arc<Inner>,
}

struct Inner {
    sender: broadcast::Sender<ApiEvent>,
    history: Mutex<VecDeque<ApiEvent>>,
    tickets: Mutex<HashMap<String, Ticket>>,
    next_id: AtomicU64,
}

struct Ticket {
    expires_at: u64,
    live_metrics: bool,
}

impl Default for EventHub {
    fn default() -> Self {
        Self::new()
    }
}

impl EventHub {
    pub fn new() -> Self {
        let (sender, _) = broadcast::channel(256);
        Self {
            inner: Arc::new(Inner {
                sender,
                history: Mutex::new(VecDeque::with_capacity(HISTORY_LIMIT)),
                tickets: Mutex::new(HashMap::new()),
                next_id: AtomicU64::new(0),
            }),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ApiEvent> {
        self.inner.sender.subscribe()
    }

    pub fn publish(&self, kind: &str, action: Option<&str>) {
        let id = self.inner.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let event = ApiEvent {
            id,
            kind: kind.to_owned(),
            action: action.map(str::to_owned),
            at: now_secs(),
        };
        {
            let mut history = self.inner.history.lock().expect("event history poisoned");
            if history.len() >= HISTORY_LIMIT {
                history.pop_front();
            }
            history.push_back(event.clone());
        }
        let _ = self.inner.sender.send(event);
    }

    pub fn after(&self, cursor: u64) -> Vec<ApiEvent> {
        self.inner
            .history
            .lock()
            .expect("event history poisoned")
            .iter()
            .filter(|event| event.id > cursor)
            .cloned()
            .collect()
    }

    pub fn cursor(&self) -> u64 {
        self.inner.next_id.load(Ordering::SeqCst)
    }

    /// Wait for an event newer than `cursor`, then return the buffered batch.
    pub async fn wait_after(&self, cursor: u64, wait: Duration) -> Vec<ApiEvent> {
        let mut receiver = self.subscribe();
        let backlog = self.after(cursor);
        if !backlog.is_empty() {
            return backlog;
        }
        let _ = timeout(wait, async {
            loop {
                match receiver.recv().await {
                    Ok(event) if event.id > cursor => break,
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => break,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        })
        .await;
        self.after(cursor)
    }

    /// Create a short-lived full-access ticket for WebSocket/long-poll transports.
    pub fn ticket(&self) -> String {
        self.ticket_for(true)
    }

    /// Create a short-lived ticket, optionally authorizing live fleet metrics.
    pub fn ticket_for(&self, live_metrics: bool) -> String {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let ticket = hex::encode(bytes);
        let now = now_secs();
        let expires_at = now.saturating_add(TICKET_TTL_SECONDS);
        let mut tickets = self.inner.tickets.lock().expect("event tickets poisoned");
        tickets.retain(|_, ticket| ticket.expires_at > now);
        tickets.insert(
            ticket.clone(),
            Ticket {
                expires_at,
                live_metrics,
            },
        );
        ticket
    }

    pub fn authorize(&self, ticket: &str) -> bool {
        let now = now_secs();
        let mut tickets = self.inner.tickets.lock().expect("event tickets poisoned");
        tickets.retain(|_, ticket| ticket.expires_at > now);
        tickets.contains_key(ticket)
    }

    pub fn authorize_live_metrics(&self, ticket: &str) -> bool {
        let now = now_secs();
        let mut tickets = self.inner.tickets.lock().expect("event tickets poisoned");
        tickets.retain(|_, ticket| ticket.expires_at > now);
        tickets
            .get(ticket)
            .is_some_and(|ticket| ticket.live_metrics)
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn publish_and_replay_after_cursor() {
        let hub = EventHub::new();
        hub.publish("action", Some("subscriptions.set_devices"));
        let first = hub.cursor();
        hub.publish("action", Some("nodes.revoke"));
        assert_eq!(hub.after(0).len(), 2);
        assert_eq!(hub.after(first).len(), 1);
        assert_eq!(hub.after(first)[0].action.as_deref(), Some("nodes.revoke"));
    }

    #[tokio::test]
    async fn long_poll_wakes_on_new_event() {
        let hub = EventHub::new();
        let wait_hub = hub.clone();
        let waiter =
            tokio::spawn(async move { wait_hub.wait_after(0, Duration::from_secs(2)).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        hub.publish("action", Some("subscriptions.create_empty"));
        let events = waiter.await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].action.as_deref(),
            Some("subscriptions.create_empty")
        );
    }

    #[test]
    fn tickets_are_short_lived_and_validated() {
        let hub = EventHub::new();
        let ticket = hub.ticket();
        assert!(hub.authorize(&ticket));
        assert!(hub.authorize_live_metrics(&ticket));
        assert!(!hub.authorize("not-a-ticket"));
        let events_only = hub.ticket_for(false);
        assert!(hub.authorize(&events_only));
        assert!(!hub.authorize_live_metrics(&events_only));
        let live = hub.ticket_for(true);
        assert!(hub.authorize_live_metrics(&live));
    }
}
