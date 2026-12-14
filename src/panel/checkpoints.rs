//! Signed journal checkpoints.
//!
//! A checkpoint signs the current chain head with
//! `SHEED_JOURNAL_CHECKPOINT_KEY` (HMAC-SHA256). Set
//! `SHEED_CHECKPOINT_WEBHOOK` to ship each checkpoint to an external WORM store.

use std::time::Duration;

use crate::store::{Checkpoint, PgStore, StoreError};
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::Sha256;

pub async fn create(store: &PgStore, now: u64) -> Result<Checkpoint, StoreError> {
    let (last_id, last_hash) = store.journal_head().await?.unwrap_or((0, None));
    let key = std::env::var("SHEED_JOURNAL_CHECKPOINT_KEY")
        .unwrap_or_else(|_| "sheed-development-checkpoint-key".into());
    let payload = format!(
        "{last_id}:{}:{now}",
        last_hash.as_deref().unwrap_or_default()
    );
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(payload.as_bytes());
    let signature = hex::encode(mac.finalize().into_bytes());
    let checkpoint = store
        .insert_journal_checkpoint(last_id, last_hash.as_deref(), &signature, now)
        .await?;
    if let Ok(url) = std::env::var("SHEED_CHECKPOINT_WEBHOOK")
        && !url.trim().is_empty()
    {
        let payload = json!({
            "id": checkpoint.id,
            "last_id": checkpoint.last_id,
            "last_hash": checkpoint.last_hash,
            "signature": checkpoint.signature,
            "created_at": checkpoint.created_at,
            "service": "sheed",
        });
        tokio::spawn(async move {
            let _ = reqwest::Client::new()
                .post(url)
                .json(&payload)
                .timeout(Duration::from_secs(10))
                .send()
                .await;
        });
    }
    Ok(checkpoint)
}

pub fn spawn(store: PgStore) {
    tokio::spawn(async move {
        let interval = std::env::var("SHEED_CHECKPOINT_INTERVAL_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value >= 60)
            .unwrap_or(3_600);
        loop {
            tokio::time::sleep(Duration::from_secs(interval)).await;
            let _ = create(&store, now_secs()).await;
        }
    });
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
