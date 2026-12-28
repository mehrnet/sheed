//! Periodic metric downsampling and retention.

use std::time::Duration;

use crate::store::PgStore;

const INTERVAL: Duration = Duration::from_secs(5 * 60);
const RETENTION_INTERVAL: Duration = Duration::from_secs(60 * 60);

pub fn spawn(store: PgStore) {
    tokio::spawn(async move {
        let mut last_5m = 0u64;
        let mut last_1h = 0u64;
        let mut last_retention = 0u64;
        loop {
            let now = now_secs();
            let current_minute = now / 60;
            // On startup, resume from the latest persisted bucket. Replaying
            // the full 24-hour window made every panel restart spend seconds
            // (or minutes at scale) re-downsampling already rolled-up data.
            let window_start = current_minute.saturating_sub(60 * 24);
            let from_5m = if last_5m == 0 {
                store
                    .latest_node_metrics_5m_bucket()
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(window_start)
                    .max(window_start)
            } else {
                last_5m
            };
            let from_1h = if last_1h == 0 {
                store
                    .latest_node_metrics_1h_bucket()
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(window_start)
                    .max(window_start)
            } else {
                last_1h
            };
            if from_5m < current_minute {
                let _ = store
                    .rollup_node_metrics_5m(from_5m, current_minute, now)
                    .await;
                last_5m = current_minute;
            }
            if from_1h < current_minute {
                let _ = store
                    .rollup_node_metrics_1h(from_1h, current_minute, now)
                    .await;
                last_1h = current_minute;
            }
            if now.saturating_sub(last_retention) >= RETENTION_INTERVAL.as_secs() {
                last_retention = now;
                let day = 24 * 60;
                let before_1m = current_minute
                    .saturating_sub(retention_days("SHEED_METRICS_1M_RETENTION_DAYS", 7) * day);
                let before_5m = current_minute
                    .saturating_sub(retention_days("SHEED_METRICS_5M_RETENTION_DAYS", 30) * day);
                let before_1h = current_minute
                    .saturating_sub(retention_days("SHEED_METRICS_1H_RETENTION_DAYS", 365) * day);
                let _ = store
                    .prune_node_metrics(before_1m, before_5m, before_1h)
                    .await;
                let observation_cutoff = crate::panel::observations::retention_cutoff(now);
                let _ = store
                    .prune_subscription_observations(observation_cutoff, observation_cutoff)
                    .await;
            }
            tokio::time::sleep(INTERVAL).await;
        }
    });
}

fn retention_days(variable: &str, default: u64) -> u64 {
    std::env::var(variable)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
