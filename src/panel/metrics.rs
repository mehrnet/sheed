//! Process-local counters and a Prometheus text exposition endpoint.
//!
//! Durable state (journal and job counts) is read from Postgres on scrape.
//! Request-scoped counters are intentionally process-local: in a blue/green
//! pair each process exposes its own scrape target.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::panel::ApiState;

const DURATION_BUCKETS: [u64; 10] = [5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000];

#[derive(Debug, Default)]
struct ActionStats {
    count: u64,
    sum_ms: u64,
    buckets: [u64; DURATION_BUCKETS.len()],
}

#[derive(Debug, Default)]
pub struct Metrics {
    pub actions_started: AtomicU64,
    pub actions_completed: AtomicU64,
    pub actions_failed: AtomicU64,
    pub previews: AtomicU64,
    pub auth_failures: AtomicU64,
    pub logins: AtomicU64,
    pub journal_events: AtomicU64,
    pub request_ms_sum: AtomicU64,
    pub request_ms_count: AtomicU64,
    action_stats: Mutex<BTreeMap<String, ActionStats>>,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add(counter: &AtomicU64, value: u64) {
        counter.fetch_add(value, Ordering::Relaxed);
    }

    pub fn observe_request(&self, duration_ms: u64) {
        Self::add(&self.request_ms_sum, duration_ms);
        Self::inc(&self.request_ms_count);
    }

    pub fn observe_action(&self, action: &str, duration_ms: u64) {
        self.observe_request(duration_ms);
        if let Ok(mut stats) = self.action_stats.lock() {
            let entry = stats.entry(action.to_owned()).or_default();
            entry.count += 1;
            entry.sum_ms = entry.sum_ms.saturating_add(duration_ms);
            for (index, bound) in DURATION_BUCKETS.iter().enumerate() {
                if duration_ms <= *bound {
                    entry.buckets[index] += 1;
                }
            }
        }
    }

    pub fn load(counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed)
    }
}

pub async fn render(state: &ApiState, now: u64) -> String {
    let mut out = String::new();
    out.push_str("# HELP sheed_up Whether this master process is serving.\n");
    out.push_str("# TYPE sheed_up gauge\nsheed_up 1\n");
    out.push_str("# HELP sheed_uptime_seconds Seconds since this process started serving.\n");
    out.push_str("# TYPE sheed_uptime_seconds gauge\n");
    out.push_str(&format!(
        "sheed_uptime_seconds {}\n",
        now.saturating_sub(state.started_at)
    ));

    out.push_str("# HELP sheed_actions_total Actions by outcome.\n");
    out.push_str("# TYPE sheed_actions_total counter\n");
    for (outcome, value) in [
        ("started", Metrics::load(&state.metrics.actions_started)),
        ("completed", Metrics::load(&state.metrics.actions_completed)),
        ("failed", Metrics::load(&state.metrics.actions_failed)),
        ("previewed", Metrics::load(&state.metrics.previews)),
    ] {
        out.push_str(&format!(
            "sheed_actions_total{{outcome=\"{outcome}\"}} {value}\n"
        ));
    }

    out.push_str("# HELP sheed_auth_failures_total Failed authentication attempts.\n");
    out.push_str("# TYPE sheed_auth_failures_total counter\n");
    out.push_str(&format!(
        "sheed_auth_failures_total {}\n",
        Metrics::load(&state.metrics.auth_failures)
    ));
    out.push_str("# HELP sheed_logins_total Successful logins.\n");
    out.push_str("# TYPE sheed_logins_total counter\n");
    out.push_str(&format!(
        "sheed_logins_total {}\n",
        Metrics::load(&state.metrics.logins)
    ));

    let request_count = Metrics::load(&state.metrics.request_ms_count);
    let request_sum = Metrics::load(&state.metrics.request_ms_sum);
    out.push_str("# HELP sheed_request_duration_ms_sum Sum of action/preview durations.\n");
    out.push_str("# TYPE sheed_request_duration_ms_sum counter\n");
    out.push_str(&format!("sheed_request_duration_ms_sum {request_sum}\n"));
    out.push_str("# HELP sheed_request_duration_ms_count Count of timed requests.\n");
    out.push_str("# TYPE sheed_request_duration_ms_count counter\n");
    out.push_str(&format!(
        "sheed_request_duration_ms_count {request_count}\n"
    ));

    if let Ok(stats) = state.metrics.action_stats.lock() {
        out.push_str("# HELP sheed_action_duration_ms Action duration by action and bucket.\n");
        out.push_str("# TYPE sheed_action_duration_ms histogram\n");
        for (action, values) in stats.iter() {
            for (index, bound) in DURATION_BUCKETS.iter().enumerate() {
                out.push_str(&format!(
                    "sheed_action_duration_ms_bucket{{action=\"{action}\",le=\"{bound}\"}} {}\n",
                    values.buckets[index]
                ));
            }
            out.push_str(&format!(
                "sheed_action_duration_ms_bucket{{action=\"{action}\",le=\"+Inf\"}} {}\n",
                values.count
            ));
            out.push_str(&format!(
                "sheed_action_duration_ms_sum{{action=\"{action}\"}} {}\n",
                values.sum_ms
            ));
            out.push_str(&format!(
                "sheed_action_duration_ms_count{{action=\"{action}\"}} {}\n",
                values.count
            ));
        }
    }
    if let Ok(Some(age)) = state.store.oldest_pending_job_age(now).await {
        out.push_str("# HELP sheed_job_queue_oldest_age_seconds Age of the oldest pending job.\n");
        out.push_str("# TYPE sheed_job_queue_oldest_age_seconds gauge\n");
        out.push_str(&format!("sheed_job_queue_oldest_age_seconds {age}\n"));
    }

    if let Ok(counts) = state.store.journal_counts().await {
        out.push_str("# HELP sheed_journal_entries Journal rows by source.\n");
        out.push_str("# TYPE sheed_journal_entries gauge\n");
        for (source, value) in counts.0 {
            out.push_str(&format!(
                "sheed_journal_entries{{source=\"{source}\"}} {value}\n"
            ));
        }
        out.push_str("# HELP sheed_journal_errors Journal rows at error level.\n");
        out.push_str("# TYPE sheed_journal_errors gauge\n");
        out.push_str(&format!("sheed_journal_errors {}\n", counts.1));
    }
    if let Ok(counts) = state.store.job_counts().await {
        out.push_str("# HELP sheed_jobs Jobs by status.\n");
        out.push_str("# TYPE sheed_jobs gauge\n");
        for (status, value) in counts {
            out.push_str(&format!("sheed_jobs{{status=\"{status}\"}} {value}\n"));
        }
    }
    let online_since = now.saturating_sub(120);
    if let Ok(value) = state.store.node_online_count(online_since).await {
        out.push_str("# HELP sheed_nodes_online Nodes seen in the last 120 seconds.\n");
        out.push_str("# TYPE sheed_nodes_online gauge\n");
        out.push_str(&format!("sheed_nodes_online {value}\n"));
    }
    if let Ok(nodes) = state.store.offline_nodes(online_since).await {
        out.push_str("# HELP sheed_nodes_offline Provisioned nodes not seen recently.\n");
        out.push_str("# TYPE sheed_nodes_offline gauge\n");
        out.push_str(&format!("sheed_nodes_offline {}\n", nodes.len()));
    }
    out
}
