//! Process-local counters and a Prometheus text exposition endpoint.
//!
//! Durable state (journal and job counts) is read from Postgres on scrape.
//! Request-scoped counters are intentionally process-local: in a blue/green
//! pair each process exposes its own scrape target.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::ApiState;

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
