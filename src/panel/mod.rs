//! Postgres-authoritative master service.
//!
//! There is no authoritative in-memory ledger. Every report, tick, admin
//! mutation, and redemption runs against Postgres under row locks. The service
//! keeps only session state, per-session report sequences, and connection
//! routing; two processes can overlap safely during a blue/green rollout.
//!
//! Cross-process fan-out uses Postgres `LISTEN/NOTIFY`:
//! * `sheed_subscription` — a subscription's control version changed;
//! * `sheed_assignments` — a node's assignment set changed.
//!
//! The server actor feeds decoded notifications into [`MasterService::handle_event`].

pub mod actions;
pub mod alerts;
pub mod api;
pub mod api_contract;
pub mod backup;
pub mod checkpoints;
pub mod docs;
pub mod events;
pub mod links;
pub mod live;
pub mod marzban_contract;
mod master;
pub mod metrics;
pub mod notifications;
pub mod observations;
pub mod openvpn;
pub mod otlp;
pub mod pasarguard_contract;
pub mod policy;
pub mod provision;
pub mod ratelimit;
pub mod rollups;
pub mod server;
pub mod sinks;
mod subscription_files;
mod subscription_headers;
mod subscription_links;
mod subscription_names;
pub mod subscription_page;
pub mod surface;
pub mod telemetry;
pub mod totp;
pub mod updater;
pub mod xray;

use crate::billing::BillingError;
use crate::store::StoreError;

pub use live::{LiveMetrics, LiveNode, LivePoint, LiveSnapshot};
pub use master::{MasterService, PeerIdentity, ServiceEvent};

pub use api::{ApiState, router as api_router, serve_api};
pub use server::{
    DEFAULT_CONTROL_ADDR, DEFAULT_DRAIN_TIMEOUT, DEFAULT_HTTP_ADDR, DRAIN_JITTER_MS,
    LifecycleState, NodeUpdateSendError, ServerError, ServerHandle, serve_connection,
    serve_connection_with_peer, serve_health, serve_listener_with_shutdown, serve_tcp_insecure,
    serve_tcp_insecure_with_shutdown, serve_tls_with_shutdown, shutdown_signal,
};

#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("billing error: {0}")]
    Billing(#[from] BillingError),
    #[error("unknown subscription {0}")]
    UnknownSubscription(u64),
    #[error("corrupt service state: {0}")]
    Corrupt(&'static str),
}

/// Resolve the node CA signing key, allowing a secret kept outside the
/// world-readable instance directory.
pub fn node_ca_key_path(certs_dir: &std::path::Path) -> std::path::PathBuf {
    std::env::var_os("SHEED_NODE_CA_KEY")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| certs_dir.join("ca.key"))
}

// Directory-scoped panel instance and CLI support.

pub mod config;
pub mod init;
pub mod reverse;
pub mod serve;
pub mod service;

pub use config::{Config, Instance};
pub use init::{InitOptions, InitReport, init};
pub use serve::{ServeOptions, serve};
pub use service::{systemd_unit, write_unit};
