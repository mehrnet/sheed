//! Node/master control protocol and billing poll loop for sheed.
//!
//! The protocol layer is pure and transport-agnostic; [`frame`] provides the
//! tokio adapter. The node state machine ([`node::NodeSession`]) and the
//! production master service can be driven directly from tests; the in-memory
//! reference master lives under `cfg(test)` as an independent oracle.

mod config;
pub mod frame;
#[cfg(test)]
mod master;
pub mod node;
pub mod protocol;
pub mod runtime;
pub mod session_state;
pub mod ws;
pub(crate) mod ws_bridge;

#[cfg(test)]
mod e2e_tests;

pub use config::MasterConfig;
pub use frame::{read_frame, read_message, write_frame, write_message};
pub use node::{
    LogSink, Meter, NodeConfig, NodeError, NodeSession, NoopLogSink, NoopMeter, NoopSink,
    SessionStateSink, ThrottleSink,
};
pub use protocol::{
    AccessObservationAck, AccessObservationBatch, AccessObservationRow, Assign, CompactIp,
    ConnectionId, CoreCapability, CoreMetrics, Drain, DrainReason, ErrorCode, ErrorMessage,
    Heartbeat, HeartbeatAck, Hello, InboundSet, InboundSpec, InboundUser, LEASE_FEATURE,
    LOG_INGEST_FEATURE, Lease, ListenerGroup, MAX_ACCESS_WINDOWS, MAX_CORE_CAPABILITIES,
    MAX_FRAME_BYTES, MAX_INBOUND_CREDENTIALS_BYTES, MAX_INBOUND_SETTINGS_BYTES,
    MAX_INBOUNDS_PER_SET, MAX_INGEST_RETRY_MS, MAX_LOG_ENTRIES_PER_MESSAGE, MAX_LOG_MESSAGE_BYTES,
    MAX_METRICS_BATCH, MAX_NODE_FEATURES, MAX_OUTBOUND_SETTINGS_BYTES, MAX_OUTBOUNDS_PER_SET,
    MAX_REPORTS_PER_MESSAGE, MAX_ROUTES_PER_SET, MAX_STRING_BYTES, MAX_UPDATE_ASSET_BYTES,
    MAX_UPDATE_MESSAGE_BYTES, MAX_UPDATE_URL_BYTES, MAX_USERS_PER_INBOUND, Message, MetricRollup,
    MetricsAck, MetricsBatch, NodeCapabilities, NodeHealth, NodeId, NodeIngestBatch, NodeLogAck,
    NodeLogBatch, NodeLogEntry, NodeMetrics, NodePolicy, NodeStateReport, NodeUpdateCommand,
    NodeUpdateProgress, OBSERVATION_FEATURE, OutboundSpec, PROTOCOL_VERSION, PolicyRoute, Report,
    ReportEntry, Resync, RouteMetrics, SessionEpoch, Snapshot, SubscriptionId, UPDATE_FEATURE,
    Unassign, UnassignReason, Welcome, policy_checksum,
};
pub use runtime::{
    run_node_connection, run_node_connection_with_logs, run_node_connection_with_state,
    run_node_forever, run_node_forever_with_logs, run_node_forever_with_state, unix_time_ms,
};
pub use session_state::{
    NodeSessionState, PersistedLease, PersistedSubscription, SESSION_STATE_VERSION,
};
pub use ws::{WsTransport, ws_transport};
