//! Node/master control protocol and billing poll loop for sheed.
//!
//! The protocol layer is pure and transport-agnostic; [`frame`] provides the
//! tokio adapter. The node state machine ([`node::NodeSession`]) and the
//! master hub ([`master::MasterHub`]) can be driven directly from tests.

pub mod frame;
pub mod master;
pub mod node;
pub mod protocol;
pub mod runtime;

pub use frame::{read_frame, read_message, write_frame, write_message};
pub use master::{MasterConfig, MasterError, MasterHub, Registry, ReportOutcome};
pub use node::{Meter, NodeConfig, NodeError, NodeSession, NoopMeter, NoopSink, ThrottleSink};
pub use protocol::{
    Assign, ConnectionId, Drain, DrainReason, ErrorCode, ErrorMessage, Heartbeat, HeartbeatAck,
    Hello, MAX_FRAME_BYTES, MAX_REPORTS_PER_MESSAGE, MAX_STRING_BYTES, Message, NodeId,
    PROTOCOL_VERSION, Report, ReportEntry, Resync, SessionEpoch, Snapshot, SubscriptionId,
    Unassign, UnassignReason, Welcome,
};
pub use runtime::{run_node_connection, run_node_forever, unix_time_ms};
