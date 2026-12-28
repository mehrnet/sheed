//! Versioned, length-prefixed control protocol between sheed nodes and the
//! master.
//!
//! The wire format is deliberately small and deterministic:
//!
//! ```text
//! frame := u32_be(payload_len) || postcard(Message)
//! ```
//!
//! The protocol is transport-agnostic. A runtime is expected to run it over
//! an authenticated, ordered, reliable byte stream (for example TLS/TCP or a
//! QUIC stream). Reports are sequenced and idempotent; snapshots carry the
//! master's authoritative remaining bytes and the highest report sequence
//! included in them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// Current protocol version. Bump this whenever the message schema changes
/// incompatibly.
pub const PROTOCOL_VERSION: u16 = 14;

/// Hard upper bound on one encoded frame.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Hard upper bound on report entries in one message.
pub const MAX_REPORTS_PER_MESSAGE: usize = 4096;

/// Hard upper bound on diagnostic strings.
pub const MAX_STRING_BYTES: usize = 256;

/// Hard upper bound on node log entries in one message.
pub const MAX_LOG_ENTRIES_PER_MESSAGE: usize = 64;

/// Hard upper bound on one node log message.
pub const MAX_LOG_MESSAGE_BYTES: usize = 1024;

/// Software-version marker used to negotiate the acknowledged log-ingest path.
pub const LOG_INGEST_FEATURE: &str = "+ingest1";

/// Software-version marker used to negotiate offline lease enforcement.
pub const LEASE_FEATURE: &str = "+lease1";

/// Software-version marker used to negotiate durable access-observation upload.
pub const OBSERVATION_FEATURE: &str = "+obs1";

/// Software-version marker used to negotiate dashboard-triggered node updates.
pub const UPDATE_FEATURE: &str = "+update1";

/// Hard upper bound on update progress/error text.
pub const MAX_UPDATE_MESSAGE_BYTES: usize = 512;

/// Hard upper bound on an update asset download URL.
pub const MAX_UPDATE_URL_BYTES: usize = 2048;

/// Hard upper bound on one update asset size.
pub const MAX_UPDATE_ASSET_BYTES: u64 = 512 * 1024 * 1024;

/// Hard upper bound on reconnect/backpressure delay requested by the panel.
pub const MAX_INGEST_RETRY_MS: u32 = 3_600_000;

/// Hard upper bound on inbounds in one desired-state message.
pub const MAX_INBOUNDS_PER_SET: usize = 128;

/// Hard upper bound on users in one inbound.
pub const MAX_USERS_PER_INBOUND: usize = 8192;

/// Hard upper bound on one inbound settings JSON document.
pub const MAX_INBOUND_SETTINGS_BYTES: usize = 64 * 1024;

/// Hard upper bound on one user's credentials JSON document.
pub const MAX_INBOUND_CREDENTIALS_BYTES: usize = 4 * 1024;

/// Hard upper bound on outbounds in one policy message.
pub const MAX_OUTBOUNDS_PER_SET: usize = 128;

/// Hard upper bound on listener groups in one policy message.
pub const MAX_LISTENER_GROUPS_PER_SET: usize = MAX_INBOUNDS_PER_SET * MAX_OUTBOUNDS_PER_SET;

/// Hard upper bound on replica upstream URLs.
pub const MAX_REPLICA_URL_BYTES: usize = 1024;

/// Hard upper bound on route entries in one policy message.
pub const MAX_ROUTES_PER_SET: usize = 65_536;

/// Hard upper bound on one outbound settings JSON document.
pub const MAX_OUTBOUND_SETTINGS_BYTES: usize = 64 * 1024;

/// Hard upper bound on route metric entries in one node metrics message.
pub const MAX_ROUTE_METRICS: usize = 65_536;

/// Hard upper bound on core metric entries in one node metrics message.
pub const MAX_CORE_METRICS: usize = 64;

/// Hard upper bound on core capability entries in one node state message.
pub const MAX_CORE_CAPABILITIES: usize = 64;

/// Hard upper bound on kernel feature entries in one node state message.
pub const MAX_NODE_FEATURES: usize = 64;

/// Hard upper bound on rollup samples in one backfill batch.
pub const MAX_METRICS_BATCH: usize = 4096;

/// Hard upper bound on source-IP observation rows in one upload batch.
pub const MAX_ACCESS_WINDOWS: usize = 512;

pub type NodeId = crate::id::Id;
pub type SubscriptionId = u64;
pub type SessionEpoch = u64;
pub type ConnectionId = u64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Message {
    Hello(Hello),
    Welcome(Welcome),
    Assign(Assign),
    Unassign(Unassign),
    Snapshot(Snapshot),
    Report(Report),
    Heartbeat(Heartbeat),
    HeartbeatAck(HeartbeatAck),
    Resync(Resync),
    Error(ErrorMessage),
    /// End of the initial assignment replay after `Welcome`. The node removes
    /// any local subscription that was not re-assigned.
    ///
    /// Appended at the end so existing variant indices remain stable.
    AssignmentsComplete,
    /// The master is draining this process; reconnect (with jitter) to the
    /// replacement instance. The data plane keeps its last throttle state.
    Drain(Drain),
    /// Structured node diagnostics forwarded to the master journal.
    NodeLog(NodeLogBatch),
    /// The complete desired data-plane inbound set for this node.
    ///
    /// Appended at the end so existing variant indices remain stable.
    Inbounds(InboundSet),
    /// Complete desired ingress, egress, and kernel routing policy for a node.
    ///
    /// Appended at the end so existing variant indices remain stable.
    Policy(Box<NodePolicy>),
    /// Live cumulative counters and node health.
    NodeMetrics(Box<NodeMetrics>),
    /// Buffered minute rollups uploaded after a reconnect.
    MetricsBatch(Box<MetricsBatch>),
    /// Master acknowledgement of uploaded rollups.
    MetricsAck(MetricsAck),
    /// The desired-state generation this node has applied, its last error, and
    /// the capabilities it can offer.
    ///
    /// Appended at the end so existing variant indices remain stable.
    NodeState(Box<NodeStateReport>),
    /// The panel supports acknowledged node-log ingestion for this session.
    ///
    /// Sent only to nodes that advertise [`LOG_INGEST_FEATURE`] in their
    /// `software_version`; older nodes never receive this message.
    IngestReady,
    /// A sequenced, acknowledged log batch. Appended for compatibility.
    NodeIngest(NodeIngestBatch),
    /// Panel acknowledgement of a [`NodeIngestBatch`].
    NodeLogAck(NodeLogAck),
    /// Local expiry for a subscription snapshot. Sent only to nodes that
    /// advertise [`LEASE_FEATURE`].
    Lease(Lease),
    /// The panel supports subscription-page replicas for this session.
    ReplicaReady,
    /// A replica asks for the projection after `have_generation`.
    ReplicaHello(crate::replica::ReplicaHello),
    /// Metadata for a following full snapshot stream.
    ReplicaManifest(crate::replica::ReplicaManifest),
    /// One chunk of the compressed snapshot stream.
    ReplicaChunk(crate::replica::ReplicaChunk),
    /// Replica acknowledgement of the next expected offset.
    ReplicaAck(crate::replica::ReplicaAck),
    /// Incremental projection changes.
    ReplicaDelta(Box<crate::replica::ReplicaDelta>),
    /// Replica lease and version floor.
    ReplicaLease(crate::replica::ReplicaLease),
    /// Versioned v2 replica manifest with an explicit contract header.
    ReplicaManifestV2(crate::replica::ReplicaManifestV2),
    /// Versioned v2 incremental projection changes with contract metadata.
    ReplicaDeltaV2(Box<crate::replica::ReplicaDeltaV2>),
    /// The panel accepts durable source-IP observation batches from this node.
    ObservationReady,
    /// Durable source-IP access windows observed by this node.
    AccessObservations(Box<AccessObservationBatch>),
    /// Acknowledgement of one observation upload batch.
    AccessObservationAck(AccessObservationAck),
    /// The panel supports dashboard-triggered node updates for this session.
    UpdateReady,
    /// Download and apply one official sheed-node release asset.
    NodeUpdate(NodeUpdateCommand),
    /// Progress report for a dashboard-triggered node update.
    NodeUpdateProgress(NodeUpdateProgress),
}

/// One update command sent by the master after negotiating `+update1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeUpdateCommand {
    pub job_id: u64,
    /// Normalized version without a leading `v`, for example `0.1.5`.
    pub target_version: String,
    /// Release tag, for example `v0.1.5`.
    pub tag: String,
    pub asset_name: String,
    pub download_url: String,
    pub checksum_sha256: String,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeUpdateProgress {
    pub node_id: NodeId,
    pub job_id: u64,
    pub status: String,
    pub progress: u8,
    pub bytes_downloaded: u64,
    pub bytes_total: Option<u64>,
    pub message: Option<String>,
    pub error: Option<String>,
}

/// Desired data-plane state for one node. `settings` and `credentials` are
/// JSON documents; the control protocol itself stays protocol-agnostic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeMetrics {
    pub node_id: NodeId,
    pub epoch: SessionEpoch,
    pub boot_id: String,
    pub seq: u64,
    pub sampled_at: u64,
    pub health: NodeHealth,
    pub cores: Vec<CoreMetrics>,
    pub routes: Vec<RouteMetrics>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsBatch {
    pub node_id: NodeId,
    pub boot_id: String,
    pub samples: Vec<MetricRollup>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricRollup {
    /// Minute bucket start, Unix seconds divided by 60.
    pub minute: u64,
    pub scope: String,
    pub key: String,
    pub metric: String,
    pub value: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsAck {
    pub node_id: NodeId,
    pub through_minute: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeHealth {
    pub load1_centi: u32,
    pub mem_used_bytes: u64,
    pub mem_total_bytes: u64,
    pub process_rss_bytes: u64,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreMetrics {
    pub core: String,
    pub running: bool,
    pub sessions: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub drops: u64,
    /// Requests observed since the last sample, where the core exposes them.
    pub requests: u64,
    /// Authentication failures observed in the core log since the last sample.
    pub auth_failures: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteMetrics {
    pub subscription_id: SubscriptionId,
    pub fwmark: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub drops: u64,
}

/// Acknowledgement of the desired state a node has applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStateReport {
    pub node_id: NodeId,
    pub epoch: SessionEpoch,
    pub sampled_at: u64,
    /// Highest policy generation fully applied on the node.
    pub applied_policy_generation: u64,
    /// Highest inbound-set generation fully applied on the node.
    pub applied_inbound_generation: u64,
    /// [`policy_checksum`] of the applied policy, or 0 when none was applied.
    pub policy_checksum: u64,
    /// Last apply failure, cleared by the next successful apply.
    pub last_error: Option<String>,
    /// Duration of the last policy apply, in milliseconds.
    pub apply_ms: u32,
    /// Routes currently pointed at the blackhole table.
    pub blackholed_routes: u32,
    pub capabilities: NodeCapabilities,
}

/// What a node can run. Static for the lifetime of the process.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCapabilities {
    pub protocol_version: u16,
    pub os: String,
    pub arch: String,
    pub kernel_release: String,
    /// Kernel features the node detected, for example `nftables`, `wireguard`.
    pub features: Vec<String>,
    pub cores: Vec<CoreCapability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreCapability {
    pub core: String,
    pub available: bool,
    /// Best-effort version string from the core binary.
    pub version: Option<String>,
}

/// Stable 64-bit fingerprint of a policy's wire encoding.
///
/// FNV-1a over the postcard bytes: deterministic across processes and releases,
/// unlike `DefaultHasher`. Both sides compute it from the same value so a node
/// can prove which policy it applied.
pub fn policy_checksum(policy: &NodePolicy) -> u64 {
    match postcard::to_allocvec(policy) {
        Ok(bytes) => fnv1a(&bytes),
        Err(_) => 0,
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePolicy {
    pub node_id: NodeId,
    pub epoch: SessionEpoch,
    pub generation: u64,
    pub inbounds: Vec<InboundSpec>,
    pub outbounds: Vec<OutboundSpec>,
    pub routes: Vec<PolicyRoute>,
    /// Shared listener groups, keyed by `(inbound, outbound)`.
    #[serde(default)]
    pub groups: Vec<ListenerGroup>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerGroup {
    pub inbound_id: String,
    pub outbound_id: String,
    pub port: u16,
    /// Server address for tunnel protocols; empty for process-global cores.
    #[serde(default)]
    pub address: String,
    /// Kernel mark for process-global cores (Shadowsocks); 0 when unused.
    #[serde(default)]
    pub fwmark: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundSpec {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub enabled: bool,
    /// Protocol-specific egress settings as JSON.
    pub settings: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRoute {
    pub subscription_id: SubscriptionId,
    /// Stable per-subscription kernel mark.
    pub fwmark: u64,
    /// `None` applies to every inbound for the subscription.
    pub inbound_id: Option<String>,
    pub outbound_id: String,
    /// The node must route this mark to the blackhole table instead.
    pub blackhole: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundSet {
    pub node_id: NodeId,
    pub epoch: SessionEpoch,
    pub generation: u64,
    pub inbounds: Vec<InboundSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundSpec {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub enabled: bool,
    /// Protocol-specific interface/listen settings as JSON.
    pub settings: String,
    pub users: Vec<InboundUser>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundUser {
    pub subscription_id: SubscriptionId,
    pub enabled: bool,
    /// Protocol-specific credential material as JSON.
    pub credentials: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeLogBatch {
    pub entries: Vec<NodeLogEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeLogEntry {
    pub level: String,
    pub message: String,
    /// Pre-serialized JSON context. The master parses it when possible.
    pub context: Option<String>,
}

/// Sequenced node diagnostics that require a durable panel acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeIngestBatch {
    pub node_id: NodeId,
    /// Durable spool identity, not a process boot identity. Reused across
    /// process restarts so unacknowledged sequences keep their identity.
    pub boot_id: String,
    pub first_seq: u64,
    pub last_seq: u64,
    pub entries: Vec<NodeLogEntry>,
}

/// How long a node may keep a subscription enabled without a new panel
/// snapshot. `active_until == u64::MAX` means no local expiry is known, and
/// `active_until == 0` means block immediately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub node_id: NodeId,
    pub subscription_id: SubscriptionId,
    /// Matches [`Snapshot::version`]. Older leases are ignored.
    pub version: u64,
    /// Unix seconds at which the node must block until a fresh snapshot/lease
    /// arrives. `u64::MAX` means the panel knows of no local expiry.
    pub active_until: u64,
}

/// Compact, endian-independent IPv4/IPv6 representation for control frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompactIp {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl CompactIp {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::V4(ip.octets()),
            IpAddr::V6(ip) => Self::V6(ip.octets()),
        }
    }

    pub fn to_ip(self) -> IpAddr {
        match self {
            Self::V4(octets) => IpAddr::V4(Ipv4Addr::from(octets)),
            Self::V6(octets) => IpAddr::V6(Ipv6Addr::from(octets)),
        }
    }
}

/// One source-IP access window observed by a node core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessObservationRow {
    pub subscription_id: SubscriptionId,
    pub protocol: String,
    pub ip: CompactIp,
    pub started_at: u64,
    pub ended_at: u64,
    pub bytes: u64,
}

/// A batch of durable observation windows that are identified and replaceable
/// by their natural `(subscription, protocol, ip, started_at)` key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessObservationBatch {
    pub node_id: NodeId,
    pub batch_id: u64,
    pub rows: Vec<AccessObservationRow>,
}

/// Acknowledgement of one observation upload batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessObservationAck {
    pub node_id: NodeId,
    pub batch_id: u64,
    pub accepted: bool,
    pub retry_after_ms: u32,
}

/// Acknowledgement of node diagnostics through `through_seq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeLogAck {
    pub node_id: NodeId,
    pub boot_id: String,
    pub through_seq: u64,
    /// False means the panel is applying backpressure; keep the batch spooled
    /// and retry after `retry_after_ms`.
    pub accepted: bool,
    pub retry_after_ms: u32,
}

/// First message on every connection.
///
/// `auth_token` is a per-node bearer secret. It is transported inside TLS and
/// is redacted from `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub protocol_version: u16,
    pub node_id: NodeId,
    /// New for every connection attempt. Sequences are scoped to it.
    pub epoch: SessionEpoch,
    pub software_version: String,
    pub auth_token: String,
}

impl core::fmt::Debug for Hello {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hello")
            .field("protocol_version", &self.protocol_version)
            .field("node_id", &self.node_id)
            .field("epoch", &self.epoch)
            .field("software_version", &self.software_version)
            .field("auth_token", &"<redacted>")
            .finish()
    }
}

/// Master's acceptance of a [`Hello`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    pub protocol_version: u16,
    pub node_id: NodeId,
    /// Echo of the node's epoch, so a late message from another attempt is
    /// never accepted.
    pub epoch: SessionEpoch,
    /// Master's Unix time in seconds, for diagnostics/skew detection.
    pub master_time: u64,
    pub report_interval_ms: u32,
    pub heartbeat_interval_ms: u32,
}

/// The master has assigned a subscription to this node. An [`Snapshot`]
/// carrying the initial state follows immediately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assign {
    pub subscription_id: SubscriptionId,
    /// Originating request id when this assignment came from an admin action.
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unassign {
    pub subscription_id: SubscriptionId,
    pub reason: UnassignReason,
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnassignReason {
    Expired,
    Revoked,
    Moved,
    Other,
}

/// The master's authoritative view of one subscription for one node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub subscription_id: SubscriptionId,
    pub epoch: SessionEpoch,
    /// Monotonic per subscription. Older or equal versions are ignored by the
    /// node.
    pub version: u64,
    /// Bytes the node may still pass for this subscription. Zero means blocked
    /// (closed window, exhausted quota, or no eligible quota).
    pub remaining_bytes: u64,
    /// Highest report sequence from this node/epoch included in
    /// `remaining_bytes`.
    pub acked_report_seq: u64,
    /// Whether a quota is currently eligible. `remaining_bytes == 0`
    /// already blocks traffic; this is for UI/diagnostics.
    pub enabled: bool,
    /// Originating request id when this snapshot came from an admin action.
    pub request_id: Option<String>,
}

/// A batch of usage reports. One entry per subscription (or several strictly
/// increasing sequences for the same subscription).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub epoch: SessionEpoch,
    pub entries: Vec<ReportEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportEntry {
    pub subscription_id: SubscriptionId,
    /// Per `(node_id, epoch, subscription_id)`, starting at 1.
    pub seq: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub epoch: SessionEpoch,
    pub nonce: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatAck {
    pub nonce: u64,
    pub master_time: u64,
}

/// The master is going away (deploy/restart). The node should finish its
/// current work, close the connection, and reconnect after a jittered delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drain {
    pub epoch: SessionEpoch,
    /// Unix seconds after which the old process will force-close.
    pub deadline: u64,
    /// Maximum reconnect jitter the node should apply.
    pub jitter_ms: u32,
    pub reason: DrainReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DrainReason {
    Upgrade,
    Shutdown,
    Maintenance,
}

/// The master rejected a gap in the report sequence. The node must drop
/// in-flight reports at or below `acked_report_seq` and resend the rest in
/// order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resync {
    pub subscription_id: SubscriptionId,
    pub epoch: SessionEpoch,
    pub acked_report_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorMessage {
    pub code: ErrorCode,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    ProtocolVersion,
    NotRegistered,
    UnknownSubscription,
    StaleEpoch,
    UnexpectedMessage,
    SequenceGap,
    InvalidMessage,
    Internal,
    Unauthorized,
}

impl Message {
    /// Stable message variant name used in diagnostics and test failures.
    pub fn kind(&self) -> &'static str {
        match self {
            Message::Hello(_) => "Hello",
            Message::Welcome(_) => "Welcome",
            Message::Assign(_) => "Assign",
            Message::AssignmentsComplete => "AssignmentsComplete",
            Message::Unassign(_) => "Unassign",
            Message::Snapshot(_) => "Snapshot",
            Message::Report(_) => "Report",
            Message::Heartbeat(_) => "Heartbeat",
            Message::HeartbeatAck(_) => "HeartbeatAck",
            Message::Resync(_) => "Resync",
            Message::Error(_) => "Error",
            Message::Drain(_) => "Drain",
            Message::NodeLog(_) => "NodeLog",
            Message::Inbounds(_) => "Inbounds",
            Message::Policy(_) => "Policy",
            Message::NodeMetrics(_) => "NodeMetrics",
            Message::MetricsBatch(_) => "MetricsBatch",
            Message::MetricsAck(_) => "MetricsAck",
            Message::NodeState(_) => "NodeState",
            Message::IngestReady => "IngestReady",
            Message::NodeIngest(_) => "NodeIngest",
            Message::NodeLogAck(_) => "NodeLogAck",
            Message::Lease(_) => "Lease",
            Message::ReplicaReady => "ReplicaReady",
            Message::ReplicaHello(_) => "ReplicaHello",
            Message::ReplicaManifest(_) => "ReplicaManifest",
            Message::ReplicaChunk(_) => "ReplicaChunk",
            Message::ReplicaAck(_) => "ReplicaAck",
            Message::ReplicaDelta(_) => "ReplicaDelta",
            Message::ReplicaLease(_) => "ReplicaLease",
            Message::ReplicaManifestV2(_) => "ReplicaManifestV2",
            Message::ReplicaDeltaV2(_) => "ReplicaDeltaV2",
            Message::ObservationReady => "ObservationReady",
            Message::AccessObservations(_) => "AccessObservations",
            Message::AccessObservationAck(_) => "AccessObservationAck",
            Message::UpdateReady => "UpdateReady",
            Message::NodeUpdate(_) => "NodeUpdate",
            Message::NodeUpdateProgress(_) => "NodeUpdateProgress",
        }
    }

    /// Construct a protocol error message.
    pub fn error(code: ErrorCode, detail: impl Into<String>) -> Self {
        Message::Error(ErrorMessage {
            code,
            detail: detail.into(),
        })
    }

    /// Semantic limits and cross-reference invariants checked after decoding.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let request_id_too_long =
            |id: &Option<String>| id.as_ref().is_some_and(|id| id.len() > MAX_STRING_BYTES);
        match self {
            Message::Hello(hello) => {
                if hello.software_version.len() > MAX_STRING_BYTES
                    || hello.auth_token.len() > MAX_STRING_BYTES
                {
                    Err(ProtocolError::InvalidMessage("hello fields too long"))
                } else {
                    Ok(())
                }
            }
            Message::Welcome(_)
            | Message::AssignmentsComplete
            | Message::Drain(_)
            | Message::Heartbeat(_)
            | Message::HeartbeatAck(_)
            | Message::MetricsAck(_)
            | Message::IngestReady
            | Message::ReplicaReady
            | Message::ObservationReady
            | Message::UpdateReady => Ok(()),
            Message::NodeUpdate(command) => validate_node_update_command(command),
            Message::NodeUpdateProgress(progress) => validate_node_update_progress(progress),
            Message::Assign(assign) => {
                if request_id_too_long(&assign.request_id) {
                    Err(ProtocolError::InvalidMessage("assign request id too long"))
                } else {
                    Ok(())
                }
            }
            Message::Unassign(unassign) => {
                if request_id_too_long(&unassign.request_id) {
                    Err(ProtocolError::InvalidMessage(
                        "unassign request id too long",
                    ))
                } else {
                    Ok(())
                }
            }
            Message::Snapshot(snapshot) => {
                if request_id_too_long(&snapshot.request_id) {
                    Err(ProtocolError::InvalidMessage(
                        "snapshot request id too long",
                    ))
                } else {
                    Ok(())
                }
            }
            Message::Lease(_) | Message::Resync(_) => Ok(()),
            Message::Report(report) => {
                if report.entries.len() > MAX_REPORTS_PER_MESSAGE {
                    Err(ProtocolError::TooManyReports(report.entries.len()))
                } else {
                    validate_report_entries(&report.entries)
                }
            }
            Message::Error(error) => {
                if error.detail.len() > MAX_STRING_BYTES {
                    Err(ProtocolError::InvalidMessage("error detail too long"))
                } else {
                    Ok(())
                }
            }
            Message::NodeLog(batch) => {
                if batch.entries.len() > MAX_LOG_ENTRIES_PER_MESSAGE
                    || batch.entries.iter().any(node_log_entry_too_large)
                {
                    Err(ProtocolError::InvalidMessage("invalid node log batch"))
                } else {
                    Ok(())
                }
            }
            Message::NodeIngest(batch) => {
                let max_seq = i64::MAX as u64;
                if batch.entries.is_empty()
                    || batch.entries.len() > MAX_LOG_ENTRIES_PER_MESSAGE
                    || batch.boot_id.is_empty()
                    || batch.boot_id.len() > MAX_STRING_BYTES
                    || batch.first_seq > max_seq
                    || batch.last_seq > max_seq
                    || batch.last_seq < batch.first_seq
                    || batch.last_seq - batch.first_seq != batch.entries.len() as u64 - 1
                    || batch.entries.iter().any(node_log_entry_too_large)
                {
                    Err(ProtocolError::InvalidMessage("invalid node ingest batch"))
                } else {
                    Ok(())
                }
            }
            Message::NodeLogAck(ack) => {
                if ack.boot_id.len() > MAX_STRING_BYTES || ack.retry_after_ms > MAX_INGEST_RETRY_MS
                {
                    Err(ProtocolError::InvalidMessage("invalid node log ack"))
                } else {
                    Ok(())
                }
            }
            Message::Inbounds(set) => validate_inbound_set(set),
            Message::Policy(policy) => validate_node_policy(policy),
            Message::NodeMetrics(metrics) => validate_node_metrics(metrics),
            Message::NodeState(state) => validate_node_state(state),
            Message::MetricsBatch(batch) => {
                if batch.boot_id.is_empty()
                    || batch.boot_id.len() > MAX_STRING_BYTES
                    || batch.samples.len() > MAX_METRICS_BATCH
                    || batch.samples.iter().any(|sample| {
                        sample.scope.len() > MAX_STRING_BYTES
                            || sample.key.len() > MAX_STRING_BYTES
                            || sample.metric.len() > MAX_STRING_BYTES
                    })
                {
                    Err(ProtocolError::InvalidMessage("metrics batch too large"))
                } else {
                    Ok(())
                }
            }
            Message::AccessObservations(batch) => {
                let mut keys = std::collections::BTreeSet::new();
                if batch.rows.is_empty()
                    || batch.rows.len() > MAX_ACCESS_WINDOWS
                    || batch.rows.iter().any(|row| {
                        row.protocol.is_empty()
                            || row.protocol.len() > MAX_STRING_BYTES
                            || row.protocol.chars().any(|ch| ch.is_control())
                            || row.started_at > row.ended_at
                            || !keys.insert((
                                row.subscription_id,
                                row.protocol.as_str(),
                                match row.ip {
                                    CompactIp::V4(octets) => (4u8, octets.to_vec()),
                                    CompactIp::V6(octets) => (6u8, octets.to_vec()),
                                },
                                row.started_at,
                            ))
                    })
                {
                    Err(ProtocolError::InvalidMessage(
                        "invalid access observation batch",
                    ))
                } else {
                    Ok(())
                }
            }
            Message::AccessObservationAck(ack) => {
                if ack.retry_after_ms > MAX_INGEST_RETRY_MS {
                    Err(ProtocolError::InvalidMessage(
                        "invalid access observation ack",
                    ))
                } else {
                    Ok(())
                }
            }
            Message::ReplicaHello(hello) => {
                if (hello.resume_generation == 0 && hello.resume_offset != 0)
                    || hello.resume_offset > crate::replica::MAX_SNAPSHOT_BYTES
                {
                    Err(ProtocolError::InvalidMessage("invalid replica hello"))
                } else {
                    Ok(())
                }
            }
            Message::ReplicaManifest(manifest) => validate_replica_manifest_parts(
                manifest.generation,
                manifest.total_bytes,
                manifest.min_generation,
                manifest.resume_offset,
                &manifest.sha256,
                &manifest.upstream_url,
            ),
            Message::ReplicaManifestV2(manifest) => {
                validate_replica_manifest_parts(
                    manifest.generation,
                    manifest.total_bytes,
                    manifest.min_generation,
                    manifest.resume_offset,
                    &manifest.sha256,
                    &manifest.upstream_url,
                )?;
                validate_replica_contract(manifest.contract)
            }
            Message::ReplicaChunk(chunk) => {
                if chunk.data.is_empty()
                    || chunk.data.len() > crate::replica::MAX_CHUNK_BYTES
                    || chunk
                        .offset
                        .checked_add(chunk.data.len() as u64)
                        .is_none_or(|end| end > crate::replica::MAX_SNAPSHOT_BYTES)
                {
                    Err(ProtocolError::InvalidMessage("invalid replica chunk"))
                } else {
                    Ok(())
                }
            }
            Message::ReplicaAck(ack) => {
                if ack.next_offset > crate::replica::MAX_SNAPSHOT_BYTES {
                    Err(ProtocolError::InvalidMessage(
                        "invalid replica acknowledgement",
                    ))
                } else {
                    Ok(())
                }
            }
            Message::ReplicaDelta(delta) => validate_replica_delta(delta),
            Message::ReplicaDeltaV2(delta) => {
                validate_replica_contract(delta.contract)?;
                validate_replica_delta_parts(&ReplicaDeltaParts {
                    from_generation: delta.from_generation,
                    generation: delta.generation,
                    min_generation: delta.min_generation,
                    upstream_url: &delta.upstream_url,
                    templates: &delta.templates,
                    pages: &delta.pages,
                    subscriptions: &delta.subscriptions,
                    deletes: &delta.deletes,
                })
            }
            Message::ReplicaLease(lease) => {
                if lease.min_generation > lease.generation
                    || replica_url_invalid(&lease.upstream_url)
                {
                    Err(ProtocolError::InvalidMessage("invalid replica lease"))
                } else {
                    Ok(())
                }
            }
        }
    }
}

fn node_log_entry_too_large(entry: &NodeLogEntry) -> bool {
    entry.level.len() > MAX_STRING_BYTES
        || entry.message.len() > MAX_LOG_MESSAGE_BYTES
        || entry
            .context
            .as_ref()
            .is_some_and(|context| context.len() > MAX_LOG_MESSAGE_BYTES)
}

fn validate_node_update_command(command: &NodeUpdateCommand) -> Result<(), ProtocolError> {
    let url_ok = (command.download_url.starts_with("https://")
        || command.download_url.starts_with("http://"))
        && command.download_url.len() <= MAX_UPDATE_URL_BYTES
        && !command
            .download_url
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace());
    let checksum_ok = command.checksum_sha256.len() == 64
        && command
            .checksum_sha256
            .chars()
            .all(|ch| ch.is_ascii_hexdigit());
    let fields_ok = !command.target_version.is_empty()
        && command.target_version.len() <= MAX_STRING_BYTES
        && !command.tag.is_empty()
        && command.tag.len() <= MAX_STRING_BYTES
        && !command.asset_name.is_empty()
        && command.asset_name.len() <= MAX_STRING_BYTES
        && !command
            .asset_name
            .chars()
            .any(|ch| ch.is_control() || ch == '/')
        && command
            .size
            .is_none_or(|size| size <= MAX_UPDATE_ASSET_BYTES);
    if !url_ok || !checksum_ok || !fields_ok {
        return Err(ProtocolError::InvalidMessage("invalid node update command"));
    }
    Ok(())
}

fn validate_node_update_progress(progress: &NodeUpdateProgress) -> Result<(), ProtocolError> {
    let status_ok = matches!(
        progress.status.as_str(),
        "queued"
            | "preparing"
            | "downloading"
            | "verifying"
            | "installing"
            | "restarting"
            | "completed"
            | "failed"
    );
    let text_ok = progress
        .message
        .as_ref()
        .is_none_or(|text| text.len() <= MAX_UPDATE_MESSAGE_BYTES)
        && progress
            .error
            .as_ref()
            .is_none_or(|text| text.len() <= MAX_UPDATE_MESSAGE_BYTES);
    if !status_ok || progress.progress > 100 || !text_ok {
        return Err(ProtocolError::InvalidMessage(
            "invalid node update progress",
        ));
    }
    Ok(())
}

fn inbound_spec_too_large(inbound: &InboundSpec) -> bool {
    inbound.id.len() > MAX_STRING_BYTES
        || inbound.name.len() > MAX_STRING_BYTES
        || inbound.protocol.len() > MAX_STRING_BYTES
        || inbound.settings.len() > MAX_INBOUND_SETTINGS_BYTES
        || inbound.users.len() > MAX_USERS_PER_INBOUND
        || inbound
            .users
            .iter()
            .any(|user| user.credentials.len() > MAX_INBOUND_CREDENTIALS_BYTES)
}

fn replica_url_invalid(url: &str) -> bool {
    url.len() > MAX_REPLICA_URL_BYTES || url.chars().any(|ch| ch.is_control() || ch.is_whitespace())
}

fn validate_inbound_specs(inbounds: &[InboundSpec]) -> Result<(), ProtocolError> {
    let mut ids = std::collections::BTreeSet::new();
    for inbound in inbounds {
        if inbound_spec_too_large(inbound) {
            return Err(ProtocolError::InvalidMessage("inbound spec too large"));
        }
        if !ids.insert(inbound.id.as_str()) {
            return Err(ProtocolError::InvalidMessage("duplicate inbound id"));
        }
        let mut users = std::collections::BTreeSet::new();
        for user in &inbound.users {
            if !users.insert(user.subscription_id) {
                return Err(ProtocolError::InvalidMessage("duplicate inbound user"));
            }
        }
    }
    Ok(())
}

fn validate_inbound_set(set: &InboundSet) -> Result<(), ProtocolError> {
    if set.inbounds.len() > MAX_INBOUNDS_PER_SET {
        return Err(ProtocolError::InvalidMessage("inbound set too large"));
    }
    validate_inbound_specs(&set.inbounds)
}

fn validate_node_policy(policy: &NodePolicy) -> Result<(), ProtocolError> {
    if policy.inbounds.len() > MAX_INBOUNDS_PER_SET
        || policy.outbounds.len() > MAX_OUTBOUNDS_PER_SET
        || policy.routes.len() > MAX_ROUTES_PER_SET
        || policy.groups.len() > MAX_LISTENER_GROUPS_PER_SET
    {
        return Err(ProtocolError::InvalidMessage("node policy too large"));
    }
    validate_inbound_specs(&policy.inbounds)?;
    let mut outbound_ids = std::collections::BTreeSet::new();
    for outbound in &policy.outbounds {
        if outbound.id.len() > MAX_STRING_BYTES
            || outbound.name.len() > MAX_STRING_BYTES
            || outbound.protocol.len() > MAX_STRING_BYTES
            || outbound.settings.len() > MAX_OUTBOUND_SETTINGS_BYTES
        {
            return Err(ProtocolError::InvalidMessage("node policy too large"));
        }
        if !outbound_ids.insert(outbound.id.as_str()) {
            return Err(ProtocolError::InvalidMessage("duplicate outbound id"));
        }
    }
    let inbound_ids: std::collections::BTreeSet<&str> = policy
        .inbounds
        .iter()
        .map(|inbound| inbound.id.as_str())
        .collect();
    let mut route_keys = std::collections::BTreeSet::new();
    for route in &policy.routes {
        if route
            .inbound_id
            .as_ref()
            .is_some_and(|id| id.len() > MAX_STRING_BYTES)
            || route.outbound_id.len() > MAX_STRING_BYTES
        {
            return Err(ProtocolError::InvalidMessage("node policy too large"));
        }
        if !route_keys.insert((route.subscription_id, route.inbound_id.as_deref())) {
            return Err(ProtocolError::InvalidMessage("duplicate policy route"));
        }
        if let Some(inbound_id) = route.inbound_id.as_deref()
            && !inbound_ids.contains(inbound_id)
        {
            return Err(ProtocolError::InvalidMessage(
                "policy route references unknown inbound",
            ));
        }
        if !route.blackhole && !outbound_ids.contains(route.outbound_id.as_str()) {
            return Err(ProtocolError::InvalidMessage(
                "policy route references unknown outbound",
            ));
        }
    }
    let mut group_keys = std::collections::BTreeSet::new();
    let mut ports = std::collections::BTreeSet::new();
    let mut addresses = std::collections::BTreeSet::new();
    let mut marks = std::collections::BTreeSet::new();
    for group in &policy.groups {
        if group.inbound_id.len() > MAX_STRING_BYTES
            || group.outbound_id.len() > MAX_STRING_BYTES
            || group.address.len() > MAX_STRING_BYTES
        {
            return Err(ProtocolError::InvalidMessage("node policy too large"));
        }
        if group.port == 0 {
            return Err(ProtocolError::InvalidMessage("invalid listener group port"));
        }
        if !group_keys.insert((group.inbound_id.as_str(), group.outbound_id.as_str())) {
            return Err(ProtocolError::InvalidMessage("duplicate listener group"));
        }
        if !ports.insert(group.port) {
            return Err(ProtocolError::InvalidMessage(
                "duplicate listener group port",
            ));
        }
        if !group.address.is_empty() && !addresses.insert(group.address.as_str()) {
            return Err(ProtocolError::InvalidMessage(
                "duplicate listener group address",
            ));
        }
        if group.fwmark != 0 && !marks.insert(group.fwmark) {
            return Err(ProtocolError::InvalidMessage(
                "duplicate listener group fwmark",
            ));
        }
        if !inbound_ids.contains(group.inbound_id.as_str()) {
            return Err(ProtocolError::InvalidMessage(
                "listener group references unknown inbound",
            ));
        }
        if !outbound_ids.contains(group.outbound_id.as_str()) {
            return Err(ProtocolError::InvalidMessage(
                "listener group references unknown outbound",
            ));
        }
    }
    Ok(())
}

fn validate_replica_contract(
    contract: crate::replica::ReplicaContract,
) -> Result<(), ProtocolError> {
    contract
        .validate()
        .map_err(|_| ProtocolError::InvalidMessage("invalid replica contract"))?;
    if contract.protocol_version != crate::replica::REPLICA_PROTOCOL_VERSION {
        return Err(ProtocolError::InvalidMessage(
            "replica contract version mismatch",
        ));
    }
    Ok(())
}

fn validate_replica_manifest_parts(
    generation: u64,
    total_bytes: u64,
    min_generation: u64,
    resume_offset: u64,
    sha256: &str,
    upstream_url: &str,
) -> Result<(), ProtocolError> {
    if total_bytes == 0
        || total_bytes > crate::replica::MAX_SNAPSHOT_BYTES
        || resume_offset > total_bytes
        || min_generation > generation
        || !crate::replica::valid_sha256_hex(sha256)
        || replica_url_invalid(upstream_url)
    {
        return Err(ProtocolError::InvalidMessage("invalid replica manifest"));
    }
    Ok(())
}

struct ReplicaDeltaParts<'a> {
    from_generation: u64,
    generation: u64,
    min_generation: u64,
    upstream_url: &'a str,
    templates: &'a [crate::replica::ReplicaTemplate],
    pages: &'a [crate::replica::ReplicaPage],
    subscriptions: &'a [crate::replica::ReplicaSubscription],
    deletes: &'a [u64],
}

fn validate_replica_delta(delta: &crate::replica::ReplicaDelta) -> Result<(), ProtocolError> {
    validate_replica_delta_parts(&ReplicaDeltaParts {
        from_generation: delta.from_generation,
        generation: delta.generation,
        min_generation: delta.min_generation,
        upstream_url: &delta.upstream_url,
        templates: &delta.templates,
        pages: &delta.pages,
        subscriptions: &delta.subscriptions,
        deletes: &delta.deletes,
    })
}

fn validate_replica_delta_parts(delta: &ReplicaDeltaParts<'_>) -> Result<(), ProtocolError> {
    if delta.from_generation >= delta.generation
        || delta.min_generation > delta.generation
        || delta.templates.len() > crate::replica::MAX_DELTA_TEMPLATES
        || delta.pages.len() > crate::replica::MAX_DELTA_PAGES
        || delta.subscriptions.len() > crate::replica::MAX_DELTA_SUBSCRIPTIONS
        || delta.deletes.len() > crate::replica::MAX_DELTA_DELETES
        || replica_url_invalid(delta.upstream_url)
    {
        return Err(ProtocolError::InvalidMessage("invalid replica delta"));
    }
    let mut template_ids = std::collections::BTreeSet::new();
    for template in delta.templates {
        if template.template_id.len() > MAX_STRING_BYTES
            || template.name.len() > MAX_STRING_BYTES
            || template.content.len() > crate::subscription_render::MAX_TEMPLATE_BYTES
        {
            return Err(ProtocolError::InvalidMessage("invalid replica delta"));
        }
        if !template_ids.insert(template.template_id.as_str()) {
            return Err(ProtocolError::InvalidMessage("duplicate replica template"));
        }
    }
    let mut page_users = std::collections::BTreeSet::new();
    for page in delta.pages {
        if page.settings.len() > crate::replica::MAX_RECORD_BYTES
            || page
                .template_id
                .as_ref()
                .is_some_and(|id| id.len() > MAX_STRING_BYTES)
        {
            return Err(ProtocolError::InvalidMessage("invalid replica delta"));
        }
        if !page_users.insert(page.user_id) {
            return Err(ProtocolError::InvalidMessage("duplicate replica page"));
        }
    }
    let mut subscription_ids = std::collections::BTreeSet::new();
    let mut token_hashes = std::collections::BTreeSet::new();
    for subscription in delta.subscriptions {
        if !crate::replica::valid_sha256_hex(&subscription.token_hash)
            || subscription
                .name
                .as_ref()
                .is_some_and(|name| name.len() > MAX_STRING_BYTES)
            || subscription
                .access_group_id
                .as_ref()
                .is_some_and(|id| id.len() > MAX_STRING_BYTES)
            || subscription.access_group_name.len() > MAX_STRING_BYTES
            || subscription.access_group_description.len() > crate::replica::MAX_RECORD_BYTES
        {
            return Err(ProtocolError::InvalidMessage("invalid replica delta"));
        }
        if !subscription_ids.insert(subscription.subscription_id)
            || !token_hashes.insert(subscription.token_hash.as_str())
        {
            return Err(ProtocolError::InvalidMessage(
                "duplicate replica subscription",
            ));
        }
    }
    let mut deletes = std::collections::BTreeSet::new();
    for subscription_id in delta.deletes {
        if !deletes.insert(*subscription_id) {
            return Err(ProtocolError::InvalidMessage("duplicate replica delete"));
        }
        if subscription_ids.contains(subscription_id) {
            return Err(ProtocolError::InvalidMessage(
                "replica delete overlaps subscription",
            ));
        }
    }
    Ok(())
}

fn validate_report_entries(entries: &[ReportEntry]) -> Result<(), ProtocolError> {
    let mut last = std::collections::BTreeMap::new();
    for entry in entries {
        if entry.seq == 0 {
            return Err(ProtocolError::InvalidMessage(
                "report sequence must start at 1",
            ));
        }
        if let Some(previous) = last.get(&entry.subscription_id)
            && entry.seq <= *previous
        {
            return Err(ProtocolError::InvalidMessage(
                "report entries must be strictly ordered per subscription",
            ));
        }
        last.insert(entry.subscription_id, entry.seq);
    }
    Ok(())
}

fn validate_node_metrics(metrics: &NodeMetrics) -> Result<(), ProtocolError> {
    if metrics.boot_id.len() > MAX_STRING_BYTES
        || metrics.cores.len() > MAX_CORE_METRICS
        || metrics.routes.len() > MAX_ROUTE_METRICS
        || metrics
            .cores
            .iter()
            .any(|core| core.core.is_empty() || core.core.len() > MAX_STRING_BYTES)
    {
        return Err(ProtocolError::InvalidMessage("node metrics too large"));
    }
    let mut cores = std::collections::BTreeSet::new();
    for core in &metrics.cores {
        if !cores.insert(core.core.as_str()) {
            return Err(ProtocolError::InvalidMessage("duplicate core metrics"));
        }
    }
    let mut routes = std::collections::BTreeSet::new();
    for route in &metrics.routes {
        if route.fwmark == 0 {
            return Err(ProtocolError::InvalidMessage("route metric fwmark is zero"));
        }
        if !routes.insert((route.subscription_id, route.fwmark)) {
            return Err(ProtocolError::InvalidMessage("duplicate route metrics"));
        }
    }
    Ok(())
}

fn validate_node_state(state: &NodeStateReport) -> Result<(), ProtocolError> {
    if state.capabilities.protocol_version != PROTOCOL_VERSION {
        return Err(ProtocolError::InvalidMessage(
            "node state protocol version mismatch",
        ));
    }
    if state.capabilities.cores.len() > MAX_CORE_CAPABILITIES
        || state.capabilities.features.len() > MAX_NODE_FEATURES
        || state
            .last_error
            .as_ref()
            .is_some_and(|error| error.len() > MAX_STRING_BYTES)
        || state.capabilities.os.len() > MAX_STRING_BYTES
        || state.capabilities.arch.len() > MAX_STRING_BYTES
        || state.capabilities.kernel_release.len() > MAX_STRING_BYTES
        || state.capabilities.cores.iter().any(|core| {
            core.core.is_empty()
                || core.core.len() > MAX_STRING_BYTES
                || core
                    .version
                    .as_ref()
                    .is_some_and(|version| version.len() > MAX_STRING_BYTES)
        })
        || state
            .capabilities
            .features
            .iter()
            .any(|feature| feature.len() > MAX_STRING_BYTES)
    {
        return Err(ProtocolError::InvalidMessage("node state too large"));
    }
    let mut cores = std::collections::BTreeSet::new();
    for core in &state.capabilities.cores {
        if !cores.insert(core.core.as_str()) {
            return Err(ProtocolError::InvalidMessage(
                "duplicate node capability core",
            ));
        }
    }
    let mut features = std::collections::BTreeSet::new();
    for feature in &state.capabilities.features {
        if !features.insert(feature.as_str()) {
            return Err(ProtocolError::InvalidMessage(
                "duplicate node capability feature",
            ));
        }
    }
    if state.applied_policy_generation == 0 && state.policy_checksum != 0 {
        return Err(ProtocolError::InvalidMessage(
            "policy checksum present without an applied policy",
        ));
    }
    if state.applied_policy_generation > 0
        && state.last_error.is_none()
        && state.policy_checksum == 0
    {
        return Err(ProtocolError::InvalidMessage(
            "applied policy is missing its checksum",
        ));
    }
    Ok(())
}

/// Encode one message. The caller is responsible for framing it.
pub fn encode(message: &Message) -> Result<Vec<u8>, ProtocolError> {
    let bytes = postcard::to_stdvec(message)?;
    if bytes.is_empty() {
        return Err(ProtocolError::EmptyFrame);
    }
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge(bytes.len()));
    }
    Ok(bytes)
}

/// Decode one message payload and enforce semantic limits.
pub fn decode(bytes: &[u8]) -> Result<Message, ProtocolError> {
    if bytes.is_empty() {
        return Err(ProtocolError::EmptyFrame);
    }
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge(bytes.len()));
    }
    let message: Message = postcard::from_bytes(bytes)?;
    message.validate()?;
    Ok(message)
}

#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error("frame is too large: {0} bytes")]
    FrameTooLarge(usize),
    #[error("frame is empty")]
    EmptyFrame,
    #[error("frame ended in the middle of a message")]
    TruncatedFrame,
    #[error("report contains too many entries: {0}")]
    TooManyReports(usize),
    #[error("invalid message: {0}")]
    InvalidMessage(&'static str),
    #[error("codec error: {0}")]
    Codec(#[from] postcard::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
}

#[cfg(test)]
mod tests;
