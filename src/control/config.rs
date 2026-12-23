//! Shared master-side control configuration.

use crate::control::node::{DEFAULT_HEARTBEAT_INTERVAL_MS, DEFAULT_REPORT_INTERVAL_MS};
use crate::control::protocol::PROTOCOL_VERSION;

#[derive(Debug, Clone)]
pub struct MasterConfig {
    pub protocol_version: u16,
    pub report_interval_ms: u32,
    pub heartbeat_interval_ms: u32,
    pub max_subscriptions_per_node: usize,
    /// Reject `Hello` unless the TLS peer certificate and per-node token
    /// match the Postgres node record. Tests may disable this explicitly.
    pub require_node_auth: bool,
    /// Public panel URL replicated nodes use for config links.
    pub public_url: String,
}

impl Default for MasterConfig {
    fn default() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            report_interval_ms: DEFAULT_REPORT_INTERVAL_MS,
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            max_subscriptions_per_node: 100_000,
            require_node_auth: true,
            public_url: String::new(),
        }
    }
}

#[cfg(test)]
impl MasterConfig {
    /// Validate interval and protocol fields shared with the test hub.
    fn validation_error(&self) -> Option<&'static str> {
        use crate::control::node::{
            MAX_HEARTBEAT_INTERVAL_MS, MAX_REPORT_INTERVAL_MS, MIN_HEARTBEAT_INTERVAL_MS,
            MIN_REPORT_INTERVAL_MS,
        };
        if self.protocol_version != PROTOCOL_VERSION {
            return Some("protocol_version must match PROTOCOL_VERSION");
        }
        if !(MIN_REPORT_INTERVAL_MS..=MAX_REPORT_INTERVAL_MS).contains(&self.report_interval_ms) {
            return Some("report interval out of range");
        }
        if !(MIN_HEARTBEAT_INTERVAL_MS..=MAX_HEARTBEAT_INTERVAL_MS)
            .contains(&self.heartbeat_interval_ms)
        {
            return Some("heartbeat interval out of range");
        }
        if self.max_subscriptions_per_node == 0 {
            return Some("max_subscriptions_per_node must be positive");
        }
        None
    }
}

#[cfg(test)]
pub(super) fn validate_master_config(
    config: &MasterConfig,
) -> Result<(), crate::control::master::MasterError> {
    config
        .validation_error()
        .map(crate::control::master::MasterError::InvalidConfig)
        .map_or(Ok(()), Err)
}
