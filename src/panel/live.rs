//! In-memory live metrics for the panel.
//!
//! Nodes send cumulative counters about once per second. The master keeps a
//! short ring per node, derives throughput from consecutive samples, and serves
//! the result to the fleet view without touching Postgres.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::control::{NodeId, NodeMetrics, NodeStateReport};
use serde::Serialize;

/// Ten minutes of one-second samples.
const RING_CAPACITY: usize = 600;
/// A node without a sample for this long is shown as offline.
const OFFLINE_AFTER_SECS: u64 = 5;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct LivePoint {
    pub at: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub drops: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveNode {
    pub node_id: NodeId,
    pub online: bool,
    pub updated_at: u64,
    pub boot_id: String,
    pub seq: u64,
    pub health: crate::control::NodeHealth,
    pub latest: LivePoint,
    pub history: Vec<LivePoint>,
    pub cores: Vec<crate::control::CoreMetrics>,
    pub routes: Vec<crate::control::RouteMetrics>,
    /// Last applied-state acknowledgement from the node.
    pub state: Option<NodeStateReport>,
    /// Generation the master last sent, when it has sent a policy.
    pub expected_policy_generation: Option<u64>,
    /// `Some(true)` when the node applied the generation and checksum the
    /// master last sent. `None` until the master has sent a policy.
    pub policy_matches: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveSnapshot {
    pub generated_at: u64,
    pub nodes: Vec<LiveNode>,
}

#[derive(Clone, Default)]
pub struct LiveMetrics {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Default)]
struct Inner {
    nodes: BTreeMap<NodeId, NodeLive>,
}

#[derive(Default)]
struct NodeLive {
    latest: Option<NodeMetrics>,
    updated_at: u64,
    point: LivePoint,
    history: VecDeque<LivePoint>,
    state: Option<NodeStateReport>,
    state_at: u64,
    expected: Option<(u64, u64)>,
}

impl LiveMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one cumulative sample and derive throughput since the previous
    /// sample for the same boot.
    pub fn publish(&self, metrics: NodeMetrics, now: u64) {
        let mut inner = self.inner.lock().expect("live metrics poisoned");
        let point = match inner.nodes.get(&metrics.node_id) {
            Some(previous) => derive_point(previous.latest.as_ref(), &metrics),
            None => {
                let (rx_bytes, tx_bytes, drops) = totals(&metrics);
                LivePoint {
                    at: metrics.sampled_at,
                    rx_bytes,
                    tx_bytes,
                    drops,
                    ..LivePoint::default()
                }
            }
        };
        let entry = inner.nodes.entry(metrics.node_id).or_default();
        entry.latest = Some(metrics);
        entry.updated_at = now;
        entry.point = point;
        if entry.history.len() >= RING_CAPACITY {
            entry.history.pop_front();
        }
        entry.history.push_back(point);
    }

    /// Record the desired-state acknowledgement sent by a node.
    pub fn publish_state(&self, state: NodeStateReport, now: u64) {
        let mut inner = self.inner.lock().expect("live metrics poisoned");
        let entry = inner.nodes.entry(state.node_id).or_default();
        entry.state = Some(state);
        entry.state_at = now;
    }

    /// Generation and checksum the master last sent to a node.
    pub fn expected_policy(&self, node_id: NodeId) -> Option<(u64, u64)> {
        self.inner
            .lock()
            .expect("live metrics poisoned")
            .nodes
            .get(&node_id)
            .and_then(|node| node.expected)
    }

    /// Remember the policy generation and checksum the master last sent.
    pub fn expect_policy(&self, node_id: NodeId, generation: u64, checksum: u64) {
        let mut inner = self.inner.lock().expect("live metrics poisoned");
        let entry = inner.nodes.entry(node_id).or_default();
        entry.expected = Some((generation, checksum));
    }

    pub fn snapshot(&self) -> LiveSnapshot {
        let now = now_secs();
        let inner = self.inner.lock().expect("live metrics poisoned");
        let nodes = inner
            .nodes
            .iter()
            .map(|(node_id, node)| {
                let latest = node.latest.as_ref();
                let last_seen = node.updated_at.max(node.state_at);
                LiveNode {
                    node_id: *node_id,
                    online: now.saturating_sub(last_seen) <= OFFLINE_AFTER_SECS,
                    updated_at: last_seen,
                    boot_id: latest
                        .map(|metrics| metrics.boot_id.clone())
                        .unwrap_or_default(),
                    seq: latest.map(|metrics| metrics.seq).unwrap_or(0),
                    health: latest
                        .map(|metrics| metrics.health.clone())
                        .unwrap_or_default(),
                    latest: node.point,
                    history: node.history.iter().copied().collect(),
                    cores: latest
                        .map(|metrics| metrics.cores.clone())
                        .unwrap_or_default(),
                    routes: latest
                        .map(|metrics| metrics.routes.clone())
                        .unwrap_or_default(),
                    state: node.state.clone(),
                    expected_policy_generation: node.expected.map(|(generation, _)| generation),
                    policy_matches: node.expected.map(|(generation, checksum)| {
                        node.state.as_ref().is_some_and(|state| {
                            state.applied_policy_generation == generation
                                && state.policy_checksum == checksum
                        })
                    }),
                }
            })
            .collect();
        LiveSnapshot {
            generated_at: now,
            nodes,
        }
    }

    pub fn node(&self, node_id: NodeId) -> Option<LiveNode> {
        self.snapshot()
            .nodes
            .into_iter()
            .find(|node| node.node_id == node_id)
    }

    pub fn forget(&self, node_id: NodeId) {
        self.inner
            .lock()
            .expect("live metrics poisoned")
            .nodes
            .remove(&node_id);
    }
}

fn derive_point(previous: Option<&NodeMetrics>, metrics: &NodeMetrics) -> LivePoint {
    let (rx_bytes, tx_bytes, drops) = totals(metrics);
    let at = metrics.sampled_at;
    let Some(previous_metrics) = previous else {
        return LivePoint {
            at,
            rx_bytes,
            tx_bytes,
            drops,
            ..LivePoint::default()
        };
    };
    if previous_metrics.boot_id != metrics.boot_id {
        return LivePoint {
            at,
            rx_bytes,
            tx_bytes,
            drops,
            ..LivePoint::default()
        };
    }
    let elapsed = at.saturating_sub(previous_metrics.sampled_at);
    if elapsed == 0 {
        return LivePoint {
            at,
            rx_bytes,
            tx_bytes,
            drops,
            ..LivePoint::default()
        };
    }
    let previous_totals = totals(previous_metrics);
    LivePoint {
        at,
        rx_bps: rx_bytes.saturating_sub(previous_totals.0) / elapsed,
        tx_bps: tx_bytes.saturating_sub(previous_totals.1) / elapsed,
        rx_bytes,
        tx_bytes,
        drops,
    }
}

fn totals(metrics: &NodeMetrics) -> (u64, u64, u64) {
    metrics
        .routes
        .iter()
        .fold((0u64, 0u64, 0u64), |(rx, tx, drops), route| {
            (
                rx.saturating_add(route.rx_bytes),
                tx.saturating_add(route.tx_bytes),
                drops.saturating_add(route.drops),
            )
        })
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
    use crate::control::{NodeHealth, RouteMetrics};

    fn metrics(boot_id: &str, at: u64, rx: u64, tx: u64, drops: u64) -> NodeMetrics {
        NodeMetrics {
            node_id: crate::id::Id::from(7u128),
            epoch: 1,
            boot_id: boot_id.into(),
            seq: at,
            sampled_at: at,
            health: NodeHealth {
                load1_centi: 1,
                mem_used_bytes: 2,
                mem_total_bytes: 3,
                process_rss_bytes: 4,
                uptime_secs: 5,
            },
            cores: vec![],
            routes: vec![RouteMetrics {
                subscription_id: 42,
                fwmark: 1000,
                rx_bytes: rx,
                tx_bytes: tx,
                rx_packets: 0,
                tx_packets: 0,
                drops,
            }],
        }
    }

    fn state(generation: u64, checksum: u64) -> NodeStateReport {
        NodeStateReport {
            node_id: crate::id::Id::from(7u128),
            epoch: 1,
            sampled_at: 100,
            applied_policy_generation: generation,
            applied_inbound_generation: 0,
            policy_checksum: checksum,
            last_error: None,
            apply_ms: 0,
            blackholed_routes: 0,
            capabilities: crate::control::NodeCapabilities::default(),
        }
    }

    #[test]
    fn applied_state_drives_convergence() {
        let live = LiveMetrics::new();
        live.expect_policy(crate::id::Id::from(7u128), 5, 0xabc);
        live.publish_state(state(5, 0xabc), 100);
        let node = live.node(crate::id::Id::from(7u128)).unwrap();
        assert_eq!(node.expected_policy_generation, Some(5));
        assert_eq!(node.policy_matches, Some(true));

        live.publish_state(state(4, 0xabc), 101);
        assert_eq!(
            live.node(crate::id::Id::from(7u128))
                .unwrap()
                .policy_matches,
            Some(false)
        );
        live.publish_state(state(5, 0xdef), 102);
        assert_eq!(
            live.node(crate::id::Id::from(7u128))
                .unwrap()
                .policy_matches,
            Some(false)
        );
    }

    #[test]
    fn state_only_node_is_visible_and_online() {
        let live = LiveMetrics::new();
        let now = now_secs();
        live.publish_state(state(1, 0), now);
        let node = live.node(crate::id::Id::from(7u128)).expect("node");
        assert!(node.online);
        assert_eq!(node.seq, 0);
        assert_eq!(node.state.unwrap().applied_policy_generation, 1);
        assert_eq!(node.policy_matches, None);
    }

    #[test]
    fn derives_throughput_between_samples() {
        let live = LiveMetrics::new();
        live.publish(metrics("boot-1", 100, 1_000, 2_000, 0), 100);
        live.publish(metrics("boot-1", 101, 2_000, 5_000, 3), 101);
        let node = live.node(crate::id::Id::from(7u128)).unwrap();
        assert_eq!(node.latest.rx_bps, 1_000);
        assert_eq!(node.latest.tx_bps, 3_000);
        assert_eq!(node.latest.drops, 3);
        assert_eq!(node.history.len(), 2);
    }

    #[test]
    fn boot_change_resets_throughput() {
        let live = LiveMetrics::new();
        live.publish(metrics("boot-1", 100, 1_000, 2_000, 0), 100);
        live.publish(metrics("boot-2", 101, 9_000, 9_000, 0), 101);
        let node = live.node(crate::id::Id::from(7u128)).unwrap();
        assert_eq!(node.latest.rx_bps, 0);
        assert_eq!(node.latest.rx_bytes, 9_000);
    }

    #[test]
    fn ring_is_bounded() {
        let live = LiveMetrics::new();
        for at in 0..(RING_CAPACITY as u64 + 20) {
            live.publish(metrics("boot-1", at + 1, at * 10, at * 20, 0), at + 1);
        }
        let node = live.node(crate::id::Id::from(7u128)).unwrap();
        assert_eq!(node.history.len(), RING_CAPACITY);
        assert_eq!(node.history.last().unwrap().at, RING_CAPACITY as u64 + 20);
    }
}
