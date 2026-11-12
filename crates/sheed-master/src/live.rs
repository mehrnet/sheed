//! In-memory live metrics for the panel.
//!
//! Nodes send cumulative counters about once per second. The master keeps a
//! short ring per node, derives throughput from consecutive samples, and serves
//! the result to the fleet view without touching Postgres.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sheed_control::{NodeId, NodeMetrics};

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
    pub health: sheed_control::NodeHealth,
    pub latest: LivePoint,
    pub history: Vec<LivePoint>,
    pub cores: Vec<sheed_control::CoreMetrics>,
    pub routes: Vec<sheed_control::RouteMetrics>,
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

struct NodeLive {
    latest: NodeMetrics,
    updated_at: u64,
    point: LivePoint,
    history: VecDeque<LivePoint>,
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
            Some(previous) => derive_point(previous, &metrics),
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
        let entry = inner
            .nodes
            .entry(metrics.node_id)
            .or_insert_with(|| NodeLive {
                latest: metrics.clone(),
                updated_at: now,
                point: LivePoint::default(),
                history: VecDeque::with_capacity(RING_CAPACITY),
            });
        entry.latest = metrics;
        entry.updated_at = now;
        entry.point = point;
        if entry.history.len() >= RING_CAPACITY {
            entry.history.pop_front();
        }
        entry.history.push_back(point);
    }

    pub fn snapshot(&self) -> LiveSnapshot {
        let now = now_secs();
        let inner = self.inner.lock().expect("live metrics poisoned");
        let nodes = inner
            .nodes
            .values()
            .map(|node| LiveNode {
                node_id: node.latest.node_id,
                online: now.saturating_sub(node.updated_at) <= OFFLINE_AFTER_SECS,
                updated_at: node.updated_at,
                boot_id: node.latest.boot_id.clone(),
                seq: node.latest.seq,
                health: node.latest.health.clone(),
                latest: node.point,
                history: node.history.iter().copied().collect(),
                cores: node.latest.cores.clone(),
                routes: node.latest.routes.clone(),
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

fn derive_point(previous: &NodeLive, metrics: &NodeMetrics) -> LivePoint {
    let (rx_bytes, tx_bytes, drops) = totals(metrics);
    let at = metrics.sampled_at;
    if previous.latest.boot_id != metrics.boot_id || at <= previous.point.at {
        return LivePoint {
            at,
            rx_bytes,
            tx_bytes,
            drops,
            ..LivePoint::default()
        };
    }
    let elapsed = at - previous.point.at;
    let previous_totals = totals(&previous.latest);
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
    use sheed_control::{NodeHealth, RouteMetrics};

    fn metrics(boot_id: &str, at: u64, rx: u64, tx: u64, drops: u64) -> NodeMetrics {
        NodeMetrics {
            node_id: sheed_id::Id::from(7u128),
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

    #[test]
    fn derives_throughput_between_samples() {
        let live = LiveMetrics::new();
        live.publish(metrics("boot-1", 100, 1_000, 2_000, 0), 100);
        live.publish(metrics("boot-1", 101, 2_000, 5_000, 3), 101);
        let node = live.node(sheed_id::Id::from(7u128)).unwrap();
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
        let node = live.node(sheed_id::Id::from(7u128)).unwrap();
        assert_eq!(node.latest.rx_bps, 0);
        assert_eq!(node.latest.rx_bytes, 9_000);
    }

    #[test]
    fn ring_is_bounded() {
        let live = LiveMetrics::new();
        for at in 0..(RING_CAPACITY as u64 + 20) {
            live.publish(metrics("boot-1", at + 1, at * 10, at * 20, 0), at + 1);
        }
        let node = live.node(sheed_id::Id::from(7u128)).unwrap();
        assert_eq!(node.history.len(), RING_CAPACITY);
        assert_eq!(node.history.last().unwrap().at, RING_CAPACITY as u64 + 20);
    }
}
