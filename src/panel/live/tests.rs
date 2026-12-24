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
