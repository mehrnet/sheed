//! End-to-end simulation: the real node session and the test-only in-memory
//! master reference hub, exchanging the same messages the transport would carry.

use std::collections::{BTreeMap, VecDeque};

use super::master::MasterHub;
use crate::billing::{GB, Quota, Schedule, ThrottlePolicy, ThrottleTier};
use crate::control::{
    ConnectionId, MasterConfig, Message, Meter, NodeConfig, NodeId, NodeSession, Snapshot,
    ThrottleSink,
};

const T0: u64 = 1_800_000_000;
const T0_MS: u64 = T0 * 1000;
const SUB: u64 = 42;
fn node() -> NodeId {
    NodeId::from(1u128)
}
const EPOCH: u64 = 7;

#[derive(Default)]
struct FakeMeter {
    bytes: BTreeMap<u64, u64>,
}

impl FakeMeter {
    fn add(&mut self, subscription_id: u64, bytes: u64) {
        *self.bytes.entry(subscription_id).or_default() += bytes;
    }
}

impl Meter for FakeMeter {
    fn sample(&mut self, subscription_id: u64) -> u64 {
        self.bytes.get(&subscription_id).copied().unwrap_or(0)
    }
}

#[derive(Default)]
struct FakeSink {
    applied: BTreeMap<u64, (u64, bool)>,
}

impl ThrottleSink for FakeSink {
    fn apply(&mut self, subscription_id: u64, rate_bps: u64, enabled: bool) {
        self.applied.insert(subscription_id, (rate_bps, enabled));
    }
}

fn quota(gb: u32, hours: u16, priority: u8) -> Quota {
    Quota {
        bytes: Some(u64::from(gb) * GB),
        expires_at: Some(T0 + u64::from(hours) * 3600),
        schedule: None,
        priority,
        burnable: true,
    }
}

fn nightly(gb: u32, hours: u16, priority: u8) -> Quota {
    Quota {
        bytes: Some(u64::from(gb) * GB),
        expires_at: Some(T0 + u64::from(hours) * 3600),
        schedule: Some(Schedule {
            tz_offset_15m: 14,
            days: 0x7f,
            start_slot: 8,
            end_slot: 28,
        }),
        priority,
        burnable: true,
    }
}

fn policy() -> ThrottlePolicy {
    ThrottlePolicy::new(
        1_000,
        vec![
            ThrottleTier {
                remaining_at_most_bytes: 10,
                rate_bps: 10,
            },
            ThrottleTier {
                remaining_at_most_bytes: 100,
                rate_bps: 100,
            },
        ],
    )
    .unwrap()
}

fn node_config() -> NodeConfig {
    let mut config = NodeConfig::new(node());
    config.report_interval_ms = 1_000;
    config.heartbeat_interval_ms = 5_000;
    config.tick_interval_ms = 100;
    config.throttle_policy = policy();
    config
}

/// Feed master outputs into the node and node outputs back into the master
/// until the exchange settles. Returns the final hub output for assertions.
fn exchange(
    hub: &mut MasterHub,
    conn: ConnectionId,
    node: &mut NodeSession,
    meter: &mut FakeMeter,
    sink: &mut FakeSink,
    now_secs: u64,
    outgoing: Vec<Message>,
) -> Vec<(ConnectionId, Message)> {
    let now_ms = now_secs * 1000;
    let mut last = Vec::new();
    let mut queue: VecDeque<Message> = outgoing.into();
    while let Some(message) = queue.pop_front() {
        for (target, reply) in hub.handle(conn, message, now_secs) {
            last.push((target, reply.clone()));
            if target == conn {
                let follow = node.on_message(reply, now_ms, meter, sink).unwrap();
                queue.extend(follow);
            }
        }
    }
    last
}

fn setup(quota: Quota) -> (MasterHub, ConnectionId, NodeSession, FakeMeter, FakeSink) {
    let mut hub = MasterHub::new(MasterConfig {
        report_interval_ms: 1_000,
        heartbeat_interval_ms: 5_000,
        ..MasterConfig::default()
    })
    .unwrap();
    hub.insert_empty_subscription(SUB).unwrap();
    hub.activate(SUB, quota, T0).unwrap();
    hub.assign(node(), SUB, T0).unwrap();
    let conn = hub.connect();
    let mut node = NodeSession::new(node_config(), EPOCH).unwrap();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();

    let hello = node.hello();
    let out = exchange(
        &mut hub,
        conn,
        &mut node,
        &mut meter,
        &mut sink,
        T0,
        vec![hello],
    );
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::Welcome(_)))
    );
    (hub, conn, node, meter, sink)
}

#[test]
fn node_and_master_agree_on_usage_and_ack() {
    let (mut hub, conn, mut node, mut meter, mut sink) = setup(quota(10, 720, 0));
    assert!(node.registered());
    assert_eq!(node.estimated_remaining(SUB), Some(10 * GB));
    assert_eq!(node.rate_bps(SUB), Some(1_000));

    meter.add(SUB, 100);
    let outgoing = node.on_tick(T0_MS + 1_000, &mut meter, &mut sink);
    assert_eq!(outgoing.len(), 1);
    assert!(matches!(outgoing[0], Message::Report(_)));

    let out = exchange(
        &mut hub,
        conn,
        &mut node,
        &mut meter,
        &mut sink,
        T0 + 1,
        outgoing,
    );
    let snapshot = out
        .iter()
        .find_map(|(target, message)| match message {
            Message::Snapshot(snapshot) if *target == conn => Some(snapshot.clone()),
            _ => None,
        })
        .expect("snapshot");
    assert_eq!(snapshot.remaining_bytes, 10 * GB - 100);
    assert_eq!(snapshot.acked_report_seq, 1);
    assert_eq!(node.estimated_remaining(SUB), Some(10 * GB - 100));
    assert_eq!(node.rate_bps(SUB), Some(1_000));

    assert_eq!(
        hub.registry()
            .subscription(SUB)
            .unwrap()
            .active()
            .unwrap()
            .remaining_bytes(),
        Some(10 * GB - 100)
    );
}

#[test]
fn window_open_and_close_reach_the_node_as_throttle_changes() {
    let (mut hub, conn, mut node, mut meter, mut sink) = setup(nightly(10, 720, 0));
    assert_eq!(node.rate_bps(SUB), Some(0));
    assert_eq!(node.is_enabled(SUB), Some(false));

    // 22:30 UTC = 02:00 Iran: window opens.
    let open = T0 + 14 * 3600 + 1800;
    let out = hub.tick(open);
    for (target, message) in out {
        if target == conn {
            node.on_message(message, open * 1000, &mut meter, &mut sink)
                .unwrap();
        }
    }
    assert_eq!(node.rate_bps(SUB), Some(1_000));
    assert_eq!(node.is_enabled(SUB), Some(true));
    assert_eq!(node.estimated_remaining(SUB), Some(10 * GB));

    // Usage inside the window is accepted.
    meter.add(SUB, 200);
    let report = node.on_tick(open * 1000 + 1_000, &mut meter, &mut sink);
    let out = exchange(
        &mut hub,
        conn,
        &mut node,
        &mut meter,
        &mut sink,
        open + 1,
        report,
    );
    let snapshot = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Snapshot(snapshot) => Some(snapshot.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(snapshot.remaining_bytes, 10 * GB - 200);

    // 03:30 UTC = 07:00 Iran: window closes and traffic is blocked.
    let close = open + 5 * 3600;
    let out = hub.tick(close);
    for (target, message) in out {
        if target == conn {
            node.on_message(message, close * 1000, &mut meter, &mut sink)
                .unwrap();
        }
    }
    assert_eq!(node.rate_bps(SUB), Some(0));
    assert_eq!(node.is_enabled(SUB), Some(false));
}

#[test]
fn stale_snapshot_does_not_raise_the_node_estimate() {
    let (mut hub, conn, mut node, mut meter, mut sink) = setup(quota(1, 720, 0));
    meter.add(SUB, 800);
    let report = node.on_tick(T0_MS + 1_000, &mut meter, &mut sink);
    let out = exchange(
        &mut hub,
        conn,
        &mut node,
        &mut meter,
        &mut sink,
        T0 + 1,
        report,
    );
    let snapshot = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Snapshot(snapshot) => Some(snapshot.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        node.estimated_remaining(SUB),
        Some(snapshot.remaining_bytes)
    );

    // Replaying an older snapshot must not move the estimate.
    let old = Snapshot {
        version: snapshot.version.saturating_sub(1),
        remaining_bytes: GB,
        acked_report_seq: 0,
        ..snapshot.clone()
    };
    node.on_message(Message::Snapshot(old), T0_MS + 2_000, &mut meter, &mut sink)
        .unwrap();
    assert_eq!(
        node.estimated_remaining(SUB),
        Some(snapshot.remaining_bytes)
    );
}
