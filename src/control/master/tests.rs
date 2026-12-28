use super::*;
use crate::billing::{GB, Quota, Schedule};
use crate::control::protocol::{
    Heartbeat, Hello, PROTOCOL_VERSION, Report, ReportEntry, Snapshot, UnassignReason,
};

const T0: u64 = 1_800_000_000;
const MIB: u64 = 1024 * 1024;
const SUB: SubscriptionId = 42;
fn node_a() -> NodeId {
    NodeId::from(1u128)
}
fn node_b() -> NodeId {
    NodeId::from(2u128)
}
const EPOCH: SessionEpoch = 7;

fn hub() -> MasterHub {
    MasterHub::new(MasterConfig::default()).unwrap()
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
            start_slot: 8, // 02:00 Iran
            end_slot: 28,  // 07:00 Iran
        }),
        priority,
        burnable: true,
    }
}

fn hello(node_id: NodeId, epoch: SessionEpoch) -> Message {
    Message::Hello(Hello {
        protocol_version: PROTOCOL_VERSION,
        node_id,
        epoch,
        software_version: "test-node/1".into(),
        auth_token: "test-token".into(),
    })
}

fn report(epoch: SessionEpoch, subscription_id: SubscriptionId, seq: u64, bytes: u64) -> Message {
    Message::Report(Report {
        epoch,
        entries: vec![ReportEntry {
            subscription_id,
            seq,
            bytes,
        }],
    })
}

fn snapshot_for(
    out: &[(ConnectionId, Message)],
    connection: ConnectionId,
    subscription_id: SubscriptionId,
) -> Option<Snapshot> {
    out.iter().find_map(|(conn, message)| match message {
        Message::Snapshot(snapshot)
            if *conn == connection && snapshot.subscription_id == subscription_id =>
        {
            Some(snapshot.clone())
        }
        _ => None,
    })
}

fn setup(gb: u32) -> MasterHub {
    let mut hub = hub();
    hub.insert_empty_subscription(SUB).unwrap();
    hub.activate(SUB, quota(gb, 720, 0), T0).unwrap();
    hub
}

fn setup_and_hello(gb: u32) -> (MasterHub, ConnectionId) {
    let mut hub = setup(gb);
    hub.assign(node_a(), SUB, T0).unwrap();
    let conn = hub.connect();
    let _ = hub.handle(conn, hello(node_a(), EPOCH), T0);
    (hub, conn)
}

#[test]
fn hello_sends_welcome_assign_and_snapshot() {
    let mut hub = setup(10);
    hub.assign(node_a(), SUB, T0).unwrap();
    let conn = hub.connect();
    let out = hub.handle(conn, hello(node_a(), EPOCH), T0);

    assert!(
        out.iter()
            .any(|(c, m)| *c == conn && matches!(m, Message::Welcome(_)))
    );
    assert!(out.iter().any(|(c, m)| *c == conn
        && matches!(m, Message::Assign(assign) if assign.subscription_id == SUB)));
    assert!(
        out.iter()
            .any(|(c, m)| *c == conn && matches!(m, Message::AssignmentsComplete))
    );
    let snapshot = snapshot_for(&out, conn, SUB).unwrap();
    assert_eq!(snapshot.epoch, EPOCH);
    assert_eq!(snapshot.remaining_bytes, 10 * GB);
    assert_eq!(snapshot.acked_report_seq, 0);
    assert!(snapshot.enabled);
    assert_eq!(hub.connection_for(node_a()), Some(conn));
}

#[test]
fn report_applies_and_returns_an_acknowledging_snapshot() {
    let (mut hub, conn) = setup_and_hello(10);
    let out = hub.handle(conn, report(EPOCH, SUB, 1, 100), T0 + 1);
    let snapshot = snapshot_for(&out, conn, SUB).unwrap();
    assert_eq!(snapshot.remaining_bytes, 10 * GB - 100);
    assert_eq!(snapshot.acked_report_seq, 1);
    assert!(snapshot.enabled);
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
fn duplicate_report_is_idempotent_and_re_acknowledges() {
    let (mut hub, conn) = setup_and_hello(10);
    let _ = hub.handle(conn, report(EPOCH, SUB, 1, 100), T0 + 1);
    let out = hub.handle(conn, report(EPOCH, SUB, 1, 100), T0 + 2);
    let snapshot = snapshot_for(&out, conn, SUB).unwrap();
    assert_eq!(snapshot.remaining_bytes, 10 * GB - 100);
    assert_eq!(snapshot.acked_report_seq, 1);
}

#[test]
fn sequence_gap_triggers_resync() {
    let (mut hub, conn) = setup_and_hello(10);
    let out = hub.handle(conn, report(EPOCH, SUB, 2, 100), T0 + 1);
    assert!(
        out.iter().any(|(c, m)| *c == conn
            && matches!(m, Message::Resync(resync) if resync.acked_report_seq == 0))
    );
    assert_eq!(
        hub.registry()
            .subscription(SUB)
            .unwrap()
            .estimated_remaining_bytes(),
        Some(10 * GB)
    );

    let out = hub.handle(conn, report(EPOCH, SUB, 1, 100), T0 + 2);
    assert_eq!(snapshot_for(&out, conn, SUB).unwrap().acked_report_seq, 1);
}

#[test]
fn unregistered_and_stale_epoch_reports_are_rejected() {
    let mut hub = setup(10);
    hub.assign(node_a(), SUB, T0).unwrap();
    let conn = hub.connect();
    let out = hub.handle(conn, report(EPOCH, SUB, 1, 1), T0);
    assert!(matches!(
        out[0].1,
        Message::Error(ref error) if error.code == ErrorCode::NotRegistered
    ));

    let _ = hub.handle(conn, hello(node_a(), EPOCH), T0);
    let out = hub.handle(conn, report(EPOCH + 1, SUB, 1, 1), T0 + 1);
    assert!(matches!(
        out[0].1,
        Message::Error(ref error) if error.code == ErrorCode::StaleEpoch
    ));
}

#[test]
fn two_nodes_overdraw_and_everyone_is_corrected() {
    let mut hub = setup(1);
    hub.assign(node_a(), SUB, T0).unwrap();
    hub.assign(node_b(), SUB, T0).unwrap();
    let conn_a = hub.connect();
    let _ = hub.handle(conn_a, hello(node_a(), EPOCH), T0);
    let conn_b = hub.connect();
    let _ = hub.handle(conn_b, hello(node_b(), EPOCH), T0);

    let out_a = hub.handle(conn_a, report(EPOCH, SUB, 1, 800 * MIB), T0 + 1);
    assert_eq!(
        snapshot_for(&out_a, conn_a, SUB).unwrap().remaining_bytes,
        GB - 800 * MIB
    );

    // B reports from the stale 1 GiB view. The ledger accepts only the
    // remaining 224 MiB and corrects both nodes.
    let out_b = hub.handle(conn_b, report(EPOCH, SUB, 1, 800 * MIB), T0 + 2);
    assert_eq!(
        snapshot_for(&out_b, conn_b, SUB).unwrap().remaining_bytes,
        0
    );
    assert_eq!(
        snapshot_for(&out_b, conn_a, SUB).unwrap().remaining_bytes,
        0
    );
    assert_eq!(
        hub.registry()
            .subscription(SUB)
            .unwrap()
            .estimated_remaining_bytes(),
        Some(0)
    );
    assert!(hub.registry().subscription(SUB).unwrap().active().is_none());
}

#[test]
fn registry_never_charges_beyond_the_ledger() {
    let mut registry = Registry::new();
    registry.insert(SUB, Subscription::new(SUB)).unwrap();
    registry.activate(SUB, quota(1, 720, 0), T0).unwrap();
    registry.assign(node_a(), SUB);

    let outcome = registry
        .apply_report(node_a(), SUB, 1, 2 * GB, T0 + 1)
        .unwrap();
    match outcome {
        ReportOutcome::Applied { acked, report } => {
            assert_eq!(acked, 1);
            assert_eq!(report.total_bytes(), GB);
            assert_eq!(report.unconsumed, GB);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(
        registry
            .subscription(SUB)
            .unwrap()
            .estimated_remaining_bytes(),
        Some(0)
    );
}

#[test]
fn window_ticks_broadcast_enable_then_disable() {
    let mut hub = hub();
    hub.insert_empty_subscription(SUB).unwrap();
    hub.activate(SUB, nightly(10, 720, 0), T0).unwrap();
    hub.assign(node_a(), SUB, T0).unwrap();
    let conn = hub.connect();
    let out = hub.handle(conn, hello(node_a(), EPOCH), T0);
    let snapshot = snapshot_for(&out, conn, SUB).unwrap();
    assert!(!snapshot.enabled);
    assert_eq!(snapshot.remaining_bytes, 0);

    // 22:30 UTC = 02:00 Iran; the nightly window opens.
    let open = T0 + 14 * 3600 + 1800;
    assert_eq!(hub.next_deadline(T0), Some(open));
    let out = hub.tick(open);
    let snapshot = snapshot_for(&out, conn, SUB).unwrap();
    assert!(snapshot.enabled);
    assert_eq!(snapshot.remaining_bytes, 10 * GB);

    // 03:30 UTC = 07:00 Iran; the window closes.
    let close = open + 5 * 3600;
    let out = hub.tick(close);
    let snapshot = snapshot_for(&out, conn, SUB).unwrap();
    assert!(!snapshot.enabled);
    assert_eq!(snapshot.remaining_bytes, 0);
}

#[test]
fn tick_before_the_next_event_does_not_bump_the_version() {
    let mut hub = hub();
    hub.insert_empty_subscription(SUB).unwrap();
    hub.activate(SUB, nightly(10, 720, 0), T0).unwrap();
    hub.assign(node_a(), SUB, T0).unwrap();
    let conn = hub.connect();
    let _ = hub.handle(conn, hello(node_a(), EPOCH), T0);
    let version = hub.registry().version(SUB).unwrap();

    let out = hub.tick(T0 + 1);
    assert!(out.is_empty());
    assert_eq!(hub.registry().version(SUB), Some(version));

    let open = T0 + 14 * 3600 + 1800;
    let out = hub.tick(open);
    assert!(!out.is_empty());
    assert!(hub.registry().version(SUB).unwrap() > version);
}

#[test]
fn assign_after_hello_pushes_the_assignment() {
    let mut hub = setup(10);
    let conn = hub.connect();
    let out = hub.handle(conn, hello(node_a(), EPOCH), T0);
    assert!(snapshot_for(&out, conn, SUB).is_none());

    let out = hub.assign(node_a(), SUB, T0).unwrap();
    assert!(out.iter().any(|(c, m)| *c == conn
        && matches!(m, Message::Assign(assign) if assign.subscription_id == SUB)));
    assert_eq!(
        snapshot_for(&out, conn, SUB).unwrap().remaining_bytes,
        10 * GB
    );
}

#[test]
fn unassign_sends_a_message_and_rejects_later_reports() {
    let (mut hub, conn) = setup_and_hello(10);
    let out = hub.unassign(node_a(), SUB, UnassignReason::Revoked);
    assert!(matches!(out[0].1, Message::Unassign(_)));

    let out = hub.handle(conn, report(EPOCH, SUB, 1, 1), T0 + 1);
    assert!(matches!(
        out[0].1,
        Message::Error(ref error) if error.code == ErrorCode::UnknownSubscription
    ));
}

#[test]
fn reconnect_replaces_the_old_session_without_losing_the_new_one() {
    let mut hub = setup(10);
    hub.assign(node_a(), SUB, T0).unwrap();
    let conn1 = hub.connect();
    let _ = hub.handle(conn1, hello(node_a(), EPOCH), T0);

    let conn2 = hub.connect();
    let out = hub.handle(conn2, hello(node_a(), EPOCH + 1), T0 + 1);
    assert!(
        out.iter()
            .any(|(c, m)| *c == conn1 && matches!(m, Message::Error(_)))
    );
    assert_eq!(hub.connection_for(node_a()), Some(conn2));

    let out = hub.handle(conn2, report(EPOCH + 1, SUB, 1, 100), T0 + 2);
    assert_eq!(snapshot_for(&out, conn2, SUB).unwrap().acked_report_seq, 1);

    hub.disconnect(conn1);
    assert_eq!(hub.connection_for(node_a()), Some(conn2));
    assert_eq!(hub.session_count(), 1);
}

#[test]
fn heartbeat_is_acknowledged() {
    let (mut hub, conn) = setup_and_hello(10);
    let out = hub.handle(
        conn,
        Message::Heartbeat(Heartbeat {
            epoch: EPOCH,
            nonce: 5,
        }),
        T0 + 1,
    );
    assert!(matches!(
        out[0].1,
        Message::HeartbeatAck(ack) if ack.nonce == 5 && ack.master_time == T0 + 1
    ));
}

#[test]
fn mismatched_subscription_id_is_rejected() {
    let mut hub = hub();
    assert!(matches!(
        hub.insert_subscription(SUB, Subscription::new(SUB + 1)),
        Err(MasterError::SubscriptionIdMismatch { .. })
    ));
}

#[test]
fn assignment_cap_is_enforced() {
    let mut hub = MasterHub::new(MasterConfig {
        max_subscriptions_per_node: 1,
        ..MasterConfig::default()
    })
    .unwrap();
    hub.insert_empty_subscription(SUB).unwrap();
    hub.insert_empty_subscription(SUB + 1).unwrap();
    hub.assign(node_a(), SUB, T0).unwrap();
    assert!(matches!(
        hub.assign(node_a(), SUB + 1, T0),
        Err(MasterError::TooManySubscriptions { node }) if node == node_a()
    ));
}
