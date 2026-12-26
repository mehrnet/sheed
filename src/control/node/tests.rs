use super::tests_support::*;
use super::*;
use crate::control::protocol::{
    Drain, DrainReason, MetricRollup, MetricsBatch, NodeMetrics, UnassignReason,
};

#[test]
fn welcome_assign_snapshot_sets_up_throttling() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);

    assert!(session.registered());
    assert_eq!(session.assignment_count(), 1);
    assert_eq!(session.estimated_remaining(SUB), Some(1000));
    assert_eq!(session.rate_bps(SUB), Some(1000));
    assert_eq!(sink.applied.get(&SUB), Some(&(1000, true)));
    assert!(sink.assigned.contains(&SUB));
}

#[test]
fn assignment_replay_batches_sink_writes() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    assert!(!session.is_syncing());
    session
        .on_message(welcome(EPOCH), 0, &mut meter, &mut sink)
        .unwrap();
    assert!(session.is_syncing());
    assert_eq!(sink.batches_begun, 1);
    assert_eq!(sink.batches_ended, 0);
    session
        .on_message(Message::AssignmentsComplete, 1_000, &mut meter, &mut sink)
        .unwrap();
    assert!(!session.is_syncing());
    assert_eq!(sink.batches_ended, 1);
    session
        .on_message(Message::AssignmentsComplete, 2_000, &mut meter, &mut sink)
        .unwrap();
    assert_eq!(sink.batches_ended, 1);
}

#[test]
fn desired_inbounds_update_the_sink_and_generation() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    let set = InboundSet {
        node_id: crate::id::Id::from(1u128),
        epoch: EPOCH,
        generation: 4,
        inbounds: vec![crate::control::protocol::InboundSpec {
            id: "inbound-1".into(),
            name: "wg-main".into(),
            protocol: "wireguard".into(),
            enabled: true,
            settings: "{}".into(),
            users: vec![],
        }],
    };
    session
        .on_message(Message::Inbounds(set.clone()), 1_000, &mut meter, &mut sink)
        .unwrap();
    assert_eq!(session.inbound_generation(), 4);
    assert_eq!(sink.inbounds, Some(set));
}

#[test]
fn node_policy_updates_the_sink_and_generation() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    let policy = NodePolicy {
        node_id: crate::id::Id::from(1u128),
        epoch: EPOCH,
        generation: 9,
        inbounds: vec![],
        outbounds: vec![],
        routes: vec![crate::control::protocol::PolicyRoute {
            subscription_id: SUB,
            fwmark: 1000,
            inbound_id: None,
            outbound_id: "outbound-1".into(),
            blackhole: true,
        }],

        groups: Vec::new(),
    };
    session
        .on_message(
            Message::Policy(Box::new(policy.clone())),
            1_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert_eq!(session.policy_generation(), 9);
    assert_eq!(sink.policy, Some(policy));
}

#[test]
fn on_tick_sends_metrics_and_stamps_session_fields() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    sink.metrics = Some(NodeMetrics {
        node_id: crate::id::Id::from(9u128),
        epoch: 99,
        boot_id: "boot-1".into(),
        seq: 99,
        sampled_at: 0,
        health: crate::control::protocol::NodeHealth {
            load1_centi: 1,
            mem_used_bytes: 2,
            mem_total_bytes: 3,
            process_rss_bytes: 4,
            uptime_secs: 5,
        },
        cores: vec![],
        routes: vec![],
    });
    let out = session.on_tick(1_000, &mut meter, &mut sink);
    let metrics = out
        .iter()
        .find_map(|message| match message {
            Message::NodeMetrics(metrics) => Some(metrics.clone()),
            _ => None,
        })
        .expect("node metrics");
    assert_eq!(metrics.node_id, session.config.node_id);
    assert_eq!(metrics.epoch, session.epoch());
    assert_eq!(metrics.seq, 1);
    assert_eq!(metrics.sampled_at, 1);
}

#[test]
fn on_tick_sends_applied_state_with_session_fields() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    sink.state = Some(crate::control::protocol::NodeStateReport {
        node_id: crate::id::Id::from(9u128),
        epoch: 99,
        sampled_at: 0,
        applied_policy_generation: 12,
        applied_inbound_generation: 4,
        policy_checksum: 0xdead_beef,
        last_error: None,
        apply_ms: 0,
        blackholed_routes: 0,
        capabilities: crate::control::protocol::NodeCapabilities {
            protocol_version: crate::control::protocol::PROTOCOL_VERSION,
            os: "linux".into(),
            arch: "x86_64".into(),
            kernel_release: "test".into(),
            features: vec!["nftables".into()],
            cores: vec![],
        },
    });
    let out = session.on_tick(1_000, &mut meter, &mut sink);
    let state = out
        .iter()
        .find_map(|message| match message {
            Message::NodeState(state) => Some(state.clone()),
            _ => None,
        })
        .expect("node state");
    assert_eq!(state.node_id, session.config.node_id);
    assert_eq!(state.epoch, session.epoch());
    assert_eq!(state.sampled_at, 1);
    assert_eq!(state.applied_policy_generation, 12);
    assert_eq!(state.capabilities.features, vec!["nftables".to_owned()]);
    // The sink returns `None` afterwards, so no duplicate is queued.
    let out = session.on_tick(2_000, &mut meter, &mut sink);
    assert!(!out.iter().any(|m| matches!(m, Message::NodeState(_))));
}

#[test]
fn on_tick_uploads_metrics_batches_and_ack_advances_the_watermark() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    sink.batch = Some(MetricsBatch {
        node_id: crate::id::Id::from(9u128),
        boot_id: "boot-1".into(),
        samples: vec![MetricRollup {
            minute: 100,
            scope: "route".into(),
            key: "1000".into(),
            metric: "rx_bytes".into(),
            value: 10,
        }],
    });
    let out = session.on_tick(1_000, &mut meter, &mut sink);
    let batch = out
        .iter()
        .find_map(|message| match message {
            Message::MetricsBatch(batch) => Some(batch.clone()),
            _ => None,
        })
        .expect("metrics batch");
    assert_eq!(batch.samples[0].minute, 100);

    let out = session
        .on_message(
            Message::MetricsAck(crate::control::protocol::MetricsAck {
                node_id: session.config.node_id,
                through_minute: 100,
            }),
            1_001,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert!(out.is_empty());
    assert_eq!(sink.uploaded, Some(100));
}

#[test]
fn assignment_samples_a_baseline() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    meter.add(SUB, 500); // historical bytes before assignment

    session
        .on_message(welcome(EPOCH), 0, &mut meter, &mut sink)
        .unwrap();
    session
        .on_message(assign(SUB), 0, &mut meter, &mut sink)
        .unwrap();
    session
        .on_message(
            snapshot(SUB, EPOCH, 1, 1000, 0, true),
            0,
            &mut meter,
            &mut sink,
        )
        .unwrap();

    let out = session.on_tick(100, &mut meter, &mut sink);
    assert!(out.is_empty());
    assert_eq!(session.estimated_remaining(SUB), Some(1000));
}

#[test]
fn ticks_sample_and_throttle_before_reporting() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);

    meter.add(SUB, 950);
    let out = session.on_tick(500, &mut meter, &mut sink);
    assert!(out.is_empty()); // no report until 1000 ms
    assert_eq!(session.estimated_remaining(SUB), Some(50));
    assert_eq!(session.rate_bps(SUB), Some(100)); // <= 100 byte tier
    assert_eq!(sink.applied.get(&SUB), Some(&(100, true)));

    let out = session.on_tick(1_000, &mut meter, &mut sink);
    assert_eq!(out.len(), 1);
    match &out[0] {
        Message::Report(report) => {
            assert_eq!(report.epoch, EPOCH);
            assert_eq!(
                report.entries,
                vec![ReportEntry {
                    subscription_id: SUB,
                    seq: 1,
                    bytes: 950
                }]
            );
        }
        other => panic!("unexpected: {other:?}"),
    }

    // The local estimate hits zero before the next master snapshot. The
    // node must turn that into a hard block, not an unshaped zero rate.
    meter.add(SUB, 50);
    session.on_tick(1_500, &mut meter, &mut sink);
    assert_eq!(session.estimated_remaining(SUB), Some(0));
    assert_eq!(sink.applied.get(&SUB), Some(&(0, false)));
}

#[test]
fn ack_snapshot_clears_in_flight_and_updates_throttle() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);

    meter.add(SUB, 200);
    session.on_tick(1_000, &mut meter, &mut sink);
    assert_eq!(session.estimated_remaining(SUB), Some(800));

    session
        .on_message(
            snapshot(SUB, EPOCH, 2, 800, 1, true),
            1_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert_eq!(session.estimated_remaining(SUB), Some(800));
    assert_eq!(session.rate_bps(SUB), Some(1000));
}

#[test]
fn stale_snapshot_is_ignored() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);

    session
        .on_message(
            snapshot(SUB, EPOCH, 1, 1, 0, false),
            0,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert_eq!(session.estimated_remaining(SUB), Some(1000));
    assert_eq!(session.rate_bps(SUB), Some(1000));
    assert_eq!(session.is_enabled(SUB), Some(true));
}

#[test]
fn snapshot_from_another_epoch_is_rejected() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    assert!(matches!(
        session.on_message(
            snapshot(SUB, EPOCH + 1, 2, 1, 0, true),
            0,
            &mut meter,
            &mut sink
        ),
        Err(NodeError::StaleSnapshot { .. })
    ));
}

#[test]
fn unassign_stops_traffic_and_removes_the_subscription() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);

    session
        .on_message(
            Message::Unassign(Unassign {
                subscription_id: SUB,
                reason: UnassignReason::Expired,
                request_id: None,
            }),
            0,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert_eq!(session.assignment_count(), 0);
    assert_eq!(sink.applied.get(&SUB), Some(&(0, false)));
    assert!(sink.unassigned.contains(&SUB));
}

#[test]
fn resync_resends_pending_reports() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);

    meter.add(SUB, 100);
    session.on_tick(1_000, &mut meter, &mut sink);
    meter.add(SUB, 100);
    session.on_tick(2_000, &mut meter, &mut sink);

    let out = session
        .on_message(
            Message::Resync(Resync {
                subscription_id: SUB,
                epoch: EPOCH,
                acked_report_seq: 1,
            }),
            2_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert_eq!(out.len(), 1);
    match &out[0] {
        Message::Report(report) => {
            assert_eq!(
                report.entries,
                vec![ReportEntry {
                    subscription_id: SUB,
                    seq: 2,
                    bytes: 100
                }]
            );
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn reconnect_reserves_in_flight_and_reports_new_usage() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);

    meter.add(SUB, 100);
    session.on_tick(1_000, &mut meter, &mut sink);
    session.begin_session(EPOCH + 1, 1_500);
    assert!(!session.registered());
    // The in-flight report stays reserved until the next authoritative
    // snapshot so a reconnect cannot optimistically reclaim it.
    assert_eq!(session.estimated_remaining(SUB), Some(900));

    meter.add(SUB, 50);
    let out = session.on_tick(2_000, &mut meter, &mut sink);
    assert!(out.is_empty()); // unregistered: sample but do not report

    session
        .on_message(welcome(EPOCH + 1), 2_000, &mut meter, &mut sink)
        .unwrap();
    session
        .on_message(assign(SUB), 2_000, &mut meter, &mut sink)
        .unwrap();
    session
        .on_message(Message::AssignmentsComplete, 2_000, &mut meter, &mut sink)
        .unwrap();
    let out = session.on_tick(3_000, &mut meter, &mut sink);
    match &out[0] {
        Message::Report(report) => {
            assert_eq!(report.epoch, EPOCH + 1);
            assert_eq!(
                report.entries,
                vec![ReportEntry {
                    subscription_id: SUB,
                    seq: 1,
                    bytes: 50
                }]
            );
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn assignment_sync_removes_stale_subscriptions() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    assert_eq!(session.assignment_count(), 1);

    // Reconnect with a new epoch. The master's Welcome invalidates the
    // previous assignment set until it replays it.
    session.begin_session(EPOCH + 1, 0);
    session
        .on_message(welcome(EPOCH + 1), 0, &mut meter, &mut sink)
        .unwrap();
    session
        .on_message(Message::AssignmentsComplete, 0, &mut meter, &mut sink)
        .unwrap();
    assert_eq!(session.assignment_count(), 0);
    assert_eq!(sink.applied.get(&SUB), Some(&(0, false)));
    assert!(sink.unassigned.contains(&SUB));
}

#[test]
fn assignment_sync_keeps_reassigned_subscriptions() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);

    session.begin_session(EPOCH + 1, 0);
    session
        .on_message(welcome(EPOCH + 1), 0, &mut meter, &mut sink)
        .unwrap();
    session
        .on_message(assign(SUB), 0, &mut meter, &mut sink)
        .unwrap();
    session
        .on_message(
            snapshot(SUB, EPOCH + 1, 2, 900, 0, true),
            0,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    session
        .on_message(Message::AssignmentsComplete, 0, &mut meter, &mut sink)
        .unwrap();
    assert_eq!(session.assignment_count(), 1);
    assert_eq!(session.estimated_remaining(SUB), Some(900));
}

#[test]
fn drain_is_reported_and_flushes_final_usage() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    meter.add(SUB, 50);

    let drain = Drain {
        epoch: EPOCH,
        deadline: 1_800_000_030,
        jitter_ms: 100,
        reason: DrainReason::Upgrade,
    };
    let error = session
        .on_message(Message::Drain(drain), 1_000, &mut meter, &mut sink)
        .unwrap_err();
    assert!(matches!(error, NodeError::Drain(request) if request == drain));

    let out = session.flush_report(1_000, &mut meter, &mut sink);
    assert!(matches!(
        out[0],
        Message::Report(ref report)
            if report.entries
                == vec![ReportEntry {
                    subscription_id: SUB,
                    seq: 1,
                    bytes: 50
                }]
    ));
}

#[test]
fn stale_drain_epoch_is_rejected() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    let error = session
        .on_message(
            Message::Drain(Drain {
                epoch: EPOCH + 1,
                deadline: 1_800_000_030,
                jitter_ms: 100,
                reason: DrainReason::Shutdown,
            }),
            1_000,
            &mut meter,
            &mut sink,
        )
        .unwrap_err();
    assert!(matches!(error, NodeError::StaleDrain { .. }));
}

#[test]
fn heartbeat_is_emitted_on_schedule() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);

    assert!(session.on_tick(4_999, &mut meter, &mut sink).is_empty());
    let out = session.on_tick(5_000, &mut meter, &mut sink);
    assert_eq!(out.len(), 1);
    assert!(matches!(out[0], Message::Heartbeat(_)));
}

#[test]
fn invalid_config_is_rejected() {
    let mut config = config();
    config.report_interval_ms = 0;
    assert!(matches!(
        NodeSession::new(config, EPOCH),
        Err(NodeError::InvalidConfig(_))
    ));
}

#[test]
fn clock_or_epoch_mismatches_are_not_silently_accepted() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    assert!(matches!(
        session.on_message(welcome(EPOCH + 1), 0, &mut meter, &mut sink),
        Err(NodeError::Epoch { .. })
    ));
}

#[test]
fn stale_inbounds_and_policy_generations_are_ignored() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    let current = InboundSet {
        node_id: crate::id::Id::from(1u128),
        epoch: EPOCH,
        generation: 4,
        inbounds: vec![crate::control::protocol::InboundSpec {
            id: "current".into(),
            name: "current".into(),
            protocol: "wireguard".into(),
            enabled: true,
            settings: "{}".into(),
            users: vec![],
        }],
    };
    session
        .on_message(
            Message::Inbounds(current.clone()),
            1_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    let stale = InboundSet {
        generation: 3,
        inbounds: vec![],
        ..current.clone()
    };
    session
        .on_message(Message::Inbounds(stale), 2_000, &mut meter, &mut sink)
        .unwrap();
    assert_eq!(session.inbound_generation(), 4);
    assert_eq!(sink.inbounds, Some(current));

    let policy = NodePolicy {
        node_id: crate::id::Id::from(1u128),
        epoch: EPOCH,
        generation: 9,
        inbounds: vec![],
        outbounds: vec![],
        routes: vec![],
        groups: Vec::new(),
    };
    session
        .on_message(
            Message::Policy(Box::new(policy.clone())),
            3_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    let stale = NodePolicy {
        generation: 8,
        routes: vec![crate::control::protocol::PolicyRoute {
            subscription_id: SUB,
            fwmark: 1,
            inbound_id: None,
            outbound_id: "stale".into(),
            blackhole: true,
        }],
        ..policy.clone()
    };
    session
        .on_message(
            Message::Policy(Box::new(stale)),
            4_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert_eq!(session.policy_generation(), 9);
    assert_eq!(sink.policy, Some(policy));
}
