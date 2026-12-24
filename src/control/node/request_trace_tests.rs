use super::tests_support::*;
use super::*;

#[test]
fn tracks_request_ids_from_assign_and_snapshot() {
    let mut session = NodeSession::new(config(), 1).unwrap();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    session
        .on_message(welcome(1), 0, &mut meter, &mut sink)
        .unwrap();
    session
        .on_message(
            Message::Assign(Assign {
                subscription_id: SUB,
                request_id: Some("req-assign".into()),
            }),
            0,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert_eq!(session.request_id_for(SUB), Some("req-assign"));
    session
        .on_message(
            Message::Snapshot(Snapshot {
                subscription_id: SUB,
                epoch: 1,
                version: 1,
                remaining_bytes: 100,
                acked_report_seq: 0,
                enabled: true,
                request_id: Some("req-snapshot".into()),
            }),
            0,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert_eq!(session.request_id_for(SUB), Some("req-snapshot"));
}

#[test]
fn metrics_are_sampled_while_unregistered() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    session.on_tick(1_000, &mut meter, &mut sink);
    assert_eq!(sink.metric_samples, 1);
    session.on_tick(1_500, &mut meter, &mut sink);
    assert_eq!(sink.metric_samples, 1);
    session.on_tick(2_000, &mut meter, &mut sink);
    assert_eq!(sink.metric_samples, 2);
}

#[test]
fn lease_closes_and_reopens_a_subscription_locally() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    assert_eq!(sink.applied.get(&SUB), Some(&(1000, true)));

    session
        .on_message(
            Message::Lease(Lease {
                node_id: crate::id::Id::from(1u128),
                subscription_id: SUB,
                version: 1,
                active_until: 10,
            }),
            1_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    session.on_tick(9_999, &mut meter, &mut sink);
    assert_eq!(sink.applied.get(&SUB), Some(&(1000, true)));

    // The panel is gone and the lease expires even with zero new bytes.
    session.on_tick(10_000, &mut meter, &mut sink);
    assert_eq!(sink.applied.get(&SUB), Some(&(0, false)));

    // A stale lease must not reopen it.
    session
        .on_message(
            Message::Lease(Lease {
                node_id: crate::id::Id::from(1u128),
                subscription_id: SUB,
                version: 0,
                active_until: u64::MAX,
            }),
            10_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert_eq!(sink.applied.get(&SUB), Some(&(0, false)));

    // A fresh snapshot is authoritative and clears the old lease.
    session
        .on_message(
            snapshot(SUB, EPOCH, 2, 1000, 0, true),
            10_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert_eq!(sink.applied.get(&SUB), Some(&(1000, true)));
}

#[test]
fn exported_state_restores_quota_and_throttle_while_offline() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    session
        .on_message(
            Message::Lease(Lease {
                node_id: crate::id::Id::from(1u128),
                subscription_id: SUB,
                version: 1,
                active_until: 100,
            }),
            1_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    meter.add(SUB, 300);
    session.on_tick(1_000, &mut meter, &mut sink);

    let state = session.export_state(1_000);
    let mut restored = test_session();
    restored.restore_state(state).unwrap();
    let mut restored_sink = FakeSink::default();
    restored.reapply_restored(&mut restored_sink, 50_000);
    assert_eq!(restored.assignment_count(), 1);
    assert_eq!(restored.estimated_remaining(SUB), Some(700));
    assert_eq!(restored_sink.applied.get(&SUB), Some(&(1000, true)));
    assert!(restored_sink.assigned.contains(&SUB));

    // The runtime starts a fresh control session before ticking.
    restored.begin_session(EPOCH + 1, 50_000);
    restored.on_tick(100_000, &mut meter, &mut restored_sink);
    assert_eq!(restored_sink.applied.get(&SUB), Some(&(0, false)));
}

#[test]
fn restoring_another_nodes_state_is_rejected() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    let mut state = session.export_state(1_000);
    state.node_id = crate::id::Id::from(9u128);
    assert!(matches!(
        session.restore_state(state),
        Err(NodeError::NodeId { .. })
    ));
}

#[test]
fn replica_ready_drives_hello_chunk_acks_and_leases() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink {
        replica_enabled: true,
        replica_generation: 7,
        ..FakeSink::default()
    };
    register(&mut session, &mut meter, &mut sink);
    session
        .on_message(Message::ReplicaReady, 1_000, &mut meter, &mut sink)
        .unwrap();
    let out = session.on_tick(1_000, &mut meter, &mut sink);
    assert!(out.iter().any(|message| matches!(
        message,
        Message::ReplicaHello(hello) if hello.have_generation == 7
    )));
    let out = session.on_tick(2_000, &mut meter, &mut sink);
    assert!(
        !out.iter()
            .any(|message| matches!(message, Message::ReplicaHello(_)))
    );

    session
        .on_message(
            Message::ReplicaManifest(ReplicaManifest {
                generation: 8,
                total_bytes: 3,
                sha256: "abc".into(),
                lease_until: 100,
                upstream_url: "https://panel.example".into(),
                min_generation: 8,
                resume_offset: 0,
            }),
            3_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert_eq!(
        sink.replica_manifest.as_ref().map(|m| m.generation),
        Some(8)
    );
    let out = session
        .on_message(
            Message::ReplicaChunk(ReplicaChunk {
                generation: 8,
                offset: 0,
                data: b"abc".to_vec(),
            }),
            3_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert!(matches!(
        out.as_slice(),
        [Message::ReplicaAck(ack)] if ack.next_offset == 3
    ));
    assert_eq!(sink.replica_chunks, 1);

    session
        .on_message(
            Message::ReplicaDelta(Box::new(crate::replica::ReplicaDelta {
                from_generation: 7,
                generation: 8,
                templates: vec![],
                pages: vec![],
                subscriptions: vec![],
                deletes: vec![],
                lease_until: 100,
                upstream_url: "https://panel.example".into(),
                min_generation: 8,
            })),
            4_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert_eq!(sink.replica_delta_generation, Some(8));
    session
        .on_message(
            Message::ReplicaLease(ReplicaLease {
                generation: 8,
                lease_until: 100,
                upstream_url: "https://panel.example".into(),
                min_generation: 8,
            }),
            4_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert_eq!(sink.replica_lease_generation, Some(8));
}

#[test]
fn replica_stream_rejects_stale_manifests_and_acknowledges_only_valid_chunks() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink {
        replica_enabled: true,
        replica_generation: 7,
        ..FakeSink::default()
    };
    register(&mut session, &mut meter, &mut sink);
    session
        .on_message(Message::ReplicaReady, 1_000, &mut meter, &mut sink)
        .unwrap();

    session
        .on_message(
            Message::ReplicaManifest(ReplicaManifest {
                generation: 6,
                total_bytes: 3,
                sha256: "ab".repeat(32),
                lease_until: 100,
                upstream_url: "https://panel.example".into(),
                min_generation: 6,
                resume_offset: 0,
            }),
            2_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert!(sink.replica_manifest.is_none(), "stale manifest ignored");

    session
        .on_message(
            Message::ReplicaManifest(ReplicaManifest {
                generation: 8,
                total_bytes: 6,
                sha256: "ab".repeat(32),
                lease_until: 100,
                upstream_url: "https://panel.example".into(),
                min_generation: 8,
                resume_offset: 0,
            }),
            2_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert!(sink.replica_manifest.is_some());

    let out_of_order = session.on_message(
        Message::ReplicaChunk(ReplicaChunk {
            generation: 8,
            offset: 3,
            data: b"abc".to_vec(),
        }),
        2_100,
        &mut meter,
        &mut sink,
    );
    assert!(out_of_order.is_err());
    assert_eq!(sink.replica_chunks, 0);

    sink.replica_chunk_outcome = Some(crate::replica::ReplicaChunkOutcome::Partial);
    let out = session
        .on_message(
            Message::ReplicaChunk(ReplicaChunk {
                generation: 8,
                offset: 0,
                data: b"abc".to_vec(),
            }),
            2_200,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert!(matches!(
        out.as_slice(),
        [Message::ReplicaAck(ack)] if ack.next_offset == 3
    ));

    sink.replica_chunk_outcome = Some(crate::replica::ReplicaChunkOutcome::Rejected);
    let out = session
        .on_message(
            Message::ReplicaChunk(ReplicaChunk {
                generation: 8,
                offset: 3,
                data: b"def".to_vec(),
            }),
            2_300,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    assert!(out.is_empty(), "rejected chunk must not be acknowledged");
    assert_eq!(sink.replica_chunks, 2);
    let out = session.on_tick(2_300, &mut meter, &mut sink);
    assert!(
        out.iter()
            .any(|message| matches!(message, Message::ReplicaHello(_)))
    );

    // A chunk without an active manifest is rejected rather than acknowledged.
    assert!(
        session
            .on_message(
                Message::ReplicaChunk(ReplicaChunk {
                    generation: 8,
                    offset: 0,
                    data: b"abc".to_vec(),
                }),
                2_400,
                &mut meter,
                &mut sink,
            )
            .is_err()
    );
}
