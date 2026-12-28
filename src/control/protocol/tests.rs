use super::*;

fn hello() -> Message {
    Message::Hello(Hello {
        protocol_version: PROTOCOL_VERSION,
        node_id: crate::id::Id::from(7u128),
        epoch: 11,
        software_version: "sheed-node/0.1".into(),
        auth_token: "test-token".into(),
    })
}

fn snapshot() -> Message {
    Message::Snapshot(Snapshot {
        subscription_id: 42,
        epoch: 11,
        version: 3,
        remaining_bytes: 1 << 30,
        acked_report_seq: 9,
        enabled: true,
        request_id: None,
    })
}

#[test]
fn node_state_rejects_oversized_capabilities() {
    let mut state = NodeStateReport {
        node_id: crate::id::Id::from(7u128),
        epoch: 11,
        sampled_at: 0,
        applied_policy_generation: 0,
        applied_inbound_generation: 0,
        policy_checksum: 0,
        last_error: None,
        apply_ms: 0,
        blackholed_routes: 0,
        capabilities: NodeCapabilities {
            protocol_version: PROTOCOL_VERSION,
            os: "linux".into(),
            arch: "x86_64".into(),
            kernel_release: "6.8.0".into(),
            features: vec!["x".into(); MAX_NODE_FEATURES + 1],
            cores: vec![],
        },
    };
    assert!(
        Message::NodeState(Box::new(state.clone()))
            .validate()
            .is_err()
    );
    state.capabilities.features.clear();
    assert!(
        Message::NodeState(Box::new(state.clone()))
            .validate()
            .is_ok()
    );
    state.last_error = Some("e".repeat(MAX_STRING_BYTES + 1));
    assert!(Message::NodeState(Box::new(state)).validate().is_err());
}

#[test]
fn policy_checksum_is_deterministic() {
    let policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 11,
        generation: 4,
        inbounds: vec![],
        outbounds: vec![],
        routes: vec![],

        groups: Vec::new(),
    };
    assert_eq!(policy_checksum(&policy), policy_checksum(&policy.clone()));
    let mut changed = policy.clone();
    changed.generation = 5;
    assert_ne!(policy_checksum(&policy), policy_checksum(&changed));
}

#[test]
fn messages_roundtrip() {
    for message in [
        hello(),
        snapshot(),
        Message::Lease(Lease {
            node_id: crate::id::Id::from(7u128),
            subscription_id: 42,
            version: 3,
            active_until: 1_800_003_600,
        }),
        Message::Welcome(Welcome {
            protocol_version: PROTOCOL_VERSION,
            node_id: crate::id::Id::from(7u128),
            epoch: 11,
            master_time: 1_800_000_000,
            report_interval_ms: 10_000,
            heartbeat_interval_ms: 30_000,
        }),
        Message::Assign(Assign {
            subscription_id: 42,
            request_id: None,
        }),
        Message::AssignmentsComplete,
        Message::Unassign(Unassign {
            subscription_id: 42,
            reason: UnassignReason::Expired,
            request_id: None,
        }),
        Message::Report(Report {
            epoch: 11,
            entries: vec![
                ReportEntry {
                    subscription_id: 42,
                    seq: 1,
                    bytes: 123,
                },
                ReportEntry {
                    subscription_id: 43,
                    seq: 1,
                    bytes: 456,
                },
            ],
        }),
        Message::Heartbeat(Heartbeat {
            epoch: 11,
            nonce: 5,
        }),
        Message::HeartbeatAck(HeartbeatAck {
            nonce: 5,
            master_time: 1_800_000_001,
        }),
        Message::Resync(Resync {
            subscription_id: 42,
            epoch: 11,
            acked_report_seq: 8,
        }),
        Message::Drain(Drain {
            epoch: 11,
            deadline: 1_800_000_030,
            jitter_ms: 2_500,
            reason: DrainReason::Upgrade,
        }),
        Message::Error(ErrorMessage {
            code: ErrorCode::StaleEpoch,
            detail: "old epoch".into(),
        }),
        Message::Inbounds(InboundSet {
            node_id: crate::id::Id::from(7u128),
            epoch: 11,
            generation: 3,
            inbounds: vec![InboundSpec {
                id: "inbound-1".into(),
                name: "wg-main".into(),
                protocol: "wireguard".into(),
                enabled: true,
                settings: "{}".into(),
                users: vec![InboundUser {
                    subscription_id: 42,
                    enabled: true,
                    credentials: "{}".into(),
                }],
            }],
        }),
        Message::Policy(Box::new(NodePolicy {
            node_id: crate::id::Id::from(7u128),
            epoch: 11,
            generation: 4,
            inbounds: vec![InboundSpec {
                id: "inbound-1".into(),
                name: "wg-main".into(),
                protocol: "wireguard".into(),
                enabled: true,
                settings: "{}".into(),
                users: vec![],
            }],
            outbounds: vec![OutboundSpec {
                id: "outbound-1".into(),
                name: "direct".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            }],
            routes: vec![PolicyRoute {
                subscription_id: 42,
                fwmark: 1000,
                inbound_id: None,
                outbound_id: "outbound-1".into(),
                blackhole: false,
            }],

            groups: Vec::new(),
        })),
        Message::NodeMetrics(Box::new(NodeMetrics {
            node_id: crate::id::Id::from(7u128),
            epoch: 11,
            boot_id: "boot-1".into(),
            seq: 1,
            sampled_at: 1_800_000_000,
            health: NodeHealth {
                load1_centi: 10,
                mem_used_bytes: 20,
                mem_total_bytes: 30,
                process_rss_bytes: 40,
                uptime_secs: 50,
            },
            cores: vec![CoreMetrics {
                core: "wireguard".into(),
                running: true,
                sessions: 1,
                rx_bytes: 2,
                tx_bytes: 3,
                drops: 0,
                requests: 0,
                auth_failures: 0,
            }],
            routes: vec![RouteMetrics {
                subscription_id: 42,
                fwmark: 1000,
                rx_bytes: 10,
                tx_bytes: 20,
                rx_packets: 1,
                tx_packets: 2,
                drops: 0,
            }],
        })),
        Message::NodeState(Box::new(NodeStateReport {
            node_id: crate::id::Id::from(7u128),
            epoch: 11,
            sampled_at: 1_800_000_000,
            applied_policy_generation: 4,
            applied_inbound_generation: 3,
            policy_checksum: 0x1234_5678_9abc_def0,
            last_error: None,
            apply_ms: 0,
            blackholed_routes: 0,
            capabilities: NodeCapabilities {
                protocol_version: PROTOCOL_VERSION,
                os: "linux".into(),
                arch: "x86_64".into(),
                kernel_release: "6.8.0".into(),
                features: vec!["nftables".into(), "wireguard".into()],
                cores: vec![CoreCapability {
                    core: "wireguard".into(),
                    available: true,
                    version: Some("wireguard-tools v1.0.20210914".into()),
                }],
            },
        })),
    ] {
        let bytes = encode(&message).unwrap();
        let decoded = decode(&bytes).unwrap();
        assert_eq!(decoded, message);
    }
}

#[test]
fn update_messages_roundtrip_and_enforce_bounds() {
    let command = NodeUpdateCommand {
        job_id: 7,
        target_version: "0.1.5".into(),
        tag: "v0.1.5".into(),
        asset_name: "sheed-node-linux-amd64".into(),
        download_url:
            "https://github.com/mehrnet/sheed/releases/download/v0.1.5/sheed-node-linux-amd64"
                .into(),
        checksum_sha256: "a".repeat(64),
        size: Some(1024),
    };
    let message = Message::NodeUpdate(command.clone());
    assert!(message.validate().is_ok());
    let decoded = decode(&encode(&message).unwrap()).unwrap();
    assert_eq!(decoded, message);

    let progress = Message::NodeUpdateProgress(NodeUpdateProgress {
        node_id: crate::id::Id::from(7u128),
        job_id: 7,
        status: "downloading".into(),
        progress: 50,
        bytes_downloaded: 512,
        bytes_total: Some(1024),
        message: Some("downloading".into()),
        error: None,
    });
    assert!(progress.validate().is_ok());
    let decoded = decode(&encode(&progress).unwrap()).unwrap();
    assert_eq!(decoded, progress);
    assert!(Message::UpdateReady.validate().is_ok());

    let mut bad_progress = progress;
    if let Message::NodeUpdateProgress(value) = &mut bad_progress {
        value.progress = 101;
    }
    assert!(bad_progress.validate().is_err());

    let mut bad_command = Message::NodeUpdate(command);
    if let Message::NodeUpdate(value) = &mut bad_command {
        value.checksum_sha256 = "zz".into();
    }
    assert!(bad_command.validate().is_err());
}

#[test]
fn oversized_report_is_rejected() {
    let message = Message::Report(Report {
        epoch: 1,
        entries: vec![
            ReportEntry {
                subscription_id: 1,
                seq: 1,
                bytes: 0,
            };
            MAX_REPORTS_PER_MESSAGE + 1
        ],
    });
    assert!(matches!(
        message.validate(),
        Err(ProtocolError::TooManyReports(_))
    ));
}

#[test]
fn garbage_does_not_panic() {
    for bytes in [
        &[][..],
        &[0xff][..],
        &[0xff; 1024][..],
        &[0x00, 0x01, 0x02][..],
    ] {
        let _ = decode(bytes);
    }
}

#[test]
fn replica_messages_enforce_bounds_and_generations() {
    use crate::replica::{
        MAX_CHUNK_BYTES, MAX_DELTA_DELETES, MAX_SNAPSHOT_BYTES, ReplicaChunk, ReplicaDelta,
        ReplicaManifest,
    };
    let valid = ReplicaManifest {
        generation: 2,
        total_bytes: 10,
        sha256: "ab".repeat(32),
        lease_until: 100,
        upstream_url: "https://panel.example".into(),
        min_generation: 1,
        resume_offset: 0,
    };
    assert!(Message::ReplicaManifest(valid.clone()).validate().is_ok());
    assert!(
        Message::ReplicaManifest(ReplicaManifest {
            total_bytes: MAX_SNAPSHOT_BYTES + 1,
            ..valid.clone()
        })
        .validate()
        .is_err()
    );
    assert!(
        Message::ReplicaManifest(ReplicaManifest {
            sha256: "not-hex".into(),
            ..valid.clone()
        })
        .validate()
        .is_err()
    );
    assert!(
        Message::ReplicaManifest(ReplicaManifest {
            min_generation: 3,
            ..valid
        })
        .validate()
        .is_err()
    );
    assert!(
        Message::ReplicaChunk(ReplicaChunk {
            generation: 2,
            offset: 0,
            data: Vec::new(),
        })
        .validate()
        .is_err()
    );
    assert!(
        Message::ReplicaChunk(ReplicaChunk {
            generation: 2,
            offset: 0,
            data: vec![0; MAX_CHUNK_BYTES + 1],
        })
        .validate()
        .is_err()
    );
    assert!(
        Message::ReplicaDelta(Box::new(ReplicaDelta {
            from_generation: 3,
            generation: 2,
            templates: Vec::new(),
            pages: Vec::new(),
            subscriptions: Vec::new(),
            deletes: Vec::new(),
            lease_until: 100,
            upstream_url: "https://panel.example".into(),
            min_generation: 1,
        }))
        .validate()
        .is_err()
    );
    assert!(
        Message::ReplicaDelta(Box::new(ReplicaDelta {
            from_generation: 1,
            generation: 2,
            templates: Vec::new(),
            pages: Vec::new(),
            subscriptions: Vec::new(),
            deletes: vec![0; MAX_DELTA_DELETES + 1],
            lease_until: 100,
            upstream_url: "https://panel.example".into(),
            min_generation: 1,
        }))
        .validate()
        .is_err()
    );
}

#[test]
fn node_ingest_sequence_bounds_and_empty_metric_boot_ids_are_rejected() {
    let entry = NodeLogEntry {
        level: "info".into(),
        message: "hello".into(),
        context: None,
    };
    let valid = Message::NodeIngest(NodeIngestBatch {
        node_id: crate::id::Id::from(7u128),
        boot_id: "spool-1".into(),
        first_seq: 1,
        last_seq: 1,
        entries: vec![entry.clone()],
    });
    assert!(valid.validate().is_ok());

    let overflow = Message::NodeIngest(NodeIngestBatch {
        node_id: crate::id::Id::from(7u128),
        boot_id: "spool-1".into(),
        first_seq: u64::MAX,
        last_seq: u64::MAX,
        entries: vec![entry.clone()],
    });
    assert!(overflow.validate().is_err());

    let too_large = Message::NodeIngest(NodeIngestBatch {
        node_id: crate::id::Id::from(7u128),
        boot_id: "spool-1".into(),
        first_seq: 1,
        last_seq: (i64::MAX as u64) + 1,
        entries: vec![entry],
    });
    assert!(too_large.validate().is_err());

    let metrics = Message::MetricsBatch(Box::new(MetricsBatch {
        node_id: crate::id::Id::from(7u128),
        boot_id: String::new(),
        samples: vec![MetricRollup {
            minute: 1,
            scope: "route".into(),
            key: "1".into(),
            metric: "rx_bytes".into(),
            value: 1,
        }],
    }));
    assert!(metrics.validate().is_err());
}
