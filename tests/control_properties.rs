//! Property tests for the control protocol codec.

use proptest::prelude::*;
use sheed::control::protocol::{
    Assign, Drain, DrainReason, ErrorCode, ErrorMessage, Heartbeat, HeartbeatAck, Hello,
    MAX_REPORTS_PER_MESSAGE, Message, NodeId, ProtocolError, Report, ReportEntry, Resync, Snapshot,
    Unassign, UnassignReason, Welcome, decode, encode,
};

fn arb_string() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9_./:-]{0,64}".prop_map(|value| value)
}

fn arb_code() -> impl Strategy<Value = ErrorCode> {
    prop_oneof![
        Just(ErrorCode::ProtocolVersion),
        Just(ErrorCode::NotRegistered),
        Just(ErrorCode::UnknownSubscription),
        Just(ErrorCode::StaleEpoch),
        Just(ErrorCode::UnexpectedMessage),
        Just(ErrorCode::SequenceGap),
        Just(ErrorCode::InvalidMessage),
        Just(ErrorCode::Internal),
        Just(ErrorCode::Unauthorized),
    ]
}

fn arb_drain_reason() -> impl Strategy<Value = DrainReason> {
    prop_oneof![
        Just(DrainReason::Upgrade),
        Just(DrainReason::Shutdown),
        Just(DrainReason::Maintenance),
    ]
}

fn arb_reason() -> impl Strategy<Value = UnassignReason> {
    prop_oneof![
        Just(UnassignReason::Expired),
        Just(UnassignReason::Revoked),
        Just(UnassignReason::Moved),
        Just(UnassignReason::Other),
    ]
}

fn arb_node_id() -> impl Strategy<Value = NodeId> {
    any::<u128>().prop_map(NodeId::from)
}

fn arb_report() -> impl Strategy<Value = Vec<ReportEntry>> {
    prop::collection::vec((1u64..=4, 1u64..=8, any::<u64>()), 0..=32).prop_map(|raw| {
        let mut last = std::collections::BTreeMap::new();
        raw.into_iter()
            .map(|(subscription_id, seq, bytes)| {
                let previous = last.entry(subscription_id).or_insert(0u64);
                *previous = previous.saturating_add(seq);
                ReportEntry {
                    subscription_id,
                    seq: *previous,
                    bytes,
                }
            })
            .collect()
    })
}

fn arb_message() -> impl Strategy<Value = Message> {
    prop_oneof![
        (
            any::<u16>(),
            arb_node_id(),
            any::<u64>(),
            arb_string(),
            arb_string()
        )
            .prop_map(
                |(protocol_version, node_id, epoch, software_version, auth_token)| {
                    Message::Hello(Hello {
                        protocol_version,
                        node_id,
                        epoch,
                        software_version,
                        auth_token,
                    })
                }
            ),
        (
            any::<u16>(),
            arb_node_id(),
            any::<u64>(),
            any::<u64>(),
            any::<u32>(),
            any::<u32>()
        )
            .prop_map(
                |(
                    protocol_version,
                    node_id,
                    epoch,
                    master_time,
                    report_interval_ms,
                    heartbeat_interval_ms,
                )| {
                    Message::Welcome(Welcome {
                        protocol_version,
                        node_id,
                        epoch,
                        master_time,
                        report_interval_ms,
                        heartbeat_interval_ms,
                    })
                }
            ),
        any::<u64>().prop_map(|subscription_id| {
            Message::Assign(Assign {
                subscription_id,
                request_id: None,
            })
        }),
        Just(Message::AssignmentsComplete),
        (any::<u64>(), arb_reason()).prop_map(|(subscription_id, reason)| {
            Message::Unassign(Unassign {
                subscription_id,
                reason,
                request_id: None,
            })
        }),
        (
            any::<u64>(),
            any::<u64>(),
            any::<u64>(),
            any::<u64>(),
            any::<u64>(),
            any::<bool>()
        )
            .prop_map(
                |(subscription_id, epoch, version, remaining_bytes, acked_report_seq, enabled)| {
                    Message::Snapshot(Snapshot {
                        subscription_id,
                        epoch,
                        version,
                        remaining_bytes,
                        acked_report_seq,
                        enabled,
                        request_id: None,
                    })
                }
            ),
        (any::<u64>(), arb_report())
            .prop_map(|(epoch, entries)| Message::Report(Report { epoch, entries })),
        (any::<u64>(), any::<u64>())
            .prop_map(|(epoch, nonce)| { Message::Heartbeat(Heartbeat { epoch, nonce }) }),
        (any::<u64>(), any::<u64>()).prop_map(|(nonce, master_time)| {
            Message::HeartbeatAck(HeartbeatAck { nonce, master_time })
        }),
        (any::<u64>(), any::<u64>(), any::<u64>()).prop_map(
            |(subscription_id, epoch, acked_report_seq)| {
                Message::Resync(Resync {
                    subscription_id,
                    epoch,
                    acked_report_seq,
                })
            }
        ),
        (arb_code(), arb_string())
            .prop_map(|(code, detail)| { Message::Error(ErrorMessage { code, detail }) }),
        (any::<u64>(), any::<u64>(), any::<u32>(), arb_drain_reason()).prop_map(
            |(epoch, deadline, jitter_ms, reason)| {
                Message::Drain(Drain {
                    epoch,
                    deadline,
                    jitter_ms,
                    reason,
                })
            }
        ),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn message_codec_roundtrips(message in arb_message()) {
        let bytes = encode(&message).unwrap();
        let decoded = decode(&bytes).unwrap();
        prop_assert_eq!(decoded, message);
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..=4096)) {
        let _ = decode(&bytes);
    }

    #[test]
    fn oversized_reports_are_rejected_after_decoding(extra in 1usize..=16) {
        let message = Message::Report(Report {
            epoch: 1,
            entries: vec![
                ReportEntry {
                    subscription_id: 1,
                    seq: 1,
                    bytes: 0,
                };
                MAX_REPORTS_PER_MESSAGE + extra
            ],
        });
        let bytes = encode(&message).unwrap();
        prop_assert!(matches!(
            decode(&bytes),
            Err(ProtocolError::TooManyReports(_))
        ));
    }

    #[test]
    fn arbitrary_message_validation_is_total(message in arb_message()) {
        // Validation must never panic, whether it accepts or rejects.
        let _ = message.validate();
    }
}

mod semantic_validation {
    use super::*;
    use sheed::control::{
        InboundSet, InboundSpec, InboundUser, ListenerGroup, NodeCapabilities, NodeHealth,
        NodeMetrics, NodePolicy, NodeStateReport, OutboundSpec, PROTOCOL_VERSION, PolicyRoute,
        RouteMetrics,
    };
    use sheed::replica::{
        ReplicaChunk, ReplicaContract, ReplicaDelta, ReplicaDeltaV2, ReplicaManifestV2,
        ReplicaPage, ReplicaSubscription, ReplicaTemplate, token_hash,
    };

    fn inbound() -> InboundSpec {
        InboundSpec {
            id: "in-1".into(),
            name: "wg".into(),
            protocol: "wireguard".into(),
            enabled: true,
            settings: "{}".into(),
            users: vec![InboundUser {
                subscription_id: 42,
                enabled: true,
                credentials: "{}".into(),
            }],
        }
    }

    fn outbound() -> OutboundSpec {
        OutboundSpec {
            id: "out-1".into(),
            name: "direct".into(),
            protocol: "direct".into(),
            enabled: true,
            settings: "{}".into(),
        }
    }

    fn policy() -> NodePolicy {
        NodePolicy {
            node_id: NodeId::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![inbound()],
            outbounds: vec![outbound()],
            routes: vec![PolicyRoute {
                subscription_id: 42,
                fwmark: 1_000,
                inbound_id: Some("in-1".into()),
                outbound_id: "out-1".into(),
                blackhole: false,
            }],
            groups: vec![ListenerGroup {
                inbound_id: "in-1".into(),
                outbound_id: "out-1".into(),
                port: 51_820,
                address: "10.66.0.1/24".into(),
                fwmark: 1,
            }],
        }
    }

    #[test]
    fn policy_validation_rejects_duplicate_and_dangling_references() {
        assert!(Message::Policy(Box::new(policy())).validate().is_ok());

        let mut duplicate_inbound = policy();
        duplicate_inbound.inbounds.push(inbound());
        assert!(
            Message::Policy(Box::new(duplicate_inbound))
                .validate()
                .is_err()
        );

        let mut duplicate_user = policy();
        duplicate_user.inbounds[0].users.push(InboundUser {
            subscription_id: 42,
            enabled: false,
            credentials: "{}".into(),
        });
        assert!(
            Message::Policy(Box::new(duplicate_user))
                .validate()
                .is_err()
        );

        let mut duplicate_outbound = policy();
        duplicate_outbound.outbounds.push(outbound());
        assert!(
            Message::Policy(Box::new(duplicate_outbound))
                .validate()
                .is_err()
        );

        let mut duplicate_route = policy();
        duplicate_route.routes.push(PolicyRoute {
            outbound_id: "out-2".into(),
            ..duplicate_route.routes[0].clone()
        });
        assert!(
            Message::Policy(Box::new(duplicate_route))
                .validate()
                .is_err()
        );

        let mut unknown_inbound = policy();
        unknown_inbound.routes[0].inbound_id = Some("missing-in".into());
        assert!(
            Message::Policy(Box::new(unknown_inbound))
                .validate()
                .is_err()
        );

        let mut unknown_outbound = policy();
        unknown_outbound.routes[0].outbound_id = "missing-out".into();
        assert!(
            Message::Policy(Box::new(unknown_outbound))
                .validate()
                .is_err()
        );

        let mut blackhole = policy();
        blackhole.routes[0].outbound_id = "missing-out".into();
        blackhole.routes[0].blackhole = true;
        assert!(Message::Policy(Box::new(blackhole)).validate().is_ok());

        let mut duplicate_group = policy();
        duplicate_group.groups.push(ListenerGroup {
            port: 51_821,
            ..duplicate_group.groups[0].clone()
        });
        assert!(
            Message::Policy(Box::new(duplicate_group))
                .validate()
                .is_err()
        );

        let mut duplicate_port = policy();
        duplicate_port.groups.push(ListenerGroup {
            outbound_id: "out-2".into(),
            inbound_id: "in-2".into(),
            address: "10.67.0.1/24".into(),
            ..duplicate_port.groups[0].clone()
        });
        assert!(
            Message::Policy(Box::new(duplicate_port))
                .validate()
                .is_err()
        );

        let mut unknown_group_inbound = policy();
        unknown_group_inbound.groups[0].inbound_id = "missing-in".into();
        assert!(
            Message::Policy(Box::new(unknown_group_inbound))
                .validate()
                .is_err()
        );

        let mut unknown_group_outbound = policy();
        unknown_group_outbound.groups[0].outbound_id = "missing-out".into();
        assert!(
            Message::Policy(Box::new(unknown_group_outbound))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn inbound_set_validation_rejects_duplicate_ids_and_users() {
        let set = InboundSet {
            node_id: NodeId::from(7u128),
            epoch: 1,
            generation: 1,
            inbounds: vec![inbound()],
        };
        assert!(Message::Inbounds(set.clone()).validate().is_ok());

        let mut duplicate_id = set.clone();
        duplicate_id.inbounds.push(inbound());
        assert!(Message::Inbounds(duplicate_id).validate().is_err());

        let mut duplicate_user = set;
        duplicate_user.inbounds[0].users.push(InboundUser {
            subscription_id: 42,
            enabled: true,
            credentials: "{}".into(),
        });
        assert!(Message::Inbounds(duplicate_user).validate().is_err());
    }

    fn delta() -> ReplicaDelta {
        ReplicaDelta {
            from_generation: 1,
            generation: 2,
            templates: vec![ReplicaTemplate {
                template_id: "t1".into(),
                name: "Default".into(),
                content: "<p>{{ name }}</p>".into(),
                enabled: true,
            }],
            pages: vec![ReplicaPage {
                user_id: 7,
                template_id: Some("t1".into()),
                settings: "{}".into(),
            }],
            subscriptions: vec![ReplicaSubscription {
                subscription_id: 42,
                token_hash: token_hash("token"),
                user_id: 7,
                name: Some("Main".into()),
                access_group_id: Some("ag".into()),
                access_group_name: "Eco".into(),
                access_group_description: String::new(),
                created_at: 1,
            }],
            deletes: vec![99],
            lease_until: 100,
            upstream_url: "https://panel.example".into(),
            min_generation: 2,
        }
    }

    #[test]
    fn report_metrics_and_state_validation_rejects_inconsistent_records() {
        let invalid_report = Message::Report(Report {
            epoch: 1,
            entries: vec![
                ReportEntry {
                    subscription_id: 42,
                    seq: 2,
                    bytes: 1,
                },
                ReportEntry {
                    subscription_id: 42,
                    seq: 2,
                    bytes: 1,
                },
            ],
        });
        assert!(invalid_report.validate().is_err());
        assert!(
            Message::Report(Report {
                epoch: 1,
                entries: vec![ReportEntry {
                    subscription_id: 42,
                    seq: 0,
                    bytes: 1,
                }],
            })
            .validate()
            .is_err()
        );

        let route = RouteMetrics {
            subscription_id: 42,
            fwmark: 1000,
            rx_bytes: 0,
            tx_bytes: 0,
            rx_packets: 0,
            tx_packets: 0,
            drops: 0,
        };
        let mut metrics = NodeMetrics {
            node_id: NodeId::from(7u128),
            epoch: 1,
            boot_id: "boot-1".into(),
            seq: 1,
            sampled_at: 1,
            health: NodeHealth::default(),
            cores: Vec::new(),
            routes: vec![route.clone()],
        };
        assert!(
            Message::NodeMetrics(Box::new(metrics.clone()))
                .validate()
                .is_ok()
        );
        metrics.routes.push(route);
        assert!(Message::NodeMetrics(Box::new(metrics)).validate().is_err());

        let state = || NodeStateReport {
            node_id: NodeId::from(7u128),
            epoch: 1,
            sampled_at: 1,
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
                features: vec!["nftables".into()],
                cores: Vec::new(),
            },
        };
        assert!(Message::NodeState(Box::new(state())).validate().is_ok());

        let mut wrong_version = state();
        wrong_version.capabilities.protocol_version = PROTOCOL_VERSION + 1;
        assert!(
            Message::NodeState(Box::new(wrong_version))
                .validate()
                .is_err()
        );

        let mut duplicate_feature = state();
        duplicate_feature
            .capabilities
            .features
            .push("nftables".into());
        assert!(
            Message::NodeState(Box::new(duplicate_feature))
                .validate()
                .is_err()
        );

        let mut missing_checksum = state();
        missing_checksum.applied_policy_generation = 1;
        assert!(
            Message::NodeState(Box::new(missing_checksum))
                .validate()
                .is_err()
        );

        let mut orphan_checksum = state();
        orphan_checksum.policy_checksum = 7;
        assert!(
            Message::NodeState(Box::new(orphan_checksum))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn replica_validation_rejects_generation_and_duplicate_conflicts() {
        assert!(Message::ReplicaDelta(Box::new(delta())).validate().is_ok());

        let mut equal_generation = delta();
        equal_generation.from_generation = equal_generation.generation;
        assert!(
            Message::ReplicaDelta(Box::new(equal_generation))
                .validate()
                .is_err()
        );

        let mut duplicate_template = delta();
        duplicate_template
            .templates
            .push(delta().templates[0].clone());
        assert!(
            Message::ReplicaDelta(Box::new(duplicate_template))
                .validate()
                .is_err()
        );

        let mut duplicate_page = delta();
        duplicate_page.pages.push(delta().pages[0].clone());
        assert!(
            Message::ReplicaDelta(Box::new(duplicate_page))
                .validate()
                .is_err()
        );

        let mut duplicate_subscription = delta();
        duplicate_subscription
            .subscriptions
            .push(delta().subscriptions[0].clone());
        assert!(
            Message::ReplicaDelta(Box::new(duplicate_subscription))
                .validate()
                .is_err()
        );

        let mut duplicate_delete = delta();
        duplicate_delete.deletes.push(99);
        assert!(
            Message::ReplicaDelta(Box::new(duplicate_delete))
                .validate()
                .is_err()
        );

        let mut overlapping_delete = delta();
        overlapping_delete.deletes.push(42);
        assert!(
            Message::ReplicaDelta(Box::new(overlapping_delete))
                .validate()
                .is_err()
        );

        assert!(
            Message::ReplicaChunk(ReplicaChunk {
                generation: 2,
                offset: u64::MAX - 1,
                data: vec![0; 4],
            })
            .validate()
            .is_err()
        );
    }

    #[test]
    fn replica_v2_messages_require_the_panel_only_contract() {
        let contract = ReplicaContract::panel_only();
        let manifest = ReplicaManifestV2 {
            generation: 2,
            total_bytes: 10,
            sha256: "a".repeat(64),
            lease_until: 100,
            upstream_url: "https://panel.example".into(),
            min_generation: 2,
            resume_offset: 0,
            contract,
        };
        assert!(
            Message::ReplicaManifestV2(manifest.clone())
                .validate()
                .is_ok()
        );

        let mut exposed = manifest.clone();
        exposed.contract.live_data = true;
        assert!(Message::ReplicaManifestV2(exposed).validate().is_err());

        let mut wrong_version = manifest;
        wrong_version.contract.protocol_version = 1;
        assert!(
            Message::ReplicaManifestV2(wrong_version)
                .validate()
                .is_err()
        );

        let delta = delta();
        let v2 = ReplicaDeltaV2 {
            from_generation: delta.from_generation,
            generation: delta.generation,
            templates: delta.templates,
            pages: delta.pages,
            subscriptions: delta.subscriptions,
            deletes: delta.deletes,
            lease_until: delta.lease_until,
            upstream_url: delta.upstream_url,
            min_generation: delta.min_generation,
            contract,
        };
        assert!(
            Message::ReplicaDeltaV2(Box::new(v2.clone()))
                .validate()
                .is_ok()
        );
        let mut exposed = v2;
        exposed.contract.profiles = true;
        assert!(
            Message::ReplicaDeltaV2(Box::new(exposed))
                .validate()
                .is_err()
        );
    }
}
