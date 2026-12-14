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

fn arb_entry() -> impl Strategy<Value = ReportEntry> {
    (any::<u64>(), any::<u64>(), any::<u64>()).prop_map(|(subscription_id, seq, bytes)| {
        ReportEntry {
            subscription_id,
            seq,
            bytes,
        }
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
        (any::<u64>(), prop::collection::vec(arb_entry(), 0..=32))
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
