use super::*;
use crate::control::protocol::ReportEntry;

fn node_a() -> NodeId {
    NodeId::from(1u128)
}

#[test]
fn backwards_clock_steps_are_clamped() {
    let mut hub = MasterHub::new(MasterConfig::default()).unwrap();
    hub.insert_empty_subscription(42).unwrap();
    hub.activate(
        42,
        crate::billing::Quota {
            bytes: Some(10 * crate::billing::GB),
            expires_at: Some(1_800_000_000 + 720 * 3600),
            schedule: None,
            priority: 0,
            burnable: true,
        },
        1_800_000_000,
    )
    .unwrap();
    hub.assign(node_a(), 42, 1_800_000_000).unwrap();
    let conn = hub.connect();
    let _ = hub.handle(
        conn,
        Message::Hello(Hello {
            protocol_version: PROTOCOL_VERSION,
            node_id: node_a(),
            epoch: 7,
            software_version: "test".into(),
            auth_token: "test-token".into(),
        }),
        1_800_000_000,
    );

    let _ = hub.handle(
        conn,
        Message::Report(Report {
            epoch: 7,
            entries: vec![ReportEntry {
                subscription_id: 42,
                seq: 1,
                bytes: 100,
            }],
        }),
        1_800_000_010,
    );
    assert_eq!(hub.now(), 1_800_000_010);

    // The system clock steps back, but the report still applies at the
    // last accepted time.
    let out = hub.handle(
        conn,
        Message::Report(Report {
            epoch: 7,
            entries: vec![ReportEntry {
                subscription_id: 42,
                seq: 2,
                bytes: 100,
            }],
        }),
        1_800_000_005,
    );
    assert!(
        out.iter()
            .any(|(_, message)| matches!(message, Message::Snapshot(_)))
    );
    assert_eq!(hub.now(), 1_800_000_010);
    assert_eq!(
        hub.registry()
            .subscription(42)
            .unwrap()
            .active()
            .unwrap()
            .remaining_bytes(),
        Some(10 * crate::billing::GB - 200)
    );
}
