//! Durable master service tests: restart, write-through reports, window
//! transitions, and redemption.

use muv::MasterKey;
use sheed_billing::{Amount, GB, Package, Schedule};
use sheed_control::{
    Assign, ConnectionId, Hello, MasterConfig, Message, PROTOCOL_VERSION, Report, ReportEntry,
    Snapshot,
};
use sheed_master::MasterService;
use sheed_store::{RedeemOutcome, RedeemTarget};

const T0: u64 = 1_800_000_000;
const NODE: u64 = 1;
const EPOCH: u64 = 7;
const SUB: u64 = 42;

fn key() -> MasterKey {
    MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(19)))
}

fn config() -> MasterConfig {
    MasterConfig {
        report_interval_ms: 1_000,
        heartbeat_interval_ms: 5_000,
        ..MasterConfig::default()
    }
}

fn quota(gb: u32, hours: u16, priority: u8) -> Package {
    Package {
        amount: Amount::Quota { gb },
        schedule: None,
        duration_h: hours,
        device_limit: 0,
        priority,
        burnable: true,
    }
}

fn nightly(gb: u32, hours: u16, priority: u8) -> Package {
    Package {
        amount: Amount::Quota { gb },
        schedule: Some(Schedule {
            tz_offset_15m: 14,
            days: 0x7f,
            start_slot: 8,
            end_slot: 28,
        }),
        duration_h: hours,
        device_limit: 0,
        priority,
        burnable: true,
    }
}

fn token(
    key: &MasterKey,
    created_at: u64,
    provider_id: u16,
    order_id: u32,
    package: &Package,
    expiry_hr: u16,
) -> String {
    let payload = muv::VoucherPayload {
        contract_id: sheed_billing::CONTRACT_ID,
        created_ts: muv::created_ts_at(created_at).unwrap(),
        expiry_hr,
        provider_id,
        product_id: 1,
        order_id,
        order_opts: package.encode().unwrap(),
    };
    muv::issue(key, &payload).unwrap()
}

fn hello() -> Message {
    Message::Hello(Hello {
        protocol_version: PROTOCOL_VERSION,
        node_id: NODE,
        epoch: EPOCH,
        software_version: "test".into(),
    })
}

fn report(seq: u64, bytes: u64) -> Message {
    Message::Report(Report {
        epoch: EPOCH,
        entries: vec![ReportEntry {
            subscription_id: SUB,
            seq,
            bytes,
        }],
    })
}

fn snapshot_for(out: &[(ConnectionId, Message)], conn: ConnectionId) -> Option<Snapshot> {
    out.iter().find_map(|(target, message)| match message {
        Message::Snapshot(snapshot) if *target == conn => Some(snapshot.clone()),
        _ => None,
    })
}

fn bootstrap_service(path: &std::path::Path) -> MasterService {
    let mut service = MasterService::open_path(path, key(), config()).unwrap();
    service.insert_empty_subscription(SUB, T0).unwrap();
    service.activate(SUB, quota(10, 720, 0), T0).unwrap();
    service.assign(NODE, SUB, T0).unwrap();
    service
}

#[test]
fn a_report_is_durable_across_restart_and_reconnect() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("master.db");
    let key = key();

    let version = {
        let mut service = bootstrap_service(&path);
        let conn = service.connect();
        let out = service.handle(conn, hello(), T0).unwrap();
        assert!(out.iter().any(|(_, message)| matches!(
            message,
            Message::Assign(Assign { subscription_id }) if *subscription_id == SUB
        )));

        let out = service.handle(conn, report(1, 100), T0 + 1).unwrap();
        let snapshot = snapshot_for(&out, conn).unwrap();
        assert_eq!(snapshot.remaining_bytes, 10 * GB - 100);
        assert_eq!(snapshot.acked_report_seq, 1);
        service
            .hub()
            .registry()
            .version(SUB)
            .expect("control version")
    };

    let mut service = MasterService::open_path(&path, key, config()).unwrap();
    let subscription = service.hub().registry().subscription(SUB).unwrap();
    assert_eq!(
        subscription.active().unwrap().remaining_bytes(),
        10 * GB - 100
    );
    assert_eq!(service.hub().registry().nodes_for(SUB), vec![NODE]);
    assert_eq!(service.hub().registry().version(SUB), Some(version));

    // A fresh session (new epoch) gets the persisted remaining and a reset ack.
    let conn = service.connect();
    let out = service.handle(conn, hello(), T0 + 2).unwrap();
    let snapshot = snapshot_for(&out, conn).unwrap();
    assert_eq!(snapshot.remaining_bytes, 10 * GB - 100);
    assert_eq!(snapshot.acked_report_seq, 0);
    assert_eq!(snapshot.version, version);
}

#[test]
fn a_window_transition_is_durable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("master.db");
    let key = key();

    let open = T0 + 14 * 3600 + 1800;
    {
        let mut service = MasterService::open_path(&path, key.clone(), config()).unwrap();
        service.insert_empty_subscription(SUB, T0).unwrap();
        service.activate(SUB, nightly(10, 720, 0), T0).unwrap();
        service.assign(NODE, SUB, T0).unwrap();
        let conn = service.connect();
        let out = service.handle(conn, hello(), T0).unwrap();
        assert!(!snapshot_for(&out, conn).unwrap().enabled);

        let out = service.tick(open).unwrap();
        let snapshot = snapshot_for(&out, conn).unwrap();
        assert!(snapshot.enabled);
        assert_eq!(snapshot.remaining_bytes, 10 * GB);
    }

    let mut service = MasterService::open_path(&path, key, config()).unwrap();
    let subscription = service.hub().registry().subscription(SUB).unwrap();
    assert!(subscription.active().is_some());
    assert_eq!(subscription.estimated_remaining_bytes(), 10 * GB);

    let conn = service.connect();
    let out = service.handle(conn, hello(), open + 1).unwrap();
    let snapshot = snapshot_for(&out, conn).unwrap();
    assert!(snapshot.enabled);
    assert_eq!(snapshot.remaining_bytes, 10 * GB);
}

#[test]
fn redemption_updates_store_and_hub_and_broadcasts() {
    let key = key();
    let mut service = MasterService::open_in_memory(key.clone(), config()).unwrap();

    let first = token(&key, T0, 0, 1, &quota(10, 720, 0), 24);
    let (result, messages) = service.redeem(&first, RedeemTarget::Bootstrap, T0).unwrap();
    assert_eq!(result.outcome, RedeemOutcome::Bootstrapped);
    assert_eq!(result.subscription_id, 0);
    assert!(messages.is_empty()); // no assignment yet
    assert!(service.hub().registry().subscription(0).is_some());

    service.assign(NODE, 0, T0).unwrap();
    let conn = service.connect();
    let out = service.handle(conn, hello(), T0).unwrap();
    assert_eq!(snapshot_for(&out, conn).unwrap().remaining_bytes, 10 * GB);

    // A top-up needs to reach the connected node immediately.
    let second = token(&key, T0, 0, 2, &quota(5, 720, 1), 24);
    let (result, messages) = service
        .redeem(&second, RedeemTarget::TopUp(0), T0 + 1)
        .unwrap();
    assert_eq!(result.outcome, RedeemOutcome::ToppedUp);
    assert_eq!(result.subscription.packages().len(), 2);
    let snapshot = snapshot_for(&messages, conn).unwrap();
    assert_eq!(snapshot.remaining_bytes, 10 * GB);
    assert_eq!(
        snapshot.version,
        service.hub().registry().version(0).unwrap()
    );
    assert_eq!(
        result.subscription.packages().len(),
        service
            .hub()
            .registry()
            .subscription(0)
            .unwrap()
            .packages()
            .len()
    );
}

#[test]
fn assignments_survive_restart_and_unassign_persists() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("master.db");
    let key = key();
    {
        let mut service = bootstrap_service(&path);
        service
            .unassign(NODE, SUB, sheed_control::UnassignReason::Revoked)
            .unwrap();
    }

    let mut service = MasterService::open_path(&path, key.clone(), config()).unwrap();
    assert!(service.hub().registry().nodes_for(SUB).is_empty());

    service.assign(NODE, SUB, T0 + 1).unwrap();
    drop(service);
    let service = MasterService::open_path(&path, key.clone(), config()).unwrap();
    assert_eq!(service.hub().registry().nodes_for(SUB), vec![NODE]);
}

#[test]
fn inserting_and_activating_a_subscription_persists() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("master.db");
    let key = key();
    {
        let mut service = MasterService::open_path(&path, key.clone(), config()).unwrap();
        service.insert_empty_subscription(9, T0).unwrap();
        service
            .activate(
                9,
                Package {
                    amount: Amount::Roaming { centi_per_gb: 500 },
                    schedule: None,
                    duration_h: 720,
                    device_limit: 0,
                    priority: 0,
                    burnable: false,
                },
                T0,
            )
            .unwrap();
        service.credit(9, 1_000, T0 + 1).unwrap();
    }

    let service = MasterService::open_path(&path, key, config()).unwrap();
    let subscription = service.hub().registry().subscription(9).unwrap();
    assert_eq!(subscription.balance_centi(), 1_000);
    assert_eq!(subscription.packages().len(), 1);
    assert!(subscription.active().is_some());
}
