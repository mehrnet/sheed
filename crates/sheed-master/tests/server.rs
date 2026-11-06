//! End-to-end server wiring over duplex streams against Postgres.

use std::time::Duration;

use muv::MasterKey;
use sheed_billing::{Amount, GB, Package};
use sheed_control::{
    ConnectionId, Hello, MAX_FRAME_BYTES, MasterConfig, Message, PROTOCOL_VERSION, Report,
    ReportEntry, Snapshot, read_message, write_message,
};
use sheed_master::{MasterService, server};
use sheed_store::PgStore;
use tokio::io::DuplexStream;
use tokio::time::timeout;

const T0: u64 = 1_800_000_000;
const SUB: u64 = 42;

fn key() -> MasterKey {
    MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(23)))
}

fn quota(gb: u32, hours: u16) -> Package {
    Package {
        amount: Amount::Quota { gb },
        schedule: None,
        duration_h: hours,
        device_limit: 0,
        priority: 0,
        burnable: true,
    }
}

fn config() -> MasterConfig {
    MasterConfig {
        report_interval_ms: 1_000,
        heartbeat_interval_ms: 5_000,
        ..MasterConfig::default()
    }
}

fn hello(node_id: u64, epoch: u64) -> Message {
    Message::Hello(Hello {
        protocol_version: PROTOCOL_VERSION,
        node_id,
        epoch,
        software_version: "test".into(),
    })
}

fn report(epoch: u64, seq: u64, bytes: u64) -> Message {
    Message::Report(Report {
        epoch,
        entries: vec![ReportEntry {
            subscription_id: SUB,
            seq,
            bytes,
        }],
    })
}

async fn service(pool: sqlx::PgPool) -> MasterService {
    let mut service = MasterService::with_store(PgStore::from_pool(pool), key(), config());
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service.activate(SUB, quota(10, 720), T0).await.unwrap();
    service.assign(1, SUB, T0).await.unwrap();
    service
}

async fn read_until_snapshot(
    stream: &mut DuplexStream,
    predicate: impl Fn(&Snapshot) -> bool,
) -> Snapshot {
    for _ in 0..32 {
        let message = timeout(
            Duration::from_secs(2),
            read_message(stream, MAX_FRAME_BYTES),
        )
        .await
        .expect("timed out waiting for a message")
        .expect("frame error")
        .expect("clean EOF");
        if let Message::Snapshot(snapshot) = message
            && predicate(&snapshot)
        {
            return snapshot;
        }
    }
    panic!("no matching snapshot");
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn a_node_gets_its_assignment_and_report_ack_over_a_stream(pool: sqlx::PgPool) {
    let (handle, actor) = server::spawn(service(pool).await).await.unwrap();
    let (mut client, server_side) = tokio::io::duplex(64 * 1024);
    let connection = tokio::spawn(server::serve_connection(server_side, handle));

    write_message(&mut client, &hello(1, 7), MAX_FRAME_BYTES)
        .await
        .unwrap();
    let snapshot = read_until_snapshot(&mut client, |_| true).await;
    assert_eq!(snapshot.epoch, 7);
    assert_eq!(snapshot.remaining_bytes, 10 * GB);
    assert!(snapshot.enabled);

    write_message(&mut client, &report(7, 1, 100), MAX_FRAME_BYTES)
        .await
        .unwrap();
    let snapshot =
        read_until_snapshot(&mut client, |snapshot| snapshot.acked_report_seq == 1).await;
    assert_eq!(snapshot.remaining_bytes, 10 * GB - 100);

    connection.abort();
    actor.abort();
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn a_report_is_broadcast_to_the_other_assigned_node(pool: sqlx::PgPool) {
    let mut service = service(pool).await;
    service.assign(2, SUB, T0).await.unwrap();
    let (handle, actor) = server::spawn(service).await.unwrap();

    let (mut first, first_server) = tokio::io::duplex(64 * 1024);
    let (mut second, second_server) = tokio::io::duplex(64 * 1024);
    let first_task = tokio::spawn(server::serve_connection(first_server, handle.clone()));
    let second_task = tokio::spawn(server::serve_connection(second_server, handle));

    write_message(&mut first, &hello(1, 7), MAX_FRAME_BYTES)
        .await
        .unwrap();
    let first_initial = read_until_snapshot(&mut first, |_| true).await;
    write_message(&mut second, &hello(2, 8), MAX_FRAME_BYTES)
        .await
        .unwrap();
    let second_initial = read_until_snapshot(&mut second, |_| true).await;
    assert_eq!(first_initial.remaining_bytes, 10 * GB);
    assert_eq!(second_initial.remaining_bytes, 10 * GB);
    assert_eq!(second_initial.epoch, 8);

    write_message(&mut first, &report(7, 1, 100), MAX_FRAME_BYTES)
        .await
        .unwrap();
    let first_after =
        read_until_snapshot(&mut first, |snapshot| snapshot.acked_report_seq == 1).await;
    assert_eq!(first_after.remaining_bytes, 10 * GB - 100);

    let second_after = read_until_snapshot(&mut second, |snapshot| {
        snapshot.remaining_bytes == 10 * GB - 100
    })
    .await;
    assert_eq!(second_after.version, first_after.version);
    assert_eq!(second_after.acked_report_seq, 0);

    first_task.abort();
    second_task.abort();
    actor.abort();
}

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn a_second_process_receives_the_notification(pool: sqlx::PgPool) {
    // This exercises the server's listener wiring: a change committed by one
    // service is delivered to another via Postgres NOTIFY.
    let mut blue = service(pool.clone()).await;
    let mut green = MasterService::with_store(PgStore::from_pool(pool.clone()), key(), config());
    let mut listener = green.store().listener().await.unwrap();

    blue.activate(SUB, quota(11, 1), T0 + 1).await.unwrap();

    let notification = timeout(Duration::from_secs(2), listener.recv())
        .await
        .expect("notification timed out")
        .unwrap();
    let event = sheed_master::ServiceEvent::from_notification(
        notification.channel(),
        notification.payload(),
    )
    .expect("known event");
    let out = green.handle_event(event, T0 + 1).await.unwrap();
    assert!(out.is_empty()); // green has no connected sessions yet

    let conn: ConnectionId = green.connect();
    let out = green.handle(conn, hello(1, 9), T0 + 2).await.unwrap();
    let snapshot = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Snapshot(snapshot) => Some(snapshot.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(snapshot.remaining_bytes, 11 * GB);
}
