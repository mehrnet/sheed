//! End-to-end server wiring over duplex streams against Postgres.

use std::time::Duration;

use sheed::billing::{GB, Quota};
use sheed::control::{
    ConnectionId, Drain, DrainReason, Hello, MAX_FRAME_BYTES, MasterConfig, Message, NodeId,
    PROTOCOL_VERSION, Report, ReportEntry, Snapshot, read_message, write_message,
};
use sheed::muv::MasterKey;
use sheed::panel::{MasterService, server};
use sheed::store::PgStore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const T0: u64 = 1_800_000_000;
const SUB: u64 = 42;

fn key() -> MasterKey {
    MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(23)))
}

fn quota(gb: u32, hours: u16) -> Quota {
    Quota {
        bytes: Some(u64::from(gb) * GB),
        expires_at: Some(T0 + u64::from(hours) * 3600),
        schedule: None,
        priority: 0,
        burnable: true,
    }
}

fn config() -> MasterConfig {
    MasterConfig {
        report_interval_ms: 1_000,
        heartbeat_interval_ms: 5_000,
        require_node_auth: false,
        ..MasterConfig::default()
    }
}

fn hello(node_id: NodeId, epoch: u64) -> Message {
    Message::Hello(Hello {
        protocol_version: PROTOCOL_VERSION,
        node_id,
        epoch,
        software_version: "test".into(),
        auth_token: "test-token".into(),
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
    service
        .store()
        .upsert_node(NodeId::from(1u128), "test-token", [5u8; 32], T0)
        .await
        .unwrap();
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service.activate(SUB, quota(10, 720), T0).await.unwrap();
    service.assign(NodeId::from(1u128), SUB, T0).await.unwrap();
    service
}

async fn read_until_snapshot<S: AsyncRead + Unpin>(
    stream: &mut S,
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

#[sqlx::test(migrations = "./migrations")]
async fn a_node_gets_its_assignment_and_report_ack_over_a_stream(pool: sqlx::PgPool) {
    let (handle, actor) = server::spawn(service(pool).await).await.unwrap();
    let (mut client, server_side) = tokio::io::duplex(64 * 1024);
    let connection = tokio::spawn(server::serve_connection(server_side, handle));

    write_message(&mut client, &hello(NodeId::from(1u128), 7), MAX_FRAME_BYTES)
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

#[sqlx::test(migrations = "./migrations")]
async fn a_report_is_broadcast_to_the_other_assigned_node(pool: sqlx::PgPool) {
    let mut service = service(pool).await;
    service
        .store()
        .upsert_node(NodeId::from(2u128), "test-token", [6u8; 32], T0)
        .await
        .unwrap();
    service.assign(NodeId::from(2u128), SUB, T0).await.unwrap();
    let (handle, actor) = server::spawn(service).await.unwrap();

    let (mut first, first_server) = tokio::io::duplex(64 * 1024);
    let (mut second, second_server) = tokio::io::duplex(64 * 1024);
    let first_task = tokio::spawn(server::serve_connection(first_server, handle.clone()));
    let second_task = tokio::spawn(server::serve_connection(second_server, handle));

    write_message(&mut first, &hello(NodeId::from(1u128), 7), MAX_FRAME_BYTES)
        .await
        .unwrap();
    let first_initial = read_until_snapshot(&mut first, |_| true).await;
    write_message(&mut second, &hello(NodeId::from(2u128), 8), MAX_FRAME_BYTES)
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

#[sqlx::test(migrations = "./migrations")]
async fn a_second_process_receives_the_notification(pool: sqlx::PgPool) {
    // This exercises the server's listener wiring: a change committed by one
    // service is delivered to another via Postgres NOTIFY.
    let mut blue = service(pool.clone()).await;
    let mut green = MasterService::with_store(PgStore::from_pool(pool.clone()), key(), config());
    let mut listener = green.store().listener().await.unwrap();

    blue.activate(SUB, quota(11, 2000), T0 + 1).await.unwrap();

    let notification = timeout(Duration::from_secs(2), listener.recv())
        .await
        .expect("notification timed out")
        .unwrap();
    let event = sheed::panel::ServiceEvent::from_notification(
        notification.channel(),
        notification.payload(),
    )
    .expect("known event");
    let out = green.handle_event(event, T0 + 1).await.unwrap();
    assert!(out.is_empty()); // green has no connected sessions yet

    let conn: ConnectionId = green.connect();
    let out = green
        .handle(conn, hello(NodeId::from(1u128), 9), T0 + 2)
        .await
        .unwrap();
    let snapshot = out
        .iter()
        .find_map(|(_, message)| match message {
            Message::Snapshot(snapshot) => Some(snapshot.clone()),
            _ => None,
        })
        .unwrap();
    // The 11 GiB top-up expires later than the active 10 GiB quota, so the
    // snapshot still reports the earlier-expiring active allowance.
    assert_eq!(snapshot.remaining_bytes, 10 * GB);
}

async fn read_until_drain<S: AsyncRead + Unpin>(stream: &mut S) -> Drain {
    for _ in 0..32 {
        let message = timeout(
            Duration::from_secs(2),
            read_message(stream, MAX_FRAME_BYTES),
        )
        .await
        .expect("timed out waiting for a message")
        .expect("frame error")
        .expect("clean EOF");
        if let Message::Drain(drain) = message {
            return drain;
        }
    }
    panic!("no drain message");
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[sqlx::test(migrations = "./migrations")]
async fn drain_notifies_the_node_and_the_actor_finishes(pool: sqlx::PgPool) {
    let (handle, actor) = server::spawn(service(pool).await).await.unwrap();
    let (mut client, server_side) = tokio::io::duplex(64 * 1024);
    let connection = tokio::spawn(server::serve_connection(server_side, handle.clone()));

    write_message(&mut client, &hello(NodeId::from(1u128), 7), MAX_FRAME_BYTES)
        .await
        .unwrap();
    let _ = read_until_snapshot(&mut client, |_| true).await;

    handle
        .drain(now_secs() + 10, DrainReason::Upgrade)
        .await
        .unwrap();
    let drain = read_until_drain(&mut client).await;
    assert_eq!(drain.epoch, 7);
    assert_eq!(drain.reason, DrainReason::Upgrade);
    assert!(drain.deadline >= now_secs());

    drop(client);
    let result = timeout(Duration::from_secs(3), actor)
        .await
        .expect("actor did not finish after the connection closed")
        .expect("actor join");
    assert!(result.is_ok());
    connection.abort();
}

#[sqlx::test(migrations = "./migrations")]
async fn readiness_is_200_when_serving_and_503_when_draining(pool: sqlx::PgPool) {
    let service = service(pool).await;
    let store = service.store().clone();
    let (handle, actor) = server::spawn(service).await.unwrap();
    let state = handle.state();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let health = tokio::spawn(server::serve_health(listener, store, state));

    let response = http_get(addr, "/readyz").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let response = http_get(addr, "/healthz").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    handle
        .drain(now_secs() + 10, DrainReason::Shutdown)
        .await
        .unwrap();
    let response = http_get(addr, "/readyz").await;
    assert!(response.starts_with("HTTP/1.1 503"), "{response}");

    health.abort();
    let _ = timeout(Duration::from_secs(2), actor).await;
}

async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).to_string()
}

#[sqlx::test(migrations = "./migrations")]
async fn drain_deadline_forces_a_stuck_connection_to_finish(pool: sqlx::PgPool) {
    let (handle, actor) = server::spawn(service(pool).await).await.unwrap();
    let (mut client, server_side) = tokio::io::duplex(64 * 1024);
    let connection = tokio::spawn(server::serve_connection(server_side, handle.clone()));

    write_message(&mut client, &hello(NodeId::from(1u128), 7), MAX_FRAME_BYTES)
        .await
        .unwrap();
    let _ = read_until_snapshot(&mut client, |_| true).await;

    handle
        .drain(now_secs() + 1, DrainReason::Shutdown)
        .await
        .unwrap();
    let _ = read_until_drain(&mut client).await;

    // Keep the client open: the actor must still finish at the deadline.
    let result = timeout(Duration::from_secs(4), actor)
        .await
        .expect("actor did not honor the drain deadline")
        .expect("actor join");
    assert!(result.is_ok());
    drop(client);
    connection.abort();
}

#[sqlx::test(migrations = "./migrations")]
async fn tcp_listener_shuts_down_gracefully(pool: sqlx::PgPool) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let service = service(pool).await;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(server::serve_tcp_insecure_with_shutdown(
        listener,
        service,
        async move {
            let _ = shutdown_rx.await;
        },
        Duration::from_secs(2),
    ));

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    write_message(&mut client, &hello(NodeId::from(1u128), 7), MAX_FRAME_BYTES)
        .await
        .unwrap();
    let _ = read_until_snapshot(&mut client, |_| true).await;

    shutdown_tx.send(()).unwrap();
    let _ = read_until_drain(&mut client).await;
    drop(client);

    let result = timeout(Duration::from_secs(4), server)
        .await
        .expect("server did not finish draining")
        .expect("server join");
    assert!(result.is_ok());
}

#[sqlx::test(migrations = "./migrations")]
async fn replacing_a_session_closes_the_old_connection_promptly(pool: sqlx::PgPool) {
    let (handle, actor) = server::spawn(service(pool).await).await.unwrap();
    let (mut first, first_server) = tokio::io::duplex(64 * 1024);
    let (mut second, second_server) = tokio::io::duplex(64 * 1024);
    let first_task = tokio::spawn(server::serve_connection(first_server, handle.clone()));
    let second_task = tokio::spawn(server::serve_connection(second_server, handle));

    write_message(&mut first, &hello(NodeId::from(1u128), 7), MAX_FRAME_BYTES)
        .await
        .unwrap();
    let _ = read_until_snapshot(&mut first, |_| true).await;

    write_message(&mut second, &hello(NodeId::from(1u128), 8), MAX_FRAME_BYTES)
        .await
        .unwrap();
    let snapshot = read_until_snapshot(&mut second, |_| true).await;
    assert_eq!(snapshot.epoch, 8);

    // The replaced connection drains any already queued frames, receives its
    // final replacement Error, and is then closed without waiting for the peer
    // to disconnect or the idle timeout.
    let replaced = timeout(Duration::from_secs(2), async {
        loop {
            let message = read_message(&mut first, MAX_FRAME_BYTES)
                .await
                .expect("frame error")
                .expect("clean EOF before replacement error");
            if matches!(&message, Message::Error(error) if error.detail.contains("replaced")) {
                break message;
            }
        }
    })
    .await
    .expect("timed out waiting for replacement error");
    assert!(
        matches!(&replaced, Message::Error(error) if error.detail.contains("replaced")),
        "unexpected message: {replaced:?}"
    );
    let eof = timeout(
        Duration::from_secs(2),
        read_message(&mut first, MAX_FRAME_BYTES),
    )
    .await
    .expect("old connection stayed open after replacement")
    .expect("frame error");
    assert!(eof.is_none(), "expected clean close, got {eof:?}");
    let first_result = timeout(Duration::from_secs(2), first_task)
        .await
        .expect("old connection task did not finish")
        .expect("task join");
    assert!(first_result.is_ok(), "old connection task failed");

    // The replacement session remains healthy.
    write_message(&mut second, &report(8, 1, 10), MAX_FRAME_BYTES)
        .await
        .unwrap();
    let updated = read_until_snapshot(&mut second, |snapshot| snapshot.epoch == 8).await;
    assert_eq!(updated.epoch, 8);

    drop(first);
    drop(second);
    second_task.abort();
    actor.abort();
}
