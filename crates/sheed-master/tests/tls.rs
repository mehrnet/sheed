//! Full mTLS + per-node token + drain integration test.

use std::time::Duration;

use muv::MasterKey;
use sheed_billing::{Amount, GB, Package};
use sheed_control::{
    Drain, Hello, MAX_FRAME_BYTES, MasterConfig, Message, NodeId, PROTOCOL_VERSION, Report,
    ReportEntry, Snapshot, read_message, write_message,
};
use sheed_master::{MasterService, server};
use sheed_store::PgStore;
use sheed_transport::{certs::GeneratedCa, client_config, connect_tls, server_config};
use tokio::io::AsyncRead;
use tokio::net::TcpListener;
use tokio::time::timeout;

const T0: u64 = 1_800_000_000;
const SUB: u64 = 42;

fn key() -> MasterKey {
    MasterKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(29)))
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

fn hello_token(node_id: NodeId, epoch: u64, token: &str) -> Message {
    Message::Hello(Hello {
        protocol_version: PROTOCOL_VERSION,
        node_id,
        epoch,
        software_version: "tls-test".into(),
        auth_token: token.to_owned(),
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

#[sqlx::test(migrations = "../sheed-store/migrations")]
async fn mtls_node_token_and_drain_over_tls(pool: sqlx::PgPool) {
    let ca = GeneratedCa::generate().unwrap();
    let server_cert = ca.issue_server(&["localhost"]).unwrap();
    let client_cert = ca.issue_client(1).unwrap();
    let server_tls =
        server_config(&server_cert.cert_pem, &server_cert.key_pem, &ca.cert_pem).unwrap();
    let client_tls =
        client_config(&client_cert.cert_pem, &client_cert.key_pem, &ca.cert_pem).unwrap();

    let store = PgStore::from_pool(pool);
    store
        .upsert_node(NodeId::from(1u128), "secret", client_cert.fingerprint, T0)
        .await
        .unwrap();

    let mut service = MasterService::with_store(
        store,
        key(),
        MasterConfig {
            report_interval_ms: 1_000,
            heartbeat_interval_ms: 5_000,
            require_node_auth: true,
            ..MasterConfig::default()
        },
    );
    service.insert_empty_subscription(SUB, T0).await.unwrap();
    service.activate(SUB, quota(10, 720), T0).await.unwrap();
    service.assign(NodeId::from(1u128), SUB, T0).await.unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(server::serve_tls_with_shutdown(
        listener,
        service,
        server_tls,
        async move {
            let _ = shutdown_rx.await;
        },
        Duration::from_secs(2),
    ));

    let mut client = connect_tls(addr, "localhost", client_tls).await.unwrap();
    write_message(
        &mut client,
        &hello_token(NodeId::from(1u128), 7, "secret"),
        MAX_FRAME_BYTES,
    )
    .await
    .unwrap();
    let snapshot = read_until_snapshot(&mut client, |_| true).await;
    assert_eq!(snapshot.remaining_bytes, 10 * GB);
    assert_eq!(snapshot.epoch, 7);

    write_message(&mut client, &report(7, 1, 100), MAX_FRAME_BYTES)
        .await
        .unwrap();
    let snapshot =
        read_until_snapshot(&mut client, |snapshot| snapshot.acked_report_seq == 1).await;
    assert_eq!(snapshot.remaining_bytes, 10 * GB - 100);

    shutdown_tx.send(()).unwrap();
    let drain = read_until_drain(&mut client).await;
    assert_eq!(drain.epoch, 7);
    drop(client);

    let result = timeout(Duration::from_secs(4), server_task)
        .await
        .expect("TLS server did not finish draining")
        .expect("server join");
    assert!(result.is_ok());
}
