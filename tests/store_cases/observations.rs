use super::*;
use sheed::control::{AccessObservationBatch, AccessObservationRow, CompactIp};

#[sqlx::test]
async fn reports_aggregate_into_hourly_usage_windows(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let mut subscription = Subscription::new(1);
    subscription
        .activate(quota(10, 720, 0), NOW + 1)
        .unwrap();
    store
        .save_subscription(&subscription, 1, NOW + 1)
        .await
        .unwrap();
    let base = NOW + 10_000;
    let hour = (base / 3600) * 3600;

    store
        .apply_reports(
            &[ReportUpdate {
                subscription_id: 1,
                bytes: 100,
            }],
            hour + 10,
        )
        .await
        .unwrap();
    store
        .apply_reports(
            &[ReportUpdate {
                subscription_id: 1,
                bytes: 50,
            }],
            hour + 20,
        )
        .await
        .unwrap();
    store
        .apply_reports(
            &[ReportUpdate {
                subscription_id: 1,
                bytes: 25,
            }],
            hour + 3605,
        )
        .await
        .unwrap();

    let summary = store.subscription_observations(1, 0, 10, 10).await.unwrap();
    assert_eq!(summary.usage_windows.len(), 2);
    assert_eq!(summary.usage_windows[0].started_at, hour + 3600);
    assert_eq!(summary.usage_windows[0].ended_at, hour + 3605);
    assert_eq!(summary.usage_windows[0].bytes, 25);
    assert_eq!(summary.usage_windows[1].started_at, hour);
    assert_eq!(summary.usage_windows[1].ended_at, hour + 20);
    assert_eq!(summary.usage_windows[1].bytes, 150);

    let deleted = store
        .prune_subscription_observations(hour + 30, hour + 30)
        .await
        .unwrap();
    assert_eq!(deleted, 1);
    let summary = store.subscription_observations(1, 0, 10, 10).await.unwrap();
    assert_eq!(summary.usage_windows.len(), 1);
    assert_eq!(summary.usage_windows[0].bytes, 25);
}

#[sqlx::test]
async fn node_observation_batches_upsert_ipv4_and_ipv6_windows_idempotently(
    pool: sqlx::PgPool,
) {
    let store = PgStore::from_pool(pool);
    let mut subscription = Subscription::new(1);
    subscription
        .activate(quota(10, 720, 0), NOW + 1)
        .unwrap();
    store
        .save_subscription(&subscription, 1, NOW + 1)
        .await
        .unwrap();

    let ipv4 = "203.0.113.5".parse().unwrap();
    let ipv6 = "2001:db8::5".parse().unwrap();
    let enqueue = |batch: &AccessObservationBatch, at: u64| NodeIngestInput {
        node_id: nid(7).to_string(),
        boot_id: String::new(),
        first_seq: 0,
        last_seq: 0,
        kind: "observations".into(),
        payload: serde_json::to_vec(batch).unwrap(),
        records: batch.rows.len(),
        received_at: at,
    };
    let first = AccessObservationBatch {
        node_id: nid(7),
        batch_id: 1,
        rows: vec![
            AccessObservationRow {
                subscription_id: 1,
                protocol: "wireguard".into(),
                ip: CompactIp::from_ip(ipv4),
                started_at: NOW + 1,
                ended_at: NOW + 30,
                bytes: 100,
            },
            AccessObservationRow {
                subscription_id: 1,
                protocol: "openvpn".into(),
                ip: CompactIp::from_ip(ipv6),
                started_at: NOW + 1,
                ended_at: NOW + 30,
                bytes: 200,
            },
        ],
    };
    assert!(
        store
            .enqueue_node_ingest(enqueue(&first, NOW + 31), 10)
            .await
            .unwrap()
    );
    store.process_node_ingest(10, NOW + 32).await.unwrap();
    let summary = store.subscription_observations(1, 0, 10, 10).await.unwrap();
    assert_eq!(summary.ip_access_windows.len(), 2);
    assert!(summary.ip_access_windows.iter().any(|window| {
        window.protocol == "openvpn"
            && window.ip == ipv6
            && window.bytes == 200
            && window.node_id == nid(7).to_string()
    }));

    let updated = AccessObservationBatch {
        node_id: nid(7),
        batch_id: 2,
        rows: vec![
            AccessObservationRow {
                subscription_id: 1,
                protocol: "wireguard".into(),
                ip: CompactIp::from_ip(ipv4),
                started_at: NOW + 1,
                ended_at: NOW + 90,
                bytes: 180,
            },
            AccessObservationRow {
                subscription_id: 1,
                protocol: "openvpn".into(),
                ip: CompactIp::from_ip(ipv6),
                started_at: NOW + 1,
                ended_at: NOW + 90,
                bytes: 260,
            },
        ],
    };
    // Replaying the same absolute window values is idempotent.
    for at in [NOW + 91, NOW + 92] {
        assert!(
            store
                .enqueue_node_ingest(enqueue(&updated, at), 10)
                .await
                .unwrap()
        );
        store.process_node_ingest(10, at + 1).await.unwrap();
    }
    let summary = store.subscription_observations(1, 0, 10, 10).await.unwrap();
    assert_eq!(summary.ip_access_windows.len(), 2);
    assert!(summary.ip_access_windows.iter().any(|window| {
        window.protocol == "wireguard"
            && window.ip == ipv4
            && window.ended_at == NOW + 90
            && window.bytes == 180
    }));

    let deleted = store
        .prune_subscription_observations(0, NOW + 91)
        .await
        .unwrap();
    assert_eq!(deleted, 2);
    assert!(
        store
            .subscription_observations(1, 0, 10, 10)
            .await
            .unwrap()
            .ip_access_windows
            .is_empty()
    );
}
