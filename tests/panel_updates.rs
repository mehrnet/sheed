//! Store tests for release settings and update jobs.

use sheed::id::Id;
use sheed::store::{NewUpdateJob, NodeUpdateProgressInput, PgStore, StoreError};
use sheed::update::{ReleaseAsset, ReleaseInfo};

fn release() -> ReleaseInfo {
    ReleaseInfo {
        tag: "v0.1.5".into(),
        version: "0.1.5".into(),
        html_url: "https://github.com/mehrnet/sheed/releases/tag/v0.1.5".into(),
        published_at: Some("2026-01-01T00:00:00Z".into()),
        assets: vec![ReleaseAsset {
            name: "sheed-node-linux-amd64".into(),
            download_url:
                "https://github.com/mehrnet/sheed/releases/download/v0.1.5/sheed-node-linux-amd64"
                    .into(),
            size: 1234,
            sha256: Some("a".repeat(64)),
        }],
    }
}

fn node_job(node: &Id) -> NewUpdateJob {
    NewUpdateJob {
        target: "node".into(),
        node_id: Some(node.to_string()),
        from_version: Some("0.1.4".into()),
        target_version: "0.1.5".into(),
        asset_name: "sheed-node-linux-amd64".into(),
        source_url: "https://example.test/sheed-node-linux-amd64".into(),
        requested_by: Some("root".into()),
        request_id: Some("req-update".into()),
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn release_cache_mirror_nodes_and_update_jobs_roundtrip(pool: sqlx::PgPool) {
    let store = PgStore::from_pool(pool);
    let settings = store.update_settings().await.unwrap();
    assert_eq!(settings.mirror_url, None);
    assert_eq!(settings.latest, None);

    let release = release();
    let settings = store.cache_latest_release(&release, 100).await.unwrap();
    assert_eq!(settings.latest.as_ref().unwrap().version, "0.1.5");
    assert_eq!(settings.checked_at, Some(100));
    assert_eq!(
        settings.latest.as_ref().unwrap().assets[0].name,
        "sheed-node-linux-amd64"
    );

    let settings = store
        .set_update_mirror(Some("https://mirror.example/sheed/releases/download"), 101)
        .await
        .unwrap();
    assert_eq!(
        settings.mirror_url.as_deref(),
        Some("https://mirror.example/sheed/releases/download")
    );
    assert_eq!(settings.latest.as_ref().unwrap().tag, "v0.1.5");

    let node = Id::from(7u128);
    store
        .upsert_node(node, "node-token", [5u8; 32], 100)
        .await
        .unwrap();
    assert!(
        store
            .record_node_software_version(node, "sheed-node/0.1.4+update1", 102)
            .await
            .unwrap()
    );
    let nodes = store.list_nodes().await.unwrap();
    assert_eq!(
        nodes[0].software_version.as_deref(),
        Some("sheed-node/0.1.4+update1")
    );
    assert_eq!(nodes[0].software_version_at, Some(102));

    let job = store
        .create_update_job(&node_job(&node), 103)
        .await
        .unwrap();
    assert_eq!(job.status, "queued");
    assert_eq!(job.progress, 0);
    let duplicate = store.create_update_job(&node_job(&node), 104).await;
    assert!(matches!(duplicate, Err(StoreError::Conflict(_))));

    let progress = store
        .apply_node_update_progress(NodeUpdateProgressInput {
            node_id: node,
            job_id: job.id,
            status: "downloading",
            progress: 50,
            message: Some("Downloading node binary"),
            error: None,
            bytes_downloaded: 10,
            bytes_total: Some(20),
            now: 105,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(progress.status, "downloading");
    assert_eq!(progress.progress, 50);
    assert_eq!(progress.bytes_downloaded, 10);
    assert_eq!(progress.bytes_total, Some(20));

    let failed = store
        .apply_node_update_progress(NodeUpdateProgressInput {
            node_id: node,
            job_id: job.id,
            status: "failed",
            progress: 50,
            message: Some("Node update failed"),
            error: Some("checksum mismatch"),
            bytes_downloaded: 10,
            bytes_total: Some(20),
            now: 106,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(failed.status, "failed");
    assert_eq!(failed.error.as_deref(), Some("checksum mismatch"));
    assert_eq!(failed.finished_at, Some(106));

    let retry = store
        .create_update_job(&node_job(&node), 107)
        .await
        .unwrap();
    assert_eq!(
        store
            .complete_node_update_jobs_for_version(node, Some("0.1.5"), 108)
            .await
            .unwrap(),
        1
    );
    let completed = store.update_job(retry.id).await.unwrap().unwrap();
    assert_eq!(completed.status, "completed");
    assert_eq!(completed.progress, 100);
    assert_eq!(completed.finished_at, Some(108));
    assert_eq!(
        store
            .complete_node_update_jobs_for_version(node, Some("0.1.5"), 109)
            .await
            .unwrap(),
        0
    );

    let panel_job = store
        .create_update_job(
            &NewUpdateJob {
                target: "panel".into(),
                node_id: None,
                from_version: Some("0.1.4".into()),
                target_version: "0.1.5".into(),
                asset_name: "sheed-panel-linux-amd64".into(),
                source_url: "https://example.test/sheed-panel-linux-amd64".into(),
                requested_by: Some("root".into()),
                request_id: None,
            },
            110,
        )
        .await
        .unwrap();
    let latest = store
        .latest_update_job("panel", None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(latest.id, panel_job.id);
    let node_jobs = store.latest_node_update_jobs().await.unwrap();
    assert_eq!(node_jobs[&node.to_string()].id, retry.id);
}
