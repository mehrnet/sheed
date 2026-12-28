//! Panel-side software update runtime and job orchestration.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::control::NodeUpdateCommand;
use crate::id::Id;
use crate::store::{PgStore, StoreError, UpdateJob, UpdateJobPatch, UpdateSettings};
use crate::update::{
    self, PANEL_COMPONENT, PendingUpdate, PlatformAsset, ReleaseInfo, staged_binary_path,
};

const MAX_PENDING_ATTEMPTS: u32 = 2;

pub struct PanelUpdateTask {
    pub store: PgStore,
    pub updates_dir: PathBuf,
    pub job_id: u64,
    pub release: ReleaseInfo,
    pub mirror_url: Option<String>,
    pub client: reqwest::Client,
}

pub struct NodeUpdateTask {
    pub store: PgStore,
    pub server: crate::panel::ServerHandle,
    pub job_id: u64,
    pub node_id: Id,
    pub release: ReleaseInfo,
    pub mirror_url: Option<String>,
    pub platform: PlatformAsset,
    pub client: reqwest::Client,
}

pub fn update_job_json(job: &UpdateJob) -> Value {
    json!({
        "id": job.id,
        "target": job.target,
        "node_id": job.node_id,
        "from_version": job.from_version,
        "target_version": job.target_version,
        "status": job.status,
        "progress": job.progress,
        "message": job.message,
        "error": job.error,
        "asset_name": job.asset_name,
        "source_url": job.source_url,
        "bytes_total": job.bytes_total,
        "bytes_downloaded": job.bytes_downloaded,
        "requested_by": job.requested_by,
        "request_id": job.request_id,
        "created_at": job.created_at,
        "started_at": job.started_at,
        "finished_at": job.finished_at,
        "updated_at": job.updated_at,
    })
}

pub fn panel_update_status(settings: &UpdateSettings, job: Option<&UpdateJob>) -> Value {
    let latest = settings.latest.as_ref();
    json!({
        "current_version": update::VERSION,
        "latest_version": latest.map(|release| release.version.clone()),
        "latest_tag": latest.map(|release| release.tag.clone()),
        "release_url": latest.map(|release| release.html_url.clone()),
        "published_at": latest.and_then(|release| release.published_at.clone()),
        "checked_at": settings.checked_at,
        "mirror_url": settings.mirror_url,
        "update_available": latest.is_some_and(|release| {
            update::update_available(update::VERSION, &release.version)
        }),
        "job": job.map(update_job_json),
    })
}

pub fn node_update_supported(node: &crate::store::NodeSummary) -> bool {
    node_platform(node).is_some()
}

pub fn node_platform(node: &crate::store::NodeSummary) -> Option<PlatformAsset> {
    let software_version = node.software_version.as_deref()?;
    if !software_version.contains(crate::control::UPDATE_FEATURE) {
        return None;
    }
    let capabilities = node.capabilities.as_ref()?;
    let os = capabilities.get("os")?.as_str()?;
    let arch = capabilities.get("arch")?.as_str()?;
    update::platform_asset(update::NODE_COMPONENT, os, arch)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn current_version_matches(target: &str, current: &str) -> bool {
    update::compare_versions(target, current) == Ordering::Equal
}

/// Chain-exec a previously staged binary before starting the panel.
pub async fn startup_exec_if_pending(updates_dir: &Path) -> anyhow::Result<()> {
    let Some(mut pending) = update::read_pending_update(updates_dir)? else {
        return Ok(());
    };
    if pending.failed || current_version_matches(&pending.target_version, update::VERSION) {
        return Ok(());
    }
    if update::compare_versions(&pending.target_version, update::VERSION) == Ordering::Less {
        return Ok(());
    }
    let binary = PathBuf::from(&pending.binary);
    if !binary.is_file() {
        return mark_pending_failed(updates_dir, pending, "staged panel binary is missing");
    }
    match update::sha256_file(&binary).await {
        Ok(digest) if digest.eq_ignore_ascii_case(&pending.sha256) => {}
        Ok(_) => {
            return mark_pending_failed(
                updates_dir,
                pending,
                "staged panel binary failed checksum verification",
            );
        }
        Err(error) => {
            return mark_pending_failed(
                updates_dir,
                pending,
                format!("reading staged panel binary: {error:#}"),
            );
        }
    }
    if pending.attempts >= MAX_PENDING_ATTEMPTS {
        return mark_pending_failed(
            updates_dir,
            pending,
            "new panel binary did not start after retries",
        );
    }
    pending.attempts = pending.attempts.saturating_add(1);
    update::write_pending_update(updates_dir, &pending)?;
    if let Err(error) = update::exec_binary(&binary) {
        pending.failed = true;
        pending.error = Some(format!("{error:#}"));
        let _ = update::write_pending_update(updates_dir, &pending);
    }
    Ok(())
}

fn mark_pending_failed(
    updates_dir: &Path,
    mut pending: PendingUpdate,
    message: impl Into<String>,
) -> anyhow::Result<()> {
    pending.failed = true;
    pending.error = Some(message.into());
    update::write_pending_update(updates_dir, &pending)
}

/// Reconcile the local pending marker with the durable update job after the
/// panel process has opened its store.
pub async fn reconcile_startup(
    store: &PgStore,
    updates_dir: &Path,
    now: u64,
) -> Result<(), StoreError> {
    let Some(pending) = update::read_pending_update(updates_dir).map_err(|error| {
        eprintln!("reading pending panel update: {error:#}");
        StoreError::Corrupt("unreadable pending panel update")
    })?
    else {
        return Ok(());
    };
    let job_id = pending.job_id;
    if pending.failed {
        if let Some(job_id) = job_id {
            let error = pending
                .error
                .clone()
                .unwrap_or_else(|| "panel update failed to start".to_owned());
            let _ = store
                .update_update_job(
                    job_id,
                    UpdateJobPatch {
                        status: Some("failed"),
                        error: Some(&error),
                        message: Some("Update failed"),
                        finished: true,
                        ..UpdateJobPatch::default()
                    },
                    now,
                )
                .await;
        }
        update::remove_pending_update(updates_dir);
        return Ok(());
    }
    let ordering = update::compare_versions(&pending.target_version, update::VERSION);
    if ordering == Ordering::Greater {
        // The pending update could not be activated before this process
        // started; leave the marker for the next retry.
        return Ok(());
    }
    if let Some(job_id) = job_id {
        let _ = store
            .update_update_job(
                job_id,
                UpdateJobPatch {
                    status: Some("completed"),
                    progress: Some(100),
                    message: Some("Panel restarted on the updated version"),
                    finished: true,
                    ..UpdateJobPatch::default()
                },
                now,
            )
            .await;
    }
    if ordering == Ordering::Equal {
        // Keep the marker so the systemd ExecStart binary (which may still be
        // the previous release) chains into this staged binary after future
        // service restarts. Attempts reset only after the process stays up.
    } else {
        update::remove_pending_update(updates_dir);
    }
    Ok(())
}

/// After the restarted process stays healthy, reset the retry counter and
/// detach the completed job id from the persistent pending marker.
pub fn spawn_confirm_running(updates_dir: PathBuf) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let Ok(Some(mut pending)) = update::read_pending_update(&updates_dir) else {
            return;
        };
        if pending.failed
            || update::compare_versions(&pending.target_version, update::VERSION) != Ordering::Equal
        {
            return;
        }
        pending.attempts = 0;
        pending.job_id = None;
        pending.failure_notified = false;
        let _ = update::write_pending_update(&updates_dir, &pending);
    });
}

pub fn spawn_panel_update(task: PanelUpdateTask) {
    tokio::spawn(async move {
        if let Err(error) = run_panel_update(&task).await {
            let message = format!("{error:#}");
            fail_job(&task.store, task.job_id, "Panel update failed", &message).await;
        }
    });
}

pub fn spawn_node_update(task: NodeUpdateTask) {
    tokio::spawn(async move {
        if let Err(error) = run_node_update(&task).await {
            let message = format!("{error:#}");
            fail_job(&task.store, task.job_id, "Node update failed", &message).await;
        }
    });
}

async fn fail_job(store: &PgStore, job_id: u64, message: &str, error: &str) {
    let now = now_secs();
    let _ = store
        .update_update_job(
            job_id,
            UpdateJobPatch {
                status: Some("failed"),
                message: Some(message),
                error: Some(error),
                finished: true,
                ..UpdateJobPatch::default()
            },
            now,
        )
        .await;
}

async fn update_job(
    store: &PgStore,
    job_id: u64,
    patch: UpdateJobPatch<'_>,
) -> Result<(), StoreError> {
    let _ = store.update_update_job(job_id, patch, now_secs()).await?;
    Ok(())
}

pub async fn run_panel_update(task: &PanelUpdateTask) -> anyhow::Result<()> {
    update_job(
        &task.store,
        task.job_id,
        UpdateJobPatch {
            status: Some("preparing"),
            progress: Some(5),
            message: Some("Preparing panel update"),
            started: true,
            ..UpdateJobPatch::default()
        },
    )
    .await?;
    let platform = update::current_platform_asset(PANEL_COMPONENT)
        .ok_or_else(|| anyhow::anyhow!("unsupported panel platform"))?;
    let asset = update::asset(&task.release, &platform.binary).ok_or_else(|| {
        anyhow::anyhow!(
            "release {} does not contain {}",
            task.release.tag,
            platform.binary
        )
    })?;
    let checksum = update::expected_sha256(
        &task.client,
        task.mirror_url.as_deref(),
        &task.release,
        &platform,
    )
    .await?;
    let url = update::resolve_asset_url(
        task.mirror_url.as_deref(),
        &task.release.tag,
        &platform.binary,
    );
    let staged = staged_binary_path(&task.updates_dir, PANEL_COMPONENT, &task.release.version);
    update_job(
        &task.store,
        task.job_id,
        UpdateJobPatch {
            status: Some("downloading"),
            progress: Some(8),
            message: Some("Downloading panel binary"),
            bytes_total: Some(asset.size),
            ..UpdateJobPatch::default()
        },
    )
    .await?;
    download_with_progress(task, &url, &checksum, &staged, asset.size).await?;
    update_job(
        &task.store,
        task.job_id,
        UpdateJobPatch {
            status: Some("verifying"),
            progress: Some(88),
            message: Some("Verifying panel binary"),
            ..UpdateJobPatch::default()
        },
    )
    .await?;
    update::verify_binary_version(&staged, &task.release.version).await?;
    update_job(
        &task.store,
        task.job_id,
        UpdateJobPatch {
            status: Some("installing"),
            progress: Some(95),
            message: Some("Staging panel restart"),
            ..UpdateJobPatch::default()
        },
    )
    .await?;
    let pending = PendingUpdate {
        target_version: task.release.version.clone(),
        binary: staged.display().to_string(),
        sha256: checksum,
        attempts: 0,
        failed: false,
        error: None,
        job_id: Some(task.job_id),
        failure_notified: false,
    };
    update::write_pending_update(&task.updates_dir, &pending)?;
    update_job(
        &task.store,
        task.job_id,
        UpdateJobPatch {
            status: Some("restarting"),
            progress: Some(100),
            message: Some("Restarting panel on the updated version"),
            ..UpdateJobPatch::default()
        },
    )
    .await?;
    append_panel_journal(task).await;
    tokio::time::sleep(Duration::from_millis(750)).await;
    if let Err(error) = update::exec_binary(&staged) {
        update::remove_pending_update(&task.updates_dir);
        return Err(anyhow::anyhow!("restarting panel: {error:#}"));
    }
    Ok(())
}

async fn append_panel_journal(task: &PanelUpdateTask) {
    let mut entry =
        crate::store::JournalAppend::new("system", "info", "Panel update staged", now_secs());
    entry.status = Some("restarting".into());
    entry.context = Some(json!({
        "job_id": task.job_id,
        "from_version": update::VERSION,
        "target_version": task.release.version,
    }));
    let _ = task.store.append_journal(entry).await;
}

async fn download_with_progress(
    task: &PanelUpdateTask,
    url: &str,
    checksum: &str,
    staged: &Path,
    asset_size: u64,
) -> anyhow::Result<()> {
    let (tx, mut rx) = mpsc::unbounded_channel::<(u64, u64)>();
    let keep_tx = tx.clone();
    let staged_owned = staged.to_path_buf();
    let client = task.client.clone();
    let url_owned = url.to_owned();
    let checksum_owned = checksum.to_owned();
    let download = async move {
        update::download_verified(
            &client,
            &url_owned,
            &checksum_owned,
            &staged_owned,
            update::MAX_DOWNLOAD_BYTES,
            |downloaded, total| {
                let total = if total == 0 { asset_size } else { total };
                let _ = tx.send((downloaded, total));
            },
        )
        .await
    };
    tokio::pin!(download);
    let mut last_update = Instant::now() - Duration::from_secs(5);
    let mut last_progress = 0u8;
    let result = loop {
        tokio::select! {
            result = &mut download => break result,
            progress = rx.recv() => {
                if let Some((downloaded, total)) = progress {
                    let percent = if total > 0 {
                        8u8.saturating_add(
                            ((downloaded.min(total) as f64 / total as f64) * 77.0) as u8,
                        )
                    } else {
                        last_progress
                    };
                    if last_update.elapsed() >= Duration::from_millis(250)
                        || percent != last_progress
                    {
                        last_update = Instant::now();
                        last_progress = percent;
                        let _ = update_job(
                            &task.store,
                            task.job_id,
                            UpdateJobPatch {
                                status: Some("downloading"),
                                progress: Some(percent.min(85)),
                                message: Some("Downloading panel binary"),
                                bytes_total: (total > 0).then_some(total),
                                bytes_downloaded: Some(downloaded),
                                ..UpdateJobPatch::default()
                            },
                        )
                        .await;
                    }
                }
            }
        }
    };
    drop(keep_tx);
    result?;
    Ok(())
}

async fn run_node_update(task: &NodeUpdateTask) -> anyhow::Result<()> {
    update_job(
        &task.store,
        task.job_id,
        UpdateJobPatch {
            status: Some("preparing"),
            progress: Some(10),
            message: Some("Resolving node update checksum"),
            started: true,
            ..UpdateJobPatch::default()
        },
    )
    .await?;
    let checksum = update::expected_sha256(
        &task.client,
        task.mirror_url.as_deref(),
        &task.release,
        &task.platform,
    )
    .await?;
    let download_url = update::resolve_asset_url(
        task.mirror_url.as_deref(),
        &task.release.tag,
        &task.platform.binary,
    );
    let asset_size = update::asset(&task.release, &task.platform.binary).map(|asset| asset.size);
    let command = NodeUpdateCommand {
        job_id: task.job_id,
        target_version: task.release.version.clone(),
        tag: task.release.tag.clone(),
        asset_name: task.platform.binary.clone(),
        download_url,
        checksum_sha256: checksum,
        size: asset_size,
    };
    update_job(
        &task.store,
        task.job_id,
        UpdateJobPatch {
            status: Some("queued"),
            progress: Some(15),
            message: Some("Sending update command to node"),
            bytes_total: asset_size,
            ..UpdateJobPatch::default()
        },
    )
    .await?;
    task.server
        .send_node_update(task.node_id, command)
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    update_job(
        &task.store,
        task.job_id,
        UpdateJobPatch {
            status: Some("queued"),
            progress: Some(15),
            message: Some("Waiting for node to download the update"),
            ..UpdateJobPatch::default()
        },
    )
    .await?;
    Ok(())
}
