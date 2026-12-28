//! Node-side software updates for the CLI and dashboard-triggered flow.

use std::cmp::Ordering;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::json;
use tokio::sync::mpsc;

use crate::control::{Message, NodeUpdateCommand, NodeUpdateProgress};
use crate::node::config::NodeInstance;
use crate::update::{
    self, NODE_COMPONENT, PendingUpdate, PlatformAsset, ReleaseInfo, staged_binary_path,
};

const MAX_PENDING_ATTEMPTS: u32 = 2;

pub fn updates_dir(instance: &NodeInstance) -> PathBuf {
    instance.state_dir().join("updates")
}

fn mark_pending_failed(
    updates_dir: &Path,
    mut pending: PendingUpdate,
    message: String,
) -> Result<()> {
    pending.failed = true;
    pending.error = Some(message);
    update::write_pending_update(updates_dir, &pending)
}

/// Apply or retry a staged node update before starting the control loop.
pub async fn startup_exec_if_pending(instance: &NodeInstance) -> Result<()> {
    let updates_dir = updates_dir(instance);
    let Some(mut pending) = update::read_pending_update(&updates_dir)? else {
        return Ok(());
    };
    if pending.failed {
        return Ok(());
    }
    let ordering = update::compare_versions(&pending.target_version, update::VERSION);
    if ordering == Ordering::Equal {
        return Ok(());
    }
    if ordering == Ordering::Less {
        update::remove_pending_update(&updates_dir);
        return Ok(());
    }
    let binary = PathBuf::from(&pending.binary);
    if !binary.is_file() {
        return mark_pending_failed(
            &updates_dir,
            pending,
            "staged node binary is missing".into(),
        );
    }
    match update::sha256_file(&binary).await {
        Ok(digest) if digest.eq_ignore_ascii_case(&pending.sha256) => {}
        Ok(_) => {
            return mark_pending_failed(
                &updates_dir,
                pending,
                "staged node binary failed checksum verification".into(),
            );
        }
        Err(error) => {
            return mark_pending_failed(
                &updates_dir,
                pending,
                format!("reading staged node binary: {error:#}"),
            );
        }
    }
    if pending.attempts >= MAX_PENDING_ATTEMPTS {
        return mark_pending_failed(
            &updates_dir,
            pending,
            "new node binary did not start after retries".into(),
        );
    }
    pending.attempts = pending.attempts.saturating_add(1);
    update::write_pending_update(&updates_dir, &pending)?;
    if let Err(error) = update::exec_binary(&binary) {
        let _ = mark_pending_failed(&updates_dir, pending, format!("{error:#}"));
    }
    Ok(())
}

/// Reset retry attempts once a newly activated node process is stable.
pub fn spawn_confirm_running(instance: NodeInstance) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let updates_dir = updates_dir(&instance);
        let Ok(Some(mut pending)) = update::read_pending_update(&updates_dir) else {
            return;
        };
        if pending.failed
            || update::compare_versions(&pending.target_version, update::VERSION) != Ordering::Equal
        {
            return;
        }
        if pending.attempts != 0 {
            pending.attempts = 0;
            let _ = update::write_pending_update(&updates_dir, &pending);
        }
    });
}

fn take_failed_pending_report(instance: &NodeInstance) -> Option<NodeUpdateProgress> {
    let node_id = instance.config.node.id?;
    let updates_dir = updates_dir(instance);
    let mut pending = update::read_pending_update(&updates_dir).ok()??;
    if !pending.failed || pending.failure_notified {
        return None;
    }
    pending.failure_notified = true;
    let _ = update::write_pending_update(&updates_dir, &pending);
    let error = pending
        .error
        .clone()
        .unwrap_or_else(|| "node update failed to start".to_owned());
    Some(NodeUpdateProgress {
        node_id,
        job_id: pending.job_id?,
        status: "failed".into(),
        progress: 0,
        bytes_downloaded: 0,
        bytes_total: None,
        message: Some("Node update failed to start".into()),
        error: Some(truncate_text(&error)),
    })
}

pub struct NodeUpdater {
    instance: NodeInstance,
    progress_tx: mpsc::UnboundedSender<Message>,
    active: Arc<AtomicBool>,
}

impl Clone for NodeUpdater {
    fn clone(&self) -> Self {
        Self {
            instance: self.instance.clone(),
            progress_tx: self.progress_tx.clone(),
            active: self.active.clone(),
        }
    }
}

pub struct NodeUpdateRuntime {
    updater: NodeUpdater,
    progress_rx: mpsc::UnboundedReceiver<Message>,
}

impl NodeUpdateRuntime {
    pub fn new(instance: &NodeInstance) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        if let Some(progress) = take_failed_pending_report(instance) {
            let _ = tx.send(Message::NodeUpdateProgress(progress));
        }
        Self {
            updater: NodeUpdater {
                instance: instance.clone(),
                progress_tx: tx,
                active: Arc::new(AtomicBool::new(false)),
            },
            progress_rx: rx,
        }
    }

    pub fn start(&self, command: &NodeUpdateCommand) -> bool {
        if self.updater.active.swap(true, AtomicOrdering::SeqCst) {
            return true;
        }
        let updater = self.updater.clone();
        let command = command.clone();
        tokio::spawn(async move {
            let Some(node_id) = updater.instance.config.node.id else {
                updater.active.store(false, AtomicOrdering::SeqCst);
                return;
            };
            if let Err(error) = execute_control_update(&updater, node_id, &command).await {
                send_progress(
                    &updater.progress_tx,
                    node_id,
                    command.job_id,
                    "failed",
                    0,
                    0,
                    command.size,
                    Some("Node update failed"),
                    Some(&format!("{error:#}")),
                );
                updater.active.store(false, AtomicOrdering::SeqCst);
            }
        });
        true
    }

    pub fn take_messages(&mut self) -> Vec<Message> {
        let mut out = Vec::new();
        while let Ok(message) = self.progress_rx.try_recv() {
            out.push(message);
        }
        out
    }
}

fn truncate_text(value: &str) -> String {
    let limit = crate::control::MAX_UPDATE_MESSAGE_BYTES;
    if value.len() <= limit {
        return value.to_owned();
    }
    let mut out = String::new();
    for ch in value.chars() {
        if out.len() + ch.len_utf8() > limit {
            break;
        }
        out.push(ch);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn send_progress(
    tx: &mpsc::UnboundedSender<Message>,
    node_id: crate::id::Id,
    job_id: u64,
    status: &str,
    progress: u8,
    bytes_downloaded: u64,
    bytes_total: Option<u64>,
    message: Option<&str>,
    error: Option<&str>,
) {
    let progress = NodeUpdateProgress {
        node_id,
        job_id,
        status: status.to_owned(),
        progress: progress.min(100),
        bytes_downloaded,
        bytes_total,
        message: message.map(truncate_text),
        error: error.map(truncate_text),
    };
    let _ = tx.send(Message::NodeUpdateProgress(progress));
}

async fn execute_control_update(
    updater: &NodeUpdater,
    node_id: crate::id::Id,
    command: &NodeUpdateCommand,
) -> Result<()> {
    let updates_dir = updates_dir(&updater.instance);
    let staged = staged_binary_path(&updates_dir, NODE_COMPONENT, &command.target_version);
    send_progress(
        &updater.progress_tx,
        node_id,
        command.job_id,
        "downloading",
        0,
        0,
        command.size,
        Some("Downloading node binary"),
        None,
    );
    download_node_binary(updater, node_id, command, &staged).await?;
    send_progress(
        &updater.progress_tx,
        node_id,
        command.job_id,
        "verifying",
        88,
        command.size.unwrap_or(0),
        command.size,
        Some("Verifying node binary and configuration"),
        None,
    );
    validate_staged_binary(&updater.instance, &staged, &command.target_version).await?;
    send_progress(
        &updater.progress_tx,
        node_id,
        command.job_id,
        "installing",
        95,
        command.size.unwrap_or(0),
        command.size,
        Some("Staging node restart"),
        None,
    );
    let pending = PendingUpdate {
        target_version: command.target_version.clone(),
        binary: staged.display().to_string(),
        sha256: command.checksum_sha256.clone(),
        attempts: 0,
        failed: false,
        error: None,
        job_id: Some(command.job_id),
        failure_notified: false,
    };
    update::write_pending_update(&updates_dir, &pending)?;
    send_progress(
        &updater.progress_tx,
        node_id,
        command.job_id,
        "restarting",
        100,
        command.size.unwrap_or(0),
        command.size,
        Some("Restarting node on the updated version"),
        None,
    );
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    if let Err(error) = update::exec_binary(&staged) {
        update::remove_pending_update(&updates_dir);
        return Err(anyhow!("restarting node: {error:#}"));
    }
    Ok(())
}

async fn download_node_binary(
    updater: &NodeUpdater,
    node_id: crate::id::Id,
    command: &NodeUpdateCommand,
    staged: &Path,
) -> Result<()> {
    let client = update::build_http_client()?;
    let (tx, mut rx) = mpsc::unbounded_channel::<(u64, u64)>();
    let keep_tx = tx.clone();
    let client_for_download = client.clone();
    let url = command.download_url.clone();
    let checksum = command.checksum_sha256.clone();
    let staged_owned = staged.to_path_buf();
    let asset_size = command.size.unwrap_or(0);
    let download = async move {
        update::download_verified(
            &client_for_download,
            &url,
            &checksum,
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
    let mut last_send = Instant::now() - Duration::from_secs(5);
    let mut last_progress = 0u8;
    let result = loop {
        tokio::select! {
            result = &mut download => break result.map(|_| ()),
            progress = rx.recv() => {
                let Some((downloaded, total)) = progress else { continue };
                let percent = if total > 0 {
                    ((downloaded.min(total) as f64 / total as f64) * 85.0) as u8
                } else {
                    last_progress
                };
                if last_send.elapsed() >= Duration::from_millis(250) || percent != last_progress {
                    last_send = Instant::now();
                    last_progress = percent;
                    send_progress(
                        &updater.progress_tx,
                        node_id,
                        command.job_id,
                        "downloading",
                        percent,
                        downloaded,
                        (total > 0).then_some(total),
                        Some("Downloading node binary"),
                        None,
                    );
                }
            }
        }
    };
    drop(keep_tx);
    result
}

async fn validate_staged_binary(
    instance: &NodeInstance,
    staged: &Path,
    expected_version: &str,
) -> Result<()> {
    update::verify_binary_version(staged, expected_version).await?;
    let output = tokio::time::timeout(
        Duration::from_secs(90),
        tokio::process::Command::new(staged)
            .arg("-C")
            .arg(&instance.root)
            .arg("check")
            .output(),
    )
    .await
    .map_err(|_| anyhow!("staged binary config check timed out"))?
    .context("running staged binary config check")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = format!("{stdout}{stderr}");
        bail!(
            "staged binary rejected the node configuration: {}",
            detail.trim()
        );
    }
    Ok(())
}

pub struct NodeUpdateOptions {
    pub check: bool,
    pub version: Option<String>,
    pub mirror: Option<String>,
    pub yes: bool,
    pub no_restart: bool,
    pub unit: String,
    pub json: bool,
}

struct CliNetwork {
    client: reqwest::Client,
    release: ReleaseInfo,
    mirror: Option<String>,
    platform: PlatformAsset,
}

async fn resolve_cli_release(options: &NodeUpdateOptions) -> Result<CliNetwork> {
    let mirror =
        update::validate_mirror_url(options.mirror.as_deref()).map_err(|error| anyhow!(error))?;
    let client = update::build_http_client()?;
    let release = update::fetch_release(&client, options.version.as_deref()).await?;
    let platform = update::current_platform_asset(NODE_COMPONENT)
        .ok_or_else(|| anyhow!("this node platform is not supported by official releases"))?;
    update::asset(&release, &platform.binary)
        .ok_or_else(|| anyhow!("release {} has no {} asset", release.tag, platform.binary))?;
    Ok(CliNetwork {
        client,
        release,
        mirror,
        platform,
    })
}

fn print_cli_status(network: &CliNetwork, json_output: bool) -> Result<()> {
    let available = update::update_available(update::VERSION, &network.release.version);
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "current_version": update::VERSION,
                "latest_version": network.release.version,
                "latest_tag": network.release.tag,
                "release_url": network.release.html_url,
                "update_available": available,
                "mirror_url": network.mirror,
            }))?
        );
    } else {
        println!("current: {}", update::VERSION);
        println!(
            "latest:  {} ({})",
            network.release.version, network.release.tag
        );
        println!(
            "status:  {}",
            if available {
                "update available"
            } else {
                "up to date"
            }
        );
        if let Some(mirror) = &network.mirror {
            println!("mirror:  {mirror}");
        }
    }
    Ok(())
}

/// Run `sheed-node update` from the command line.
pub async fn cli_update(instance: NodeInstance, options: NodeUpdateOptions) -> Result<()> {
    let network = resolve_cli_release(&options).await?;
    print_cli_status(&network, options.json)?;
    if options.check {
        return Ok(());
    }
    if !update::update_available(update::VERSION, &network.release.version) {
        return Ok(());
    }
    if !options.yes {
        if !std::io::stdin().is_terminal() {
            bail!("pass --yes to update in a non-interactive session");
        }
        print!(
            "Update node {} -> {}? [y/N] ",
            update::VERSION,
            network.release.version
        );
        std::io::stdout().flush().ok();
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            bail!("update cancelled");
        }
    }
    let checksum = update::expected_sha256(
        &network.client,
        network.mirror.as_deref(),
        &network.release,
        &network.platform,
    )
    .await?;
    let url = update::resolve_asset_url(
        network.mirror.as_deref(),
        &network.release.tag,
        &network.platform.binary,
    );
    let updates_dir = updates_dir(&instance);
    let staged = staged_binary_path(&updates_dir, NODE_COMPONENT, &network.release.version);
    let asset_size = update::asset(&network.release, &network.platform.binary)
        .map(|asset| asset.size)
        .unwrap_or(0);
    let show_progress = !options.json;
    let mut last_printed = 0u8;
    update::download_verified(
        &network.client,
        &url,
        &checksum,
        &staged,
        update::MAX_DOWNLOAD_BYTES,
        |downloaded, total| {
            if !show_progress {
                return;
            }
            let percent = if total > 0 {
                ((downloaded.min(total) as f64 / total as f64) * 100.0) as u8
            } else {
                0
            };
            if percent >= last_printed.saturating_add(5) || downloaded == total {
                last_printed = percent;
                eprintln!(
                    "downloading {percent}% ({downloaded}/{} bytes)",
                    if total > 0 { total } else { asset_size }
                );
            }
        },
    )
    .await?;
    validate_staged_binary(&instance, &staged, &network.release.version).await?;
    let pending = PendingUpdate {
        target_version: network.release.version.clone(),
        binary: staged.display().to_string(),
        sha256: checksum,
        attempts: 0,
        failed: false,
        error: None,
        job_id: None,
        failure_notified: false,
    };
    update::write_pending_update(&updates_dir, &pending)?;
    let replaced = match std::env::current_exe() {
        Ok(current) => replace_executable(&current, &staged),
        Err(error) => Err(anyhow!("resolving current executable: {error}")),
    };
    let installed_in_place = replaced.is_ok();
    if installed_in_place {
        update::remove_pending_update(&updates_dir);
    } else if let Err(error) = replaced {
        eprintln!(
            "note: could not replace the running binary ({error:#}); the staged update will activate on the next node start"
        );
    }
    let restarted = if options.no_restart {
        false
    } else {
        restart_service(&options.unit).await?
    };
    if options.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "current_version": update::VERSION,
                "target_version": network.release.version,
                "staged": staged.display().to_string(),
                "installed_in_place": installed_in_place,
                "restarted": restarted,
                "pending_restart": !restarted && !installed_in_place,
            }))?
        );
    } else if restarted {
        println!("restarted {} on {}", options.unit, network.release.version);
    } else if options.no_restart {
        println!(
            "installed {}; restart {} to activate it",
            network.release.version, options.unit
        );
    } else {
        println!(
            "installed {}; service {} is not active, so it will activate on next start",
            network.release.version, options.unit
        );
    }
    Ok(())
}

fn replace_executable(current: &Path, staged: &Path) -> Result<()> {
    let parent = current
        .parent()
        .ok_or_else(|| anyhow!("current executable has no parent directory"))?;
    let name = current
        .file_name()
        .ok_or_else(|| anyhow!("current executable has no file name"))?;
    let tmp = parent.join(format!(
        ".{}.new-{}",
        name.to_string_lossy(),
        std::process::id()
    ));
    let result = (|| -> Result<()> {
        std::fs::copy(staged, &tmp)
            .with_context(|| format!("copying staged binary to {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
                .with_context(|| format!("marking {} executable", tmp.display()))?;
        }
        if let Ok(file) = std::fs::File::open(&tmp) {
            let _ = file.sync_all();
        }
        std::fs::rename(&tmp, current)
            .with_context(|| format!("replacing {}", current.display()))?;
        if let Ok(directory) = std::fs::File::open(parent) {
            let _ = directory.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

async fn restart_service(unit: &str) -> Result<bool> {
    let active = match tokio::process::Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .await
    {
        Ok(status) => status.success(),
        Err(_) => return Ok(false),
    };
    if !active {
        return Ok(false);
    }
    let status = tokio::process::Command::new("systemctl")
        .args(["restart", unit])
        .status()
        .await
        .context("restarting node service")?;
    if !status.success() {
        bail!("systemctl restart {unit} failed");
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if tokio::process::Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .await
            .is_ok_and(|status| status.success())
        {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    bail!("service {unit} did not become active after restart");
}
