//! Scheduled PostgreSQL backups with retention.
//!
//! `pg_dump --format=custom` is intentionally used so a dump can be listed and
//! restored selectively with `pg_restore`. The backup task records every start,
//! success, and failure in the unified journal; the alert evaluator watches the
//! most recent success for staleness.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use sheed_store::{JournalAppend, PgStore};

#[derive(Debug, Clone)]
pub struct BackupReport {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub label: Option<String>,
}

pub fn spawn(store: PgStore) {
    let interval = std::env::var("SHEED_BACKUP_INTERVAL_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(86_400);
    if interval == 0 {
        return;
    }
    let directory = backup_directory();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(interval)).await;
            let now = now_secs();
            match run(&store, &directory, None, now).await {
                Ok(report) => {
                    eprintln!(
                        "scheduled backup completed: {} ({} bytes)",
                        report.path.display(),
                        report.size_bytes
                    );
                }
                Err(error) => eprintln!("scheduled backup failed: {error:#}"),
            }
        }
    });
}

pub fn backup_directory() -> PathBuf {
    std::env::var("SHEED_BACKUP_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("backups"))
}

pub async fn run(
    store: &PgStore,
    directory: &Path,
    label: Option<String>,
    now: u64,
) -> Result<BackupReport> {
    let label = label
        .map(|value| value.trim().chars().take(64).collect::<String>())
        .filter(|value| !value.is_empty());
    let database_url = store
        .database_url()
        .context("no database URL for backups")?;
    tokio::fs::create_dir_all(directory)
        .await
        .with_context(|| format!("creating backup directory {}", directory.display()))?;
    let filename = format!("sheed-{now}.dump");
    let path = directory.join(&filename);
    let mut started = JournalAppend::new("backup", "info", "Backup started", now);
    started.source_id = Some(filename.clone());
    started.status = Some("running".into());
    started.context = Some(serde_json::json!({
        "path": path.display().to_string(),
        "label": label,
    }));
    let _ = store.append_journal(started).await;

    let output = tokio::process::Command::new("pg_dump")
        .arg("--dbname")
        .arg(database_url)
        .arg("--format=custom")
        .arg("--file")
        .arg(&path)
        .output()
        .await
        .context("running pg_dump")?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(512)
            .collect::<String>();
        let mut entry = JournalAppend::new("backup", "error", "Backup failed", now);
        entry.source_id = Some(filename);
        entry.status = Some("failure".into());
        entry.error_code = Some("pg_dump_failed".into());
        entry.context = Some(serde_json::json!({
            "path": path.display().to_string(),
            "detail": detail,
        }));
        let _ = store.append_journal(entry).await;
        bail!("pg_dump failed: {detail}");
    }

    // Verify the dump before recording a successful backup. This catches a
    // truncated file or a pg_dump/pg_restore version mismatch immediately.
    let verify = tokio::process::Command::new("pg_restore")
        .arg("--list")
        .arg(&path)
        .output()
        .await;
    if let Ok(verify) = verify
        && !verify.status.success()
    {
        let detail = String::from_utf8_lossy(&verify.stderr)
            .chars()
            .take(512)
            .collect::<String>();
        let mut entry = JournalAppend::new("backup", "error", "Backup verification failed", now);
        entry.source_id = Some(filename);
        entry.status = Some("failure".into());
        entry.error_code = Some("pg_restore_list_failed".into());
        entry.context = Some(serde_json::json!({
            "path": path.display().to_string(),
            "detail": detail,
        }));
        let _ = store.append_journal(entry).await;
        bail!("backup verification failed: {detail}");
    }

    let mut final_path = path;
    if let Ok(recipient) = std::env::var("SHEED_BACKUP_GPG_RECIPIENT")
        && !recipient.trim().is_empty()
    {
        let encrypted = final_path.with_extension("dump.gpg");
        let output = tokio::process::Command::new("gpg")
            .args([
                "--batch",
                "--yes",
                "--trust-model",
                "always",
                "--recipient",
                recipient.trim(),
                "--output",
            ])
            .arg(&encrypted)
            .arg("--encrypt")
            .arg(&final_path)
            .output()
            .await
            .context("running gpg for backup encryption")?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(512)
                .collect::<String>();
            bail!("gpg backup encryption failed: {detail}");
        }
        let _ = tokio::fs::remove_file(&final_path).await;
        final_path = encrypted;
    }

    let size_bytes = tokio::fs::metadata(&final_path)
        .await
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    let file_name = final_path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or(&filename)
        .to_owned();
    let mut entry = JournalAppend::new("backup", "info", "Backup completed", now);
    entry.source_id = Some(file_name);
    entry.status = Some("success".into());
    entry.context = Some(serde_json::json!({
        "path": final_path.display().to_string(),
        "size_bytes": size_bytes,
        "label": label,
    }));
    let _ = store.append_journal(entry).await;

    if let Ok(command) = std::env::var("SHEED_BACKUP_UPLOAD_CMD")
        && !command.trim().is_empty()
    {
        let output = tokio::process::Command::new("sh")
            .arg("-c")
            .arg(command)
            .env("SHEED_BACKUP_FILE", &final_path)
            .output()
            .await
            .context("running backup upload command")?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(512)
                .collect::<String>();
            let mut failure = JournalAppend::new("backup", "error", "Backup upload failed", now);
            failure.status = Some("failure".into());
            failure.error_code = Some("backup_upload_failed".into());
            failure.context = Some(serde_json::json!({
                "path": final_path.display().to_string(),
                "detail": detail,
            }));
            let _ = store.append_journal(failure).await;
            bail!("backup upload failed: {detail}");
        }
    }

    let retention_days = std::env::var("SHEED_BACKUP_RETENTION_DAYS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(7);
    if let Err(error) = prune_old_backups(directory, retention_days, now, &final_path) {
        eprintln!("pruning old backups: {error:#}");
    }

    Ok(BackupReport {
        path: final_path,
        size_bytes,
        label,
    })
}

fn prune_old_backups(
    directory: &Path,
    retention_days: u64,
    now: u64,
    keep: &Path,
) -> Result<usize> {
    if retention_days == 0 {
        return Ok(0);
    }
    let cutoff = now.saturating_sub(retention_days.saturating_mul(86_400));
    let mut removed = 0;
    for entry in std::fs::read_dir(directory)
        .with_context(|| format!("reading backup directory {}", directory.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path == keep {
            continue;
        }
        let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        let stem = name
            .strip_suffix(".dump.gpg")
            .or_else(|| name.strip_suffix(".dump"));
        let Some(timestamp) = stem
            .and_then(|value| value.strip_prefix("sheed-"))
            .and_then(|value| value.parse::<u64>().ok())
        else {
            continue;
        };
        if timestamp < cutoff {
            if let Err(error) = std::fs::remove_file(&path) {
                eprintln!("removing old backup {}: {error}", path.display());
            } else {
                removed += 1;
            }
        }
    }
    Ok(removed)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_only_removes_old_sheed_dumps() {
        let dir = tempfile::tempdir().unwrap();
        let now = 2_000_000_000u64;
        let keep = dir.path().join(format!("sheed-{now}.dump"));
        std::fs::write(&keep, b"current").unwrap();
        let old = dir.path().join("sheed-100.dump");
        std::fs::write(&old, b"old").unwrap();
        let unrelated = dir.path().join("notes.txt");
        std::fs::write(&unrelated, b"keep").unwrap();
        let old_encrypted = dir.path().join("sheed-101.dump.gpg");
        std::fs::write(&old_encrypted, b"old encrypted").unwrap();
        let removed = prune_old_backups(dir.path(), 1, now, &keep).unwrap();
        assert_eq!(removed, 2);
        assert!(keep.exists());
        assert!(!old.exists());
        assert!(!old_encrypted.exists());
        assert!(unrelated.exists());
    }
}
