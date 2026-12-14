//! Scheduled PostgreSQL backups with retention.
//!
//! `pg_dump --format=custom` is intentionally used so a dump can be listed and
//! restored selectively with `pg_restore`. The backup task records every start,
//! success, and failure in the unified journal; the alert evaluator watches the
//! most recent success for staleness.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::store::{JournalAppend, PgStore};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct BackupReport {
    pub path: PathBuf,
    pub manifest_path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupManifest {
    version: u32,
    file: String,
    size_bytes: u64,
    sha256: String,
    created_at: u64,
    label: Option<String>,
    encrypted: bool,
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
    let plain_path = directory.join(&filename);
    let recipient = std::env::var("SHEED_BACKUP_GPG_RECIPIENT")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let encrypted = recipient.is_some();
    let final_path = if encrypted {
        plain_path.with_extension("dump.gpg")
    } else {
        plain_path.clone()
    };
    let manifest_path = suffixed(&final_path, ".manifest.json");
    let raw_tmp = directory.join(format!(".{filename}.{}.tmp", std::process::id()));
    let staged_tmp = if encrypted {
        directory.join(format!(".{filename}.gpg.{}.tmp", std::process::id()))
    } else {
        raw_tmp.clone()
    };
    let mut cleanup = Cleanup::new(vec![
        raw_tmp.clone(),
        staged_tmp.clone(),
        final_path.clone(),
        manifest_path.clone(),
    ]);

    let mut started = JournalAppend::new("backup", "info", "Backup started", now);
    started.source_id = Some(filename.clone());
    started.status = Some("running".into());
    started.context = Some(serde_json::json!({
        "path": final_path.display().to_string(),
        "label": label,
        "encrypted": encrypted,
    }));
    let _ = store.append_journal(started).await;

    let output = tokio::process::Command::new("pg_dump")
        .arg("--dbname")
        .arg(database_url)
        .arg("--format=custom")
        .arg("--file")
        .arg(&raw_tmp)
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
            "path": final_path.display().to_string(),
            "detail": detail,
        }));
        let _ = store.append_journal(entry).await;
        bail!("pg_dump failed: {detail}");
    }

    // Verify the dump before recording a successful backup. This catches a
    // truncated file or a pg_dump/pg_restore version mismatch immediately.
    let verify = tokio::process::Command::new("pg_restore")
        .arg("--list")
        .arg(&raw_tmp)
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
            "path": final_path.display().to_string(),
            "detail": detail,
        }));
        let _ = store.append_journal(entry).await;
        bail!("backup verification failed: {detail}");
    }

    if let Some(recipient) = &recipient {
        let output = tokio::process::Command::new("gpg")
            .args([
                "--batch",
                "--yes",
                "--trust-model",
                "always",
                "--recipient",
                recipient,
                "--output",
            ])
            .arg(&staged_tmp)
            .arg("--encrypt")
            .arg(&raw_tmp)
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
        let _ = tokio::fs::remove_file(&raw_tmp).await;
    }

    // The dump is only visible under its final name after it has reached
    // stable storage. A crash can leave a temp file, never a partial backup.
    sync_file(&staged_tmp)?;
    tokio::fs::rename(&staged_tmp, &final_path)
        .await
        .with_context(|| {
            format!(
                "renaming backup {} to {}",
                staged_tmp.display(),
                final_path.display()
            )
        })?;
    sync_directory(directory)?;

    let sha256 = sha256_file(&final_path)?;
    let size_bytes = tokio::fs::metadata(&final_path)
        .await
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    let file_name = final_path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or(&filename)
        .to_owned();
    let manifest = BackupManifest {
        version: 1,
        file: file_name.clone(),
        size_bytes,
        sha256: sha256.clone(),
        created_at: now,
        label: label.clone(),
        encrypted,
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).context("encoding backup manifest")?;
    write_durable(&manifest_path, &manifest_bytes)?;
    sync_directory(directory)?;

    let mut entry = JournalAppend::new("backup", "info", "Backup completed", now);
    entry.source_id = Some(file_name);
    entry.status = Some("success".into());
    entry.context = Some(serde_json::json!({
        "path": final_path.display().to_string(),
        "manifest_path": manifest_path.display().to_string(),
        "size_bytes": size_bytes,
        "sha256": sha256,
        "encrypted": encrypted,
        "label": label,
    }));
    let _ = store.append_journal(entry).await;
    cleanup.clear();

    if let Ok(command) = std::env::var("SHEED_BACKUP_UPLOAD_CMD")
        && !command.trim().is_empty()
    {
        let output = tokio::process::Command::new("sh")
            .arg("-c")
            .arg(command)
            .env("SHEED_BACKUP_FILE", &final_path)
            .env("SHEED_BACKUP_MANIFEST", &manifest_path)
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

    let retention_days = env_u64("SHEED_BACKUP_RETENTION_DAYS", 7);
    let retention_count = env_u64("SHEED_BACKUP_RETENTION_COUNT", 0);
    let max_bytes = env_u64("SHEED_BACKUP_MAX_BYTES", 0);
    if let Err(error) = prune_old_backups(
        directory,
        retention_days,
        retention_count,
        max_bytes,
        now,
        &final_path,
    ) {
        eprintln!("pruning old backups: {error:#}");
    }

    Ok(BackupReport {
        path: final_path,
        manifest_path,
        size_bytes,
        sha256,
        label,
    })
}

fn prune_old_backups(
    directory: &Path,
    retention_days: u64,
    retention_count: u64,
    max_bytes: u64,
    now: u64,
    keep: &Path,
) -> Result<usize> {
    let cutoff = if retention_days == 0 {
        0
    } else {
        now.saturating_sub(retention_days.saturating_mul(86_400))
    };
    let mut backups = list_backups(directory)?;
    backups.sort_by(|a, b| {
        b.timestamp
            .cmp(&a.timestamp)
            .then_with(|| b.path.cmp(&a.path))
    });

    let mut remove = std::collections::BTreeSet::new();
    let mut kept_bytes = 0u64;
    for (index, backup) in backups.iter().enumerate() {
        let is_current = backup.path == keep;
        let too_old = retention_days > 0 && backup.timestamp < cutoff;
        let over_count = retention_count > 0 && index as u64 >= retention_count;
        let over_size = max_bytes > 0 && kept_bytes.saturating_add(backup.size_bytes) > max_bytes;
        if !is_current && (too_old || over_count || over_size) {
            remove.insert(backup.path.clone());
        } else {
            kept_bytes = kept_bytes.saturating_add(backup.size_bytes);
        }
    }

    let mut removed = 0;
    for path in remove {
        if std::fs::remove_file(&path).is_ok() {
            removed += 1;
        } else {
            eprintln!("removing old backup {}", path.display());
        }
        let manifest = suffixed(&path, ".manifest.json");
        let _ = std::fs::remove_file(manifest);
    }
    Ok(removed)
}

struct BackupFile {
    timestamp: u64,
    path: PathBuf,
    size_bytes: u64,
}

fn list_backups(directory: &Path) -> Result<Vec<BackupFile>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(directory)
        .with_context(|| format!("reading backup directory {}", directory.display()))?
    {
        let entry = entry?;
        let path = entry.path();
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
        let size_bytes = entry.metadata().map(|metadata| metadata.len()).unwrap_or(0);
        out.push(BackupFile {
            timestamp,
            path,
            size_bytes,
        });
    }
    Ok(out)
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(default)
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("reading {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn sync_file(path: &Path) -> Result<()> {
    File::open(path)
        .with_context(|| format!("opening {} for sync", path.display()))?
        .sync_all()
        .with_context(|| format!("syncing {}", path.display()))
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        File::open(path)
            .with_context(|| format!("opening directory {} for sync", path.display()))?
            .sync_all()
            .with_context(|| format!("syncing directory {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn write_durable(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let tmp = suffixed(path, &format!(".tmp.{}", std::process::id()));
    let result = (|| {
        let mut file = File::create(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)
            .with_context(|| format!("writing {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", tmp.display()))?;
        std::fs::rename(&tmp, path)
            .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))?;
        sync_directory(path.parent().unwrap_or_else(|| Path::new(".")))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

struct Cleanup {
    paths: Vec<PathBuf>,
}

impl Cleanup {
    fn new(paths: Vec<PathBuf>) -> Self {
        Self { paths }
    }

    fn clear(&mut self) {
        self.paths.clear();
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = std::fs::remove_file(path);
        }
    }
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

    fn backup(dir: &Path, timestamp: u64, bytes: usize) -> PathBuf {
        let path = dir.join(format!("sheed-{timestamp}.dump"));
        std::fs::write(&path, vec![b'x'; bytes]).unwrap();
        path
    }

    #[test]
    fn retention_only_removes_old_sheed_dumps() {
        let dir = tempfile::tempdir().unwrap();
        let now = 2_000_000_000u64;
        let keep = backup(dir.path(), now, 7);
        let old = backup(dir.path(), 100, 3);
        let unrelated = dir.path().join("notes.txt");
        std::fs::write(&unrelated, b"keep").unwrap();
        let old_encrypted = dir.path().join("sheed-101.dump.gpg");
        std::fs::write(&old_encrypted, b"old encrypted").unwrap();
        let removed = prune_old_backups(dir.path(), 1, 0, 0, now, &keep).unwrap();
        assert_eq!(removed, 2);
        assert!(keep.exists());
        assert!(!old.exists());
        assert!(!old_encrypted.exists());
        assert!(unrelated.exists());
    }

    #[test]
    fn retention_keeps_the_newest_count_and_respects_size() {
        let dir = tempfile::tempdir().unwrap();
        let now = 2_000_000_000u64;
        let older = backup(dir.path(), now - 300, 100);
        let middle = backup(dir.path(), now - 200, 100);
        let newest = backup(dir.path(), now - 100, 100);
        let current = backup(dir.path(), now, 100);
        let removed = prune_old_backups(dir.path(), 0, 2, 0, now, &current).unwrap();
        assert_eq!(removed, 2);
        assert!(!older.exists());
        assert!(!middle.exists());
        assert!(newest.exists());
        assert!(current.exists());

        let removed = prune_old_backups(dir.path(), 0, 0, 150, now, &current).unwrap();
        assert_eq!(removed, 1);
        assert!(!newest.exists());
        assert!(current.exists());
    }

    #[test]
    fn sha256_and_durable_writes_are_verifiable() {
        let dir = tempfile::tempdir().unwrap();
        let payload = dir.path().join("payload.bin");
        std::fs::write(&payload, b"abc").unwrap();
        assert_eq!(
            sha256_file(&payload).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let manifest = dir.path().join("backup.dump.manifest.json");
        write_durable(&manifest, br#"{"version":1}"#).unwrap();
        assert_eq!(std::fs::read(&manifest).unwrap(), br#"{"version":1}"#);
        assert!(
            std::fs::read_dir(dir.path())
                .unwrap()
                .flatten()
                .all(|entry| !entry.file_name().to_string_lossy().contains(".tmp."))
        );
    }

    #[test]
    fn backup_listing_ignores_manifests_and_temporary_files() {
        let dir = tempfile::tempdir().unwrap();
        let backup = backup(dir.path(), 42, 1);
        std::fs::write(suffixed(&backup, ".manifest.json"), b"{}").unwrap();
        std::fs::write(dir.path().join(".sheed-42.dump.1.tmp"), b"partial").unwrap();
        let listed = list_backups(dir.path()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].timestamp, 42);
        assert_eq!(listed[0].path, backup);
    }
}
