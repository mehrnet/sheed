//! Atomic node snapshots.
//!
//! A snapshot is a directory written under a temporary name, fsynced, then
//! renamed into place. `manifest.json` hashes every file so a restore can prove
//! it is reading exactly what the node wrote. Certificates and secrets are
//! excluded by default and, when requested, encrypted with GPG.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::node::config::NodeInstance;

pub const SNAPSHOT_VERSION: u32 = 1;

#[derive(Debug, Clone, Default)]
pub struct SnapshotOptions {
    pub output: Option<PathBuf>,
    pub label: Option<String>,
    pub include_certs: bool,
    pub include_secrets: bool,
    pub encrypt: bool,
    pub passphrase_file: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct SnapshotReport {
    pub path: PathBuf,
    pub manifest_path: PathBuf,
    pub manifest_sha256: String,
    pub files: usize,
    pub size_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct RestoreReport {
    pub path: PathBuf,
    pub files: usize,
    pub decrypted: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub version: u32,
    pub node_id: String,
    pub name: String,
    pub created_at: u64,
    pub label: Option<String>,
    pub files: Vec<SnapshotFile>,
    pub spool: Option<SpoolIndex>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotFile {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub encrypted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpoolIndex {
    pub boot_id: String,
    pub next_seq: u64,
    pub acked_seq: u64,
    pub segments: Vec<SpoolSegment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpoolSegment {
    pub file: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub first_seq: Option<u64>,
    pub last_seq: Option<u64>,
}

pub fn snapshot_root(instance: &NodeInstance) -> PathBuf {
    std::env::var_os("SHEED_NODE_SNAPSHOT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| instance.root.join("snapshots"))
}

pub fn create(instance: &NodeInstance, options: &SnapshotOptions) -> Result<SnapshotReport> {
    if (options.include_certs || options.include_secrets) && !options.encrypt {
        bail!("--include-certs/--include-secrets require --encrypt");
    }
    if options.encrypt && options.passphrase_file.is_none() {
        bail!("--encrypt requires --passphrase-file");
    }
    let created_at = unix_time();
    let root = options
        .output
        .clone()
        .unwrap_or_else(|| snapshot_root(instance));
    fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
    let name = format!("node-{created_at}-{}", std::process::id());
    let stage = root.join(format!(".{name}.tmp"));
    let final_path = root.join(&name);
    if stage.exists() {
        fs::remove_dir_all(&stage)
            .with_context(|| format!("removing stale {}", stage.display()))?;
    }
    fs::create_dir_all(&stage).with_context(|| format!("creating {}", stage.display()))?;
    restrict_dir(&stage)?;

    let result = (|| -> Result<(SnapshotManifest, PathBuf, String)> {
        copy_config(instance, &stage, options)?;
        copy_state(instance, &stage, options)?;
        copy_databases(instance, &stage)?;
        let spool = spool_index(instance, &stage)?;
        if options.include_certs {
            copy_encrypted_tree(
                &instance.certs_dir(),
                &stage.join("certs"),
                options.passphrase_file.as_deref(),
            )?;
        }
        if options.include_secrets {
            copy_encrypted_tree(
                &instance.secrets_dir(),
                &stage.join("secrets"),
                options.passphrase_file.as_deref(),
            )?;
        }
        sync_tree(&stage)?;

        let files = collect_files(&stage)?;
        let manifest = SnapshotManifest {
            version: SNAPSHOT_VERSION,
            node_id: instance
                .config
                .node
                .id
                .map(|id| id.to_string())
                .unwrap_or_default(),
            name: instance.config.node.name.clone(),
            created_at,
            label: options
                .label
                .as_ref()
                .map(|value| value.trim().chars().take(64).collect::<String>())
                .filter(|value| !value.is_empty()),
            files,
            spool,
        };
        let manifest_path = stage.join("manifest.json");
        let bytes = serde_json::to_vec_pretty(&manifest).context("encoding snapshot manifest")?;
        write_file(&manifest_path, &bytes)?;
        sync_tree(&stage)?;
        let manifest_sha256 = sha256_bytes(&bytes);
        Ok((manifest, manifest_path, manifest_sha256))
    })();

    let (manifest, _, manifest_sha256) = match result {
        Ok(value) => value,
        Err(error) => {
            let _ = fs::remove_dir_all(&stage);
            return Err(error);
        }
    };
    fs::rename(&stage, &final_path)
        .with_context(|| format!("renaming {} to {}", stage.display(), final_path.display()))?;
    sync_directory(&root)?;

    let report = SnapshotReport {
        path: final_path.clone(),
        manifest_path: final_path.join("manifest.json"),
        manifest_sha256,
        files: manifest.files.len(),
        size_bytes: manifest.files.iter().map(|file| file.size_bytes).sum(),
    };
    let retention_count = env_u64("SHEED_NODE_SNAPSHOT_RETENTION_COUNT", 7);
    let max_bytes = env_u64("SHEED_NODE_SNAPSHOT_MAX_BYTES", 0);
    if let Err(error) = prune(&root, retention_count, max_bytes, &final_path) {
        eprintln!("pruning old node snapshots: {error:#}");
    }
    Ok(report)
}

pub fn verify(path: &Path) -> Result<SnapshotManifest> {
    let manifest_path = path.join("manifest.json");
    let bytes =
        fs::read(&manifest_path).with_context(|| format!("reading {}", manifest_path.display()))?;
    let manifest: SnapshotManifest = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing {}", manifest_path.display()))?;
    if manifest.version != SNAPSHOT_VERSION {
        bail!("unsupported snapshot version {}", manifest.version);
    }
    for file in &manifest.files {
        let path = path.join(&file.path);
        let metadata =
            fs::metadata(&path).with_context(|| format!("reading {}", path.display()))?;
        if metadata.len() != file.size_bytes {
            bail!(
                "snapshot file {} is {} bytes, expected {}",
                file.path,
                metadata.len(),
                file.size_bytes
            );
        }
        let digest = sha256_file(&path)?;
        if digest != file.sha256 {
            bail!(
                "snapshot file {} checksum mismatch: expected {} got {}",
                file.path,
                file.sha256,
                digest
            );
        }
    }
    Ok(manifest)
}

pub fn restore(
    snapshot: &Path,
    into: &Path,
    passphrase_file: Option<&Path>,
    force: bool,
) -> Result<RestoreReport> {
    let manifest = verify(snapshot)?;
    if into.exists() {
        let empty = fs::read_dir(into)
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(false);
        if !empty && !force {
            bail!(
                "restore target {} is not empty; pass --force to replace files",
                into.display()
            );
        }
    }
    fs::create_dir_all(into).with_context(|| format!("creating {}", into.display()))?;
    restrict_dir(into)?;
    let mut decrypted = 0;
    for file in &manifest.files {
        let source = snapshot.join(&file.path);
        let relative = file.path.strip_suffix(".gpg").unwrap_or(&file.path);
        let destination = into.join(relative);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        if file.encrypted {
            let passphrase =
                passphrase_file.context("encrypted snapshot needs --passphrase-file")?;
            gpg_decrypt(&source, &destination, passphrase)?;
            decrypted += 1;
        } else {
            copy_file(&source, &destination)?;
        }
        restrict_file(&destination)?;
    }
    Ok(RestoreReport {
        path: into.to_path_buf(),
        files: manifest.files.len(),
        decrypted,
    })
}

fn copy_config(instance: &NodeInstance, stage: &Path, options: &SnapshotOptions) -> Result<()> {
    let source = &instance.config_path;
    if !source.exists() {
        return Ok(());
    }
    let bytes = fs::read(source).with_context(|| format!("reading {}", source.display()))?;
    let destination = if options.include_secrets {
        stage.join("sheed-node.toml.gpg")
    } else {
        stage.join("sheed-node.toml")
    };
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    if options.include_secrets {
        let passphrase = options
            .passphrase_file
            .as_deref()
            .context("encrypted config needs --passphrase-file")?;
        gpg_encrypt_bytes(&bytes, &destination, passphrase)?;
    } else {
        let redacted = redact_config(&bytes)?;
        write_file(&destination, &redacted)?;
    }
    Ok(())
}

fn redact_config(bytes: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(bytes).context("node config is not UTF-8")?;
    let mut value: toml::Value = toml::from_str(text).context("parsing node config")?;
    if let Some(panel) = value
        .get_mut("panel")
        .and_then(|value| value.as_table_mut())
    {
        panel.remove("reverse_token");
    }
    Ok(toml::to_string_pretty(&value)?.into_bytes())
}

fn copy_state(instance: &NodeInstance, stage: &Path, options: &SnapshotOptions) -> Result<()> {
    let source = instance.state_dir();
    if !source.exists() {
        return Ok(());
    }
    let destination = stage.join("state");
    for name in SAFE_STATE_FILES {
        let path = source.join(name);
        if !path.exists() {
            continue;
        }
        fs::create_dir_all(&destination)?;
        copy_file(&path, &destination.join(name))?;
    }
    if options.include_secrets {
        let passphrase = options
            .passphrase_file
            .as_deref()
            .context("encrypted state needs --passphrase-file")?;
        copy_sensitive_state(&source, &source, &destination, passphrase)?;
    }
    Ok(())
}

/// State files that are safe to snapshot without encryption. Everything else
/// under `state/` may contain endpoint credentials, private keys, or L2TP
/// secrets and is only included through `--include-secrets --encrypt`.
const SAFE_STATE_FILES: &[&str] = &[
    "desired-state.json",
    "session-state.json",
    "session-state.json.journal",
    "executor-status.json",
];

fn copy_sensitive_state(
    root: &Path,
    directory: &Path,
    destination: &Path,
    passphrase: &Path,
) -> Result<()> {
    for entry in
        fs::read_dir(directory).with_context(|| format!("reading {}", directory.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        if name == "metrics.db"
            || name == "metrics.db-wal"
            || name == "metrics.db-shm"
            || name == "replica.db"
            || name == "replica.db-wal"
            || name == "replica.db-shm"
            || name == "sheed-node.pid"
            || name.starts_with('.')
            || name.contains(".tmp.")
        {
            continue;
        }
        if directory == root && SAFE_STATE_FILES.contains(&name) {
            continue;
        }
        if entry.file_type()?.is_dir() {
            copy_sensitive_state(root, &path, destination, passphrase)?;
        } else {
            let relative = path
                .strip_prefix(root)
                .context("state path outside root")?
                .to_string_lossy()
                .replace('\\', "/");
            let target = suffixed(&destination.join(relative), ".gpg");
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            gpg_encrypt_file(&path, &target, passphrase)?;
        }
    }
    Ok(())
}

fn copy_databases(instance: &NodeInstance, stage: &Path) -> Result<()> {
    vacuum_into(&instance.metrics_path(), &stage.join("state/metrics.db"))?;
    vacuum_into(&instance.replica_db_path(), &stage.join("state/replica.db"))?;
    Ok(())
}

fn vacuum_into(source: &Path, destination: &Path) -> Result<()> {
    if !source.exists() {
        return Ok(());
    }
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    let connection =
        Connection::open(source).with_context(|| format!("opening {}", source.display()))?;
    connection.busy_timeout(std::time::Duration::from_secs(5))?;
    let destination_string = destination.to_string_lossy().into_owned();
    connection
        .execute("VACUUM INTO ?1", [destination_string])
        .with_context(|| format!("snapshotting {}", source.display()))?;
    Ok(())
}

fn spool_index(instance: &NodeInstance, stage: &Path) -> Result<Option<SpoolIndex>> {
    let root = instance.log_dir().join("spool");
    let meta_path = root.join("meta.json");
    let bytes = match fs::read(&meta_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", meta_path.display()));
        }
    };
    let meta: serde_json::Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing {}", meta_path.display()))?;
    let mut segments = Vec::new();
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("jsonl") {
                continue;
            }
            let (first_seq, last_seq) = segment_range(&path);
            segments.push(SpoolSegment {
                file: path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                size_bytes: entry.metadata().map(|metadata| metadata.len()).unwrap_or(0),
                sha256: sha256_file(&path)?,
                first_seq,
                last_seq,
            });
        }
    }
    segments.sort_by(|a, b| a.file.cmp(&b.file));
    let index = SpoolIndex {
        boot_id: meta
            .get("boot_id")
            .and_then(|value| value.as_str())
            .unwrap_or_default()
            .to_owned(),
        next_seq: meta
            .get("next_seq")
            .and_then(|value| value.as_u64())
            .unwrap_or(1),
        acked_seq: meta
            .get("acked_seq")
            .and_then(|value| value.as_u64())
            .unwrap_or(0),
        segments,
    };
    let destination = stage.join("logs/spool-index.json");
    fs::create_dir_all(destination.parent().unwrap_or(stage))?;
    write_file(
        &destination,
        &serde_json::to_vec_pretty(&index).context("encoding spool index")?,
    )?;
    Ok(Some(index))
}

fn segment_range(path: &Path) -> (Option<u64>, Option<u64>) {
    let mut first = None;
    let mut last = None;
    if let Ok(file) = File::open(path) {
        for line in std::io::BufRead::lines(std::io::BufReader::new(file)).map_while(Result::ok) {
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            let Some(seq) = value.get("seq").and_then(|value| value.as_u64()) else {
                continue;
            };
            first.get_or_insert(seq);
            last = Some(seq);
        }
    }
    (first, last)
}

fn copy_encrypted_tree(source: &Path, destination: &Path, passphrase: Option<&Path>) -> Result<()> {
    if !source.exists() {
        return Ok(());
    }
    let passphrase = passphrase.context("encrypted snapshot needs --passphrase-file")?;
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source).with_context(|| format!("reading {}", source.display()))? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            copy_encrypted_tree(
                &path,
                &destination.join(entry.file_name()),
                Some(passphrase),
            )?;
        } else {
            let target = suffixed(&destination.join(entry.file_name()), ".gpg");
            gpg_encrypt_file(&path, &target, passphrase)?;
        }
    }
    Ok(())
}

fn collect_files(root: &Path) -> Result<Vec<SnapshotFile>> {
    let mut out = Vec::new();
    collect_files_into(root, root, &mut out)?;
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn collect_files_into(root: &Path, directory: &Path, out: &mut Vec<SnapshotFile>) -> Result<()> {
    for entry in
        fs::read_dir(directory).with_context(|| format!("reading {}", directory.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.file_name().and_then(|value| value.to_str()) == Some("manifest.json") {
            continue;
        }
        if entry.file_type()?.is_dir() {
            collect_files_into(root, &path, out)?;
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .context("snapshot path outside root")?
            .to_string_lossy()
            .replace('\\', "/");
        out.push(SnapshotFile {
            path: relative,
            size_bytes: entry.metadata().map(|metadata| metadata.len()).unwrap_or(0),
            sha256: sha256_file(&path)?,
            encrypted: path.extension().and_then(|value| value.to_str()) == Some("gpg"),
        });
    }
    Ok(())
}

fn prune(root: &Path, retention_count: u64, max_bytes: u64, keep: &Path) -> Result<usize> {
    let mut snapshots = Vec::new();
    for entry in fs::read_dir(root).with_context(|| format!("reading {}", root.display()))? {
        let entry = entry?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        let Some(rest) = name.strip_prefix("node-") else {
            continue;
        };
        let Some(timestamp) = rest
            .split('-')
            .next()
            .and_then(|value| value.parse::<u64>().ok())
        else {
            continue;
        };
        if entry.file_type()?.is_dir() && path.join("manifest.json").exists() {
            snapshots.push((timestamp, path));
        }
    }
    snapshots.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut kept_bytes = 0u64;
    let mut removed = 0;
    for (index, (_, path)) in snapshots.into_iter().enumerate() {
        let size = tree_size(&path);
        let is_current = path == keep;
        let over_count = retention_count > 0 && index as u64 >= retention_count;
        let over_size = max_bytes > 0 && kept_bytes.saturating_add(size) > max_bytes;
        if !is_current && (over_count || over_size) {
            if fs::remove_dir_all(&path).is_ok() {
                removed += 1;
            }
        } else {
            kept_bytes = kept_bytes.saturating_add(size);
        }
    }
    Ok(removed)
}

fn tree_size(path: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| {
            let path = entry.path();
            if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                tree_size(&path)
            } else {
                entry.metadata().map(|metadata| metadata.len()).unwrap_or(0)
            }
        })
        .sum()
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

fn gpg_encrypt_file(source: &Path, destination: &Path, passphrase: &Path) -> Result<()> {
    let status = Command::new("gpg")
        .args([
            "--batch",
            "--quiet",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase-file",
        ])
        .arg(passphrase)
        .arg("--cipher-algo")
        .arg("AES256")
        .arg("--symmetric")
        .arg("--output")
        .arg(destination)
        .arg(source)
        .status()
        .context("running gpg")?;
    if !status.success() {
        bail!("gpg failed for {}", source.display());
    }
    Ok(())
}

fn gpg_encrypt_bytes(bytes: &[u8], destination: &Path, passphrase: &Path) -> Result<()> {
    let tmp = destination.with_extension("plain.tmp");
    write_file(&tmp, bytes)?;
    let result = gpg_encrypt_file(&tmp, destination, passphrase);
    let _ = fs::remove_file(&tmp);
    result
}

fn gpg_decrypt(source: &Path, destination: &Path, passphrase: &Path) -> Result<()> {
    let status = Command::new("gpg")
        .args([
            "--batch",
            "--quiet",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase-file",
        ])
        .arg(passphrase)
        .arg("--output")
        .arg(destination)
        .arg("--decrypt")
        .arg(source)
        .status()
        .context("running gpg")?;
    if !status.success() {
        bail!("gpg failed for {}", source.display());
    }
    Ok(())
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    restrict_file(path)?;
    file.write_all(bytes)
        .with_context(|| format!("writing {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing {}", path.display()))?;
    Ok(())
}

fn copy_file(source: &Path, destination: &Path) -> Result<()> {
    let mut input = File::open(source).with_context(|| format!("reading {}", source.display()))?;
    let mut output = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(destination)
        .with_context(|| format!("writing {}", destination.display()))?;
    restrict_file(destination)?;
    std::io::copy(&mut input, &mut output)
        .with_context(|| format!("copying {} to {}", source.display(), destination.display()))?;
    output
        .sync_all()
        .with_context(|| format!("syncing {}", destination.display()))?;
    Ok(())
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

fn sha256_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn sync_tree(path: &Path) -> Result<()> {
    for entry in fs::read_dir(path).with_context(|| format!("reading {}", path.display()))? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_tree(&entry.path())?;
        } else {
            File::open(entry.path())
                .with_context(|| format!("syncing {}", entry.path().display()))?
                .sync_all()?;
        }
    }
    sync_directory(path)
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        File::open(path)
            .with_context(|| format!("syncing {}", path.display()))?
            .sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn restrict_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn restrict_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instance(tag: &str) -> (tempfile::TempDir, NodeInstance) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        for path in [
            root.join("state"),
            root.join("logs/spool"),
            root.join("secrets"),
            root.join("certs"),
        ] {
            fs::create_dir_all(path).unwrap();
        }
        let mut config = crate::node::config::Config::default();
        config.node.id = Some(crate::id::Id::from(7u128));
        config.node.name = format!("node-{tag}");
        config.panel.reverse_token = "reverse-secret".into();
        let config_path = root.join("sheed-node.toml");
        fs::write(&config_path, config.to_toml().unwrap()).unwrap();
        let instance = NodeInstance {
            root,
            config_path,
            config,
        };
        (dir, instance)
    }

    fn seed_state(instance: &NodeInstance) {
        fs::write(
            instance.state_dir().join("desired-state.json"),
            br#"{"generation":1}"#,
        )
        .unwrap();
        fs::write(
            instance.state_dir().join("session-state.json"),
            br#"{"version":1}"#,
        )
        .unwrap();
        fs::write(instance.state_dir().join("sheed-node.pid"), b"123").unwrap();
        fs::write(
            instance.state_dir().join("wireguard.conf"),
            b"[Interface]\n",
        )
        .unwrap();
        let connection = Connection::open(instance.metrics_path()).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE samples (minute INTEGER, value INTEGER);
                 INSERT INTO samples VALUES (10, 42);",
            )
            .unwrap();
        fs::write(
            instance.log_dir().join("spool/meta.json"),
            br#"{"boot_id":"boot-1","next_seq":3,"acked_seq":1}"#,
        )
        .unwrap();
        let mut segment =
            File::create(instance.log_dir().join("spool/00000000000000000001.jsonl")).unwrap();
        writeln!(
            segment,
            r#"{{"seq":1,"level":"info","message":"one","context":null}}"#
        )
        .unwrap();
        writeln!(
            segment,
            r#"{{"seq":2,"level":"info","message":"two","context":null}}"#
        )
        .unwrap();
    }

    #[test]
    fn snapshot_manifest_and_restore_roundtrip() {
        let (_dir, instance) = instance("roundtrip");
        seed_state(&instance);
        fs::write(instance.secrets_dir().join("node.token"), b"top-secret").unwrap();
        fs::write(instance.certs_dir().join("node.key"), b"private-key").unwrap();
        let root = instance.root.join("snapshots");
        let report = create(
            &instance,
            &SnapshotOptions {
                output: Some(root),
                label: Some("drill".into()),
                ..SnapshotOptions::default()
            },
        )
        .unwrap();
        let manifest = verify(&report.path).unwrap();
        let paths = manifest
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect::<Vec<_>>();
        assert!(paths.contains(&"sheed-node.toml"));
        assert!(paths.contains(&"state/desired-state.json"));
        assert!(paths.contains(&"state/session-state.json"));
        assert!(paths.contains(&"state/metrics.db"));
        assert!(paths.contains(&"logs/spool-index.json"));
        assert!(!paths.iter().any(|path| path.starts_with("secrets/")));
        assert!(!paths.iter().any(|path| path.starts_with("certs/")));
        assert!(!paths.iter().any(|path| path.contains("sheed-node.pid")));
        assert!(!paths.contains(&"state/wireguard.conf"));

        let config = fs::read_to_string(report.path.join("sheed-node.toml")).unwrap();
        assert!(!config.contains("reverse-secret"));
        assert!(config.contains("node-roundtrip"));
        let metrics = Connection::open(report.path.join("state/metrics.db")).unwrap();
        let value: i64 = metrics
            .query_row("SELECT value FROM samples", [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, 42);

        let restored = instance.root.join("restored");
        let restored_report = restore(&report.path, &restored, None, false).unwrap();
        assert_eq!(restored_report.files, manifest.files.len());
        assert!(restored.join("state/desired-state.json").exists());
        assert!(restored.join("logs/spool-index.json").exists());
        assert!(!restored.join("state/sheed-node.pid").exists());
    }

    #[test]
    fn encrypted_secrets_and_certs_roundtrip() {
        if Command::new("gpg").arg("--version").output().is_err() {
            return;
        }
        let (_dir, instance) = instance("encrypted");
        seed_state(&instance);
        fs::write(instance.secrets_dir().join("node.token"), b"top-secret").unwrap();
        fs::create_dir_all(instance.certs_dir().join("issued")).unwrap();
        fs::write(instance.certs_dir().join("node.key"), b"private-key").unwrap();
        fs::write(instance.certs_dir().join("issued/ca.crt"), b"ca").unwrap();
        let passphrase = instance.root.join("passphrase");
        fs::write(&passphrase, b"test-passphrase").unwrap();

        let root = instance.root.join("snapshots");
        let report = create(
            &instance,
            &SnapshotOptions {
                output: Some(root),
                include_certs: true,
                include_secrets: true,
                encrypt: true,
                passphrase_file: Some(passphrase.clone()),
                ..SnapshotOptions::default()
            },
        )
        .unwrap();
        let manifest = verify(&report.path).unwrap();
        let paths = manifest
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect::<Vec<_>>();
        assert!(paths.contains(&"sheed-node.toml.gpg"));
        assert!(paths.contains(&"secrets/node.token.gpg"));
        assert!(paths.contains(&"certs/node.key.gpg"));
        assert!(paths.contains(&"certs/issued/ca.crt.gpg"));
        assert!(!paths.contains(&"secrets/node.token"));

        let restored = instance.root.join("restored-encrypted");
        let restored_report = restore(&report.path, &restored, Some(&passphrase), false).unwrap();
        assert!(restored_report.decrypted >= 5);
        assert!(restored.join("state/wireguard.conf").exists());
        assert_eq!(
            fs::read(restored.join("secrets/node.token")).unwrap(),
            b"top-secret"
        );
        assert_eq!(
            fs::read(restored.join("certs/node.key")).unwrap(),
            b"private-key"
        );
        let config = fs::read_to_string(restored.join("sheed-node.toml")).unwrap();
        assert!(config.contains("reverse-secret"));
    }

    #[test]
    fn verification_detects_tampering_and_retention_works() {
        let (_dir, instance) = instance("tamper");
        seed_state(&instance);
        let report = create(
            &instance,
            &SnapshotOptions {
                output: Some(instance.root.join("snapshots")),
                ..SnapshotOptions::default()
            },
        )
        .unwrap();
        fs::write(report.path.join("state/desired-state.json"), b"{}").unwrap();
        assert!(verify(&report.path).is_err());

        let root = instance.root.join("retention");
        fs::create_dir_all(&root).unwrap();
        for timestamp in [100, 200, 300, 400] {
            let path = root.join(format!("node-{timestamp}"));
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("manifest.json"), b"{}").unwrap();
            fs::write(path.join("data"), vec![b'x'; 100]).unwrap();
        }
        let keep = root.join("node-400");
        let removed = prune(&root, 2, 0, &keep).unwrap();
        assert_eq!(removed, 2);
        assert!(root.join("node-300").exists());
        assert!(keep.exists());
        assert!(!root.join("node-100").exists());
        assert!(!root.join("node-200").exists());
    }
}
