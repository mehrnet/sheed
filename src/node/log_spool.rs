//! Durable, bounded node diagnostic spool.
//!
//! Logs are appended to segment files and only removed after the panel
//! acknowledges their sequence. The panel can apply backpressure; the data
//! plane is never blocked by a full log queue.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::control::{LogSink, NodeIngestBatch, NodeLogAck, NodeLogEntry};
use serde::{Deserialize, Serialize};

const DEFAULT_MAX_SPOOL_BYTES: u64 = 50 * 1024 * 1024;
const DEFAULT_SEGMENT_BYTES: u64 = 1024 * 1024;
const DEFAULT_MAX_LOCAL_LOG_BYTES: u64 = 10 * 1024 * 1024;
const HOT_ENTRIES: usize = 128;

#[derive(Clone)]
pub(crate) struct LogSpool {
    inner: Arc<Mutex<SpoolInner>>,
}

struct SpoolInner {
    root: PathBuf,
    local_log: PathBuf,
    node_id: crate::id::Id,
    boot_id: String,
    next_seq: u64,
    acked_seq: u64,
    segments: Vec<Segment>,
    active: Option<ActiveSegment>,
    hot: VecDeque<StoredRecord>,
    spool_bytes: u64,
    local_log_bytes: u64,
    in_flight: Option<u64>,
    retry_at_ms: u64,
    max_spool_bytes: u64,
    max_segment_bytes: u64,
    max_local_log_bytes: u64,
    warned_full: bool,
}

struct Segment {
    start_seq: u64,
    last_seq: u64,
    path: PathBuf,
}

struct ActiveSegment {
    start_seq: u64,
    path: PathBuf,
    file: File,
    bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRecord {
    seq: u64,
    level: String,
    message: String,
    context: Option<String>,
}

impl StoredRecord {
    fn entry(self) -> NodeLogEntry {
        NodeLogEntry {
            level: self.level,
            message: self.message,
            context: self.context,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct SpoolMeta {
    boot_id: String,
    next_seq: u64,
    acked_seq: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct SegmentChecksum {
    version: u32,
    file: String,
    bytes: u64,
    sha256: String,
    first_seq: u64,
    last_seq: u64,
}

impl LogSpool {
    pub(crate) fn new(log_path: PathBuf, node_id: crate::id::Id) -> Self {
        let root = log_path
            .parent()
            .map(|parent| parent.join("spool"))
            .unwrap_or_else(|| PathBuf::from("spool"));
        let mut inner = SpoolInner {
            root,
            local_log: log_path,
            node_id,
            boot_id: crate::id::new().to_string(),
            next_seq: 1,
            acked_seq: 0,
            segments: Vec::new(),
            active: None,
            hot: VecDeque::new(),
            spool_bytes: 0,
            local_log_bytes: 0,
            in_flight: None,
            retry_at_ms: 0,
            max_spool_bytes: env_bytes("SHEED_NODE_INGEST_MAX_BYTES", DEFAULT_MAX_SPOOL_BYTES),
            max_segment_bytes: env_bytes("SHEED_NODE_INGEST_SEGMENT_BYTES", DEFAULT_SEGMENT_BYTES),
            max_local_log_bytes: env_bytes("SHEED_NODE_LOG_MAX_BYTES", DEFAULT_MAX_LOCAL_LOG_BYTES),
            warned_full: false,
        };
        inner.load();
        Self {
            inner: Arc::new(Mutex::new(inner)),
        }
    }

    pub(crate) fn log(
        &mut self,
        level: &str,
        message: impl Into<String>,
        context: serde_json::Value,
    ) {
        self.record(NodeLogEntry {
            level: level.to_owned(),
            message: message.into(),
            context: Some(context.to_string()),
        });
    }
}

impl LogSink for LogSpool {
    fn drain(&mut self) -> Vec<NodeLogEntry> {
        let mut inner = self.inner.lock().expect("node log spool poisoned");
        let records = inner.unacked_records(usize::MAX);
        let last = records.last().map(|record| record.seq);
        let entries = records.into_iter().map(StoredRecord::entry).collect();
        if let Some(last) = last {
            inner.acked_seq = inner.acked_seq.max(last);
            inner.hot.clear();
            inner.reclaim();
            inner.persist_meta();
        }
        entries
    }

    fn begin_session(&mut self) {
        let mut inner = self.inner.lock().expect("node log spool poisoned");
        inner.in_flight = None;
        inner.retry_at_ms = 0;
    }

    fn record(&mut self, entry: NodeLogEntry) {
        let mut inner = self.inner.lock().expect("node log spool poisoned");
        inner.record(entry);
    }

    fn next_ingest_batch(&mut self, max_entries: usize) -> Option<NodeIngestBatch> {
        let mut inner = self.inner.lock().expect("node log spool poisoned");
        inner.next_batch(max_entries)
    }

    fn log_ack(&mut self, ack: &NodeLogAck) {
        let mut inner = self.inner.lock().expect("node log spool poisoned");
        inner.apply_ack(ack);
    }
}

impl SpoolInner {
    fn load(&mut self) {
        let _ = fs::create_dir_all(&self.root);
        let meta_path = self.root.join("meta.json");
        if let Ok(bytes) = fs::read(&meta_path)
            && let Ok(meta) = serde_json::from_slice::<SpoolMeta>(&bytes)
        {
            self.boot_id = meta.boot_id;
            self.next_seq = meta.next_seq.max(1);
            self.acked_seq = meta.acked_seq;
        }

        let mut segments = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|value| value.to_str()) != Some("jsonl") {
                    continue;
                }
                let Some(name) = path.file_stem().and_then(|value| value.to_str()) else {
                    continue;
                };
                let Ok(start_seq) = name.parse::<u64>() else {
                    continue;
                };
                let mut last_seq = start_seq.saturating_sub(1);
                if let Ok(file) = File::open(&path) {
                    for line in BufReader::new(file).lines().map_while(Result::ok) {
                        if let Ok(record) = serde_json::from_str::<StoredRecord>(&line) {
                            last_seq = last_seq.max(record.seq);
                            self.next_seq = self.next_seq.max(record.seq.saturating_add(1));
                        }
                    }
                }
                match verify_segment(&path, start_seq, last_seq) {
                    Ok(true) => {}
                    Ok(false) => {
                        eprintln!("skipping log segment {}: checksum mismatch", path.display());
                        continue;
                    }
                    Err(error) => {
                        eprintln!("skipping log segment {}: {error:#}", path.display());
                        continue;
                    }
                }
                segments.push(Segment {
                    start_seq,
                    last_seq,
                    path,
                });
            }
        }
        segments.sort_by_key(|segment| segment.start_seq);
        self.spool_bytes = segments
            .iter()
            .map(|segment| {
                fs::metadata(&segment.path)
                    .map(|meta| meta.len())
                    .unwrap_or(0)
            })
            .sum();
        self.segments = segments;
        self.reclaim();
        self.local_log_bytes = fs::metadata(&self.local_log)
            .map(|meta| meta.len())
            .unwrap_or(0);
        self.persist_meta();
    }

    fn record(&mut self, entry: NodeLogEntry) {
        self.write_local(&entry);
        let seq = self.next_seq;
        let record = StoredRecord {
            seq,
            level: entry.level,
            message: entry.message,
            context: entry.context,
        };
        let Ok(line) = serde_json::to_string(&record) else {
            return;
        };
        let line = format!("{line}\n");

        if self.spool_bytes.saturating_add(line.len() as u64) > self.max_spool_bytes {
            if self.hot.len() >= HOT_ENTRIES {
                if !self.warned_full {
                    eprintln!("node ingest spool is full; dropping new diagnostics");
                    self.warned_full = true;
                }
                return;
            }
            self.hot.push_back(record);
            self.next_seq = self.next_seq.saturating_add(1);
            return;
        }

        if self.active.is_none()
            || self.active.as_ref().is_some_and(|active| {
                active.bytes.saturating_add(line.len() as u64) > self.max_segment_bytes
            })
        {
            self.rotate_active();
        }
        let Some(active) = self.active.as_mut() else {
            if self.hot.len() < HOT_ENTRIES {
                self.hot.push_back(record);
                self.next_seq = self.next_seq.saturating_add(1);
            }
            return;
        };
        if active.file.write_all(line.as_bytes()).is_err() {
            if self.hot.len() < HOT_ENTRIES {
                self.hot.push_back(record);
                self.next_seq = self.next_seq.saturating_add(1);
            }
            return;
        }
        active.bytes = active.bytes.saturating_add(line.len() as u64);
        self.spool_bytes = self.spool_bytes.saturating_add(line.len() as u64);
        self.next_seq = self.next_seq.saturating_add(1);
        if let Some(segment) = self
            .segments
            .iter_mut()
            .find(|segment| segment.start_seq == active.start_seq)
        {
            segment.last_seq = seq;
        }
        if seq.is_multiple_of(64) {
            self.persist_meta();
        }
    }

    fn next_batch(&mut self, max_entries: usize) -> Option<NodeIngestBatch> {
        if self.in_flight.is_some() || (self.retry_at_ms > 0 && unix_time_ms() < self.retry_at_ms) {
            return None;
        }
        let max_entries = max_entries.max(1);
        let records = self.unacked_records(max_entries);
        if records.is_empty() {
            self.reclaim();
            return None;
        }
        let first_seq = records.first().map(|record| record.seq)?;
        let last_seq = records.last().map(|record| record.seq)?;
        self.in_flight = Some(last_seq);
        Some(NodeIngestBatch {
            node_id: self.node_id,
            boot_id: self.boot_id.clone(),
            first_seq,
            last_seq,
            entries: records.into_iter().map(StoredRecord::entry).collect(),
        })
    }

    fn apply_ack(&mut self, ack: &NodeLogAck) {
        if ack.boot_id != self.boot_id {
            return;
        }
        if !ack.accepted {
            self.in_flight = None;
            self.retry_at_ms = unix_time_ms().saturating_add(u64::from(ack.retry_after_ms));
            return;
        }
        self.acked_seq = self.acked_seq.max(ack.through_seq);
        if self.in_flight.is_some_and(|seq| seq <= ack.through_seq) {
            self.in_flight = None;
        }
        while self
            .hot
            .front()
            .is_some_and(|record| record.seq <= self.acked_seq)
        {
            self.hot.pop_front();
        }
        self.reclaim();
        self.persist_meta();
    }

    fn unacked_records(&mut self, max_entries: usize) -> Vec<StoredRecord> {
        let mut out = Vec::new();
        for segment in &self.segments {
            if segment.last_seq <= self.acked_seq {
                continue;
            }
            let Ok(file) = File::open(&segment.path) else {
                continue;
            };
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                let Ok(record) = serde_json::from_str::<StoredRecord>(&line) else {
                    continue;
                };
                if record.seq <= self.acked_seq {
                    continue;
                }
                out.push(record);
                if out.len() >= max_entries {
                    return out;
                }
            }
        }
        if out.len() < max_entries {
            out.extend(
                self.hot
                    .iter()
                    .filter(|record| record.seq > self.acked_seq)
                    .take(max_entries - out.len())
                    .cloned(),
            );
        }
        out
    }

    fn rotate_active(&mut self) {
        if let Some(active) = self.active.take() {
            let _ = active.file.sync_data();
            let last_seq = self
                .segments
                .iter()
                .find(|segment| segment.start_seq == active.start_seq)
                .map(|segment| segment.last_seq)
                .unwrap_or_else(|| active.start_seq.saturating_sub(1));
            let _ = write_checksum(&active.path, active.start_seq, last_seq, active.bytes);
        }
        let start_seq = self.next_seq;
        let path = self.root.join(format!("{start_seq:020}.jsonl"));
        let Ok(file) = OpenOptions::new().create(true).append(true).open(&path) else {
            return;
        };
        self.segments.push(Segment {
            start_seq,
            last_seq: start_seq.saturating_sub(1),
            path: path.clone(),
        });
        self.active = Some(ActiveSegment {
            start_seq,
            path,
            file,
            bytes: 0,
        });
        self.persist_meta();
    }

    fn reclaim(&mut self) {
        self.segments.retain(|segment| {
            if segment.last_seq <= self.acked_seq {
                if self
                    .active
                    .as_ref()
                    .is_some_and(|active| active.start_seq == segment.start_seq)
                {
                    self.active = None;
                }
                let _ = fs::remove_file(&segment.path);
                let _ = fs::remove_file(checksum_path(&segment.path));
                false
            } else {
                true
            }
        });
        self.spool_bytes = self
            .segments
            .iter()
            .map(|segment| {
                fs::metadata(&segment.path)
                    .map(|meta| meta.len())
                    .unwrap_or(0)
            })
            .sum();
    }

    fn persist_meta(&self) {
        let meta = SpoolMeta {
            boot_id: self.boot_id.clone(),
            next_seq: self.next_seq,
            acked_seq: self.acked_seq,
        };
        let Ok(bytes) = serde_json::to_vec(&meta) else {
            return;
        };
        let path = self.root.join("meta.json");
        let tmp = self
            .root
            .join(format!("meta.json.tmp.{}", std::process::id()));
        let result = (|| -> std::io::Result<()> {
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&tmp, &path)?;
            if let Some(parent) = path.parent() {
                let _ = File::open(parent).and_then(|dir| dir.sync_all());
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }

    fn write_local(&mut self, entry: &NodeLogEntry) {
        let context = entry
            .context
            .as_ref()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
        let record = serde_json::json!({
            "at": unix_time_ms(),
            "level": &entry.level,
            "message": &entry.message,
            "context": context,
        });
        let line = format!("{record}\n");
        if self.local_log_bytes.saturating_add(line.len() as u64) > self.max_local_log_bytes {
            self.rotate_local();
        }
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.local_log)
            && file.write_all(line.as_bytes()).is_ok()
        {
            self.local_log_bytes = self.local_log_bytes.saturating_add(line.len() as u64);
        }
    }

    fn rotate_local(&mut self) {
        let _ = fs::remove_file(suffixed(&self.local_log, ".3"));
        let _ = fs::rename(
            suffixed(&self.local_log, ".2"),
            suffixed(&self.local_log, ".3"),
        );
        let _ = fs::rename(
            suffixed(&self.local_log, ".1"),
            suffixed(&self.local_log, ".2"),
        );
        let _ = fs::rename(&self.local_log, suffixed(&self.local_log, ".1"));
        self.local_log_bytes = 0;
    }
}

fn checksum_path(path: &Path) -> PathBuf {
    suffixed(path, ".sha256.json")
}

/// Verify a completed segment, or write its checksum when upgrading an older
/// spool that predates checksums. Returns `false` for a detected mismatch.
fn verify_segment(path: &Path, first_seq: u64, last_seq: u64) -> Result<bool, anyhow::Error> {
    let bytes = fs::metadata(path)?.len();
    let checksum_path = checksum_path(path);
    if checksum_path.exists() {
        let checksum: SegmentChecksum = serde_json::from_slice(&fs::read(&checksum_path)?)?;
        let digest = sha256_file(path)?;
        return Ok(checksum.version == 1
            && checksum.bytes == bytes
            && checksum.first_seq == first_seq
            && checksum.last_seq == last_seq
            && checksum.sha256 == digest);
    }
    write_checksum(path, first_seq, last_seq, bytes)?;
    Ok(true)
}

fn write_checksum(path: &Path, first_seq: u64, last_seq: u64, bytes: u64) -> std::io::Result<()> {
    let file = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let checksum = SegmentChecksum {
        version: 1,
        file,
        bytes,
        sha256: sha256_file_fs(path)?,
        first_seq,
        last_seq,
    };
    let bytes = serde_json::to_vec_pretty(&checksum)?;
    let target = checksum_path(path);
    let tmp = suffixed(&target, &format!(".tmp.{}", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        let mut output = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)?;
        output.write_all(&bytes)?;
        output.sync_all()?;
        fs::rename(&tmp, &target)?;
        if let Some(parent) = target.parent() {
            let _ = File::open(parent).and_then(|dir| dir.sync_all());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn sha256_file_fs(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = std::io::Read::read(&mut file, &mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn sha256_file(path: &Path) -> Result<String, anyhow::Error> {
    Ok(sha256_file_fs(path)?)
}

fn env_bytes(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default)
}

fn unix_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_spool() -> (LogSpool, PathBuf) {
        let root = std::env::temp_dir().join(format!("sheed-spool-{}", crate::id::new()));
        std::fs::create_dir_all(&root).unwrap();
        let spool = LogSpool::new(root.join("node.jsonl"), crate::id::new());
        (spool, root)
    }

    fn entry(message: &str) -> NodeLogEntry {
        NodeLogEntry {
            level: "info".into(),
            message: message.into(),
            context: None,
        }
    }

    #[test]
    fn ack_before_advancing_and_restart_resumes_unacked() {
        let (mut spool, root) = temp_spool();
        spool.record(entry("one"));
        spool.record(entry("two"));
        spool.record(entry("three"));
        let first = spool.next_ingest_batch(2).unwrap();
        assert_eq!(first.first_seq, 1);
        assert_eq!(first.last_seq, 2);
        assert_eq!(first.entries.len(), 2);
        assert!(spool.next_ingest_batch(2).is_none());
        let boot_id = first.boot_id.clone();
        spool.log_ack(&NodeLogAck {
            node_id: first.node_id,
            boot_id: boot_id.clone(),
            through_seq: 2,
            accepted: true,
            retry_after_ms: 0,
        });
        let third = spool.next_ingest_batch(2).unwrap();
        assert_eq!(third.first_seq, 3);
        assert_eq!(third.last_seq, 3);
        drop(spool);

        let mut restarted = LogSpool::new(root.join("node.jsonl"), third.node_id);
        let resumed = restarted.next_ingest_batch(2).unwrap();
        assert_eq!(resumed.boot_id, boot_id);
        assert_eq!(resumed.first_seq, 3);
        assert_eq!(resumed.last_seq, 3);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backpressure_keeps_the_same_batch() {
        let (mut spool, root) = temp_spool();
        spool.record(entry("one"));
        let first = spool.next_ingest_batch(8).unwrap();
        spool.log_ack(&NodeLogAck {
            node_id: first.node_id,
            boot_id: first.boot_id.clone(),
            through_seq: first.first_seq.saturating_sub(1),
            accepted: false,
            retry_after_ms: 0,
        });
        let retry = spool.next_ingest_batch(8).unwrap();
        assert_eq!(retry.first_seq, first.first_seq);
        assert_eq!(retry.last_seq, first.last_seq);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_drain_truncates_only_after_returning_entries() {
        let (mut spool, root) = temp_spool();
        spool.record(entry("one"));
        spool.record(entry("two"));
        assert_eq!(spool.drain().len(), 2);
        assert!(spool.drain().is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rotated_segments_get_checksums_and_acked_watermark() {
        let (mut spool, root) = temp_spool();
        spool.record(entry("one"));
        {
            let mut inner = spool.inner.lock().unwrap();
            inner.rotate_active();
        }
        let segment = root.join("spool/00000000000000000001.jsonl");
        assert!(segment.exists());
        let checksum = checksum_path(&segment);
        assert!(checksum.exists());
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(&checksum).unwrap()).unwrap();
        assert_eq!(value["version"].as_u64(), Some(1));
        assert_eq!(value["sha256"].as_str().unwrap().len(), 64);

        spool.record(entry("two"));
        let batch = spool.next_ingest_batch(8).unwrap();
        spool.log_ack(&NodeLogAck {
            node_id: batch.node_id,
            boot_id: batch.boot_id.clone(),
            through_seq: batch.first_seq,
            accepted: true,
            retry_after_ms: 0,
        });
        let meta: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("spool/meta.json")).unwrap()).unwrap();
        assert_eq!(meta["acked_seq"].as_u64(), Some(batch.first_seq));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn corrupt_segments_are_skipped_on_load() {
        let (mut spool, root) = temp_spool();
        spool.record(entry("one"));
        {
            let mut inner = spool.inner.lock().unwrap();
            inner.rotate_active();
        }
        let segment = root.join("spool/00000000000000000001.jsonl");
        fs::write(&segment, b"{not-json}\n").unwrap();
        let checksum = checksum_path(&segment);
        assert!(checksum.exists());
        let mut restarted =
            LogSpool::new(root.join("node.jsonl"), spool.inner.lock().unwrap().node_id);
        assert!(restarted.next_ingest_batch(8).is_none());
        std::fs::remove_dir_all(root).unwrap();
    }
}
