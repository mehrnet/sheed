//! Durable, incremental node session state.
//!
//! The full state is compacted to `session-state.json`; steady-state changes
//! are appended to `session-state.journal`, one record per changed
//! subscription. Loading applies only records newer than the snapshot
//! generation. Compaction is atomic and leaves stale journal records harmless.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::control::{NodeSessionState, PersistedSubscription, SessionStateSink};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

const MIN_WRITE_INTERVAL: Duration = Duration::from_secs(5);
const JOURNAL_MAX_BYTES: u64 = 2 * 1024 * 1024;
const JOURNAL_MAX_RECORDS: u64 = 8192;

pub(crate) struct SessionStore {
    path: PathBuf,
    journal_path: PathBuf,
    last: Option<NodeSessionState>,
    generation: u64,
    last_write: Instant,
    journal_bytes: u64,
    journal_records: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct SnapshotFile {
    #[serde(default)]
    generation: u64,
    #[serde(flatten)]
    state: NodeSessionState,
}

#[derive(Debug, Serialize, Deserialize)]
struct JournalRecord {
    generation: u64,
    subscription_id: u64,
    state: Option<PersistedSubscription>,
}

impl SessionStore {
    pub(crate) fn open(path: PathBuf) -> Self {
        let journal_path = journal_path(&path);
        let mut generation = 0;
        let last = match read_snapshot(&path) {
            Ok(Some((snapshot_generation, state))) => {
                generation = snapshot_generation;
                Some(state)
            }
            Ok(None) => None,
            Err(error) => {
                eprintln!(
                    "ignoring invalid node session state {}: {error:#}",
                    path.display()
                );
                None
            }
        };
        let (last, journal_bytes, journal_records) =
            match read_journal(&journal_path, last, &mut generation) {
                Ok((state, bytes, records)) => (state, bytes, records),
                Err(error) => {
                    eprintln!(
                        "ignoring node session journal {}: {error:#}",
                        journal_path.display()
                    );
                    (None, 0, 0)
                }
            };
        Self {
            path,
            journal_path,
            last,
            generation,
            last_write: Instant::now(),
            journal_bytes,
            journal_records,
        }
    }

    pub(crate) fn loaded(&self) -> Option<&NodeSessionState> {
        self.last.as_ref()
    }

    /// Append changed subscriptions. Usage-only changes are coalesced to one
    /// write every few seconds; enablement, lease, and membership changes are
    /// appended immediately.
    pub(crate) fn save(&mut self, state: &NodeSessionState) {
        let Some(previous) = &self.last else {
            self.compact(state);
            return;
        };
        if previous.version != state.version || previous.node_id != state.node_id {
            self.compact(state);
            return;
        }
        let changes = diff(previous, state);
        if changes.is_empty() {
            return;
        }
        let important = changes.iter().any(|change| {
            change
                .state
                .as_ref()
                .is_none_or(|new| important(previous, new))
        });
        if !important && self.last_write.elapsed() < MIN_WRITE_INTERVAL {
            return;
        }
        self.append_state(state);
    }

    /// Force changed subscriptions to the journal before an outgoing report.
    ///
    /// This is deliberately an append, not a full rewrite: high-density nodes
    /// must not reserialize every subscription on each report interval.
    pub(crate) fn save_now(&mut self, state: &NodeSessionState) {
        if self.last.is_none() {
            self.compact(state);
            return;
        }
        self.append_state(state);
    }

    fn append_state(&mut self, state: &NodeSessionState) {
        let Some(previous) = &self.last else {
            self.compact(state);
            return;
        };
        let mut changes = diff(previous, state);
        if changes.is_empty() {
            return;
        }
        self.generation = self.generation.saturating_add(1);
        for change in &mut changes {
            change.generation = self.generation;
        }
        if self.append(&changes).is_err() {
            self.compact(state);
        } else {
            self.last = Some(state.clone());
        }
        if self.journal_bytes >= JOURNAL_MAX_BYTES || self.journal_records >= JOURNAL_MAX_RECORDS {
            let state = self.last.clone().unwrap_or_else(|| state.clone());
            self.compact(&state);
        }
    }

    fn append(&mut self, changes: &[JournalRecord]) -> Result<()> {
        let mut buffer = Vec::new();
        for change in changes {
            serde_json::to_writer(&mut buffer, change)?;
            buffer.push(b'\n');
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&self.journal_path)
            .with_context(|| format!("opening {}", self.journal_path.display()))?;
        file.write_all(&buffer)
            .with_context(|| format!("appending {}", self.journal_path.display()))?;
        file.sync_data()
            .with_context(|| format!("syncing {}", self.journal_path.display()))?;
        self.journal_bytes = self.journal_bytes.saturating_add(buffer.len() as u64);
        self.journal_records = self.journal_records.saturating_add(changes.len() as u64);
        self.last_write = Instant::now();
        Ok(())
    }

    fn compact(&mut self, state: &NodeSessionState) {
        if self.generation == 0 {
            self.generation = 1;
        }
        let snapshot = SnapshotFile {
            generation: self.generation,
            state: state.clone(),
        };
        let result = serde_json::to_vec_pretty(&snapshot)
            .context("encoding session state")
            .and_then(|bytes| crate::node::data_plane::write_atomic(&self.path, &bytes, true));
        match result {
            Ok(()) => {
                let _ = fs::remove_file(&self.journal_path);
                self.last = Some(state.clone());
                self.last_write = Instant::now();
                self.journal_bytes = 0;
                self.journal_records = 0;
            }
            Err(error) => eprintln!(
                "writing node session state {}: {error:#}",
                self.path.display()
            ),
        }
    }
}

impl SessionStateSink for SessionStore {
    fn save(&mut self, state: &NodeSessionState) {
        SessionStore::save(self, state);
    }

    fn save_now(&mut self, state: &NodeSessionState) {
        SessionStore::save_now(self, state);
    }
}

fn journal_path(path: &Path) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(".journal");
    PathBuf::from(value)
}

fn read_snapshot(path: &Path) -> Result<Option<(u64, NodeSessionState)>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let snapshot: SnapshotFile =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
    Ok(Some((snapshot.generation, snapshot.state)))
}

fn read_journal(
    path: &Path,
    mut state: Option<NodeSessionState>,
    generation: &mut u64,
) -> Result<(Option<NodeSessionState>, u64, u64)> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((state, 0, 0));
        }
        Err(error) => return Err(error.into()),
    };
    let mut records = 0;
    let mut valid_bytes = 0usize;
    for raw in bytes.split_inclusive(|byte| *byte == b'\n') {
        let Some(line) = raw.strip_suffix(b"\n") else {
            // A torn final append must not invalidate the compacted state.
            break;
        };
        if line.is_empty() {
            valid_bytes += raw.len();
            continue;
        }
        let Ok(record) = serde_json::from_slice::<JournalRecord>(line) else {
            break;
        };
        if record.generation <= *generation {
            valid_bytes += raw.len();
            continue;
        }
        let Some(current) = state.as_mut() else {
            break;
        };
        if let Some(existing) = current
            .subscriptions
            .iter_mut()
            .find(|subscription| subscription.subscription_id == record.subscription_id)
        {
            if let Some(replacement) = record.state {
                *existing = replacement;
            } else {
                current
                    .subscriptions
                    .retain(|subscription| subscription.subscription_id != record.subscription_id);
            }
        } else if let Some(new) = record.state {
            current.subscriptions.push(new);
            current
                .subscriptions
                .sort_by_key(|subscription| subscription.subscription_id);
        }
        *generation = record.generation;
        records += 1;
        valid_bytes += raw.len();
    }
    if valid_bytes < bytes.len() {
        // Drop any torn trailing record before future appends so it cannot
        // swallow records written after the next restart.
        let repair = OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|file| {
                file.set_len(valid_bytes as u64)?;
                file.sync_data()
            });
        if let Err(error) = repair {
            eprintln!("repairing node session journal {}: {error}", path.display());
        }
    }
    Ok((state, valid_bytes as u64, records))
}

fn diff(previous: &NodeSessionState, next: &NodeSessionState) -> Vec<JournalRecord> {
    let previous: BTreeMap<u64, &PersistedSubscription> = previous
        .subscriptions
        .iter()
        .map(|subscription| (subscription.subscription_id, subscription))
        .collect();
    let next_ids: BTreeMap<u64, ()> = next
        .subscriptions
        .iter()
        .map(|subscription| (subscription.subscription_id, ()))
        .collect();
    let mut changes = Vec::new();
    for subscription in &next.subscriptions {
        if previous.get(&subscription.subscription_id).copied() != Some(subscription) {
            changes.push(JournalRecord {
                generation: 0,
                subscription_id: subscription.subscription_id,
                state: Some(subscription.clone()),
            });
        }
    }
    for subscription in previous.values() {
        if !next_ids.contains_key(&subscription.subscription_id) {
            changes.push(JournalRecord {
                generation: 0,
                subscription_id: subscription.subscription_id,
                state: None,
            });
        }
    }
    changes
}

fn important(previous: &NodeSessionState, next: &PersistedSubscription) -> bool {
    let Some(old) = previous
        .subscriptions
        .iter()
        .find(|subscription| subscription.subscription_id == next.subscription_id)
    else {
        return true;
    };
    old.enabled != next.enabled
        || old.lease.as_ref().map(|lease| lease.active_until)
            != next.lease.as_ref().map(|lease| lease.active_until)
}

#[cfg(test)]
mod tests;
