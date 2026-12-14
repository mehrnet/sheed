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
    for line in bytes.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let Ok(record) = serde_json::from_slice::<JournalRecord>(line) else {
            // A torn final append must not invalidate the compacted state.
            break;
        };
        if record.generation <= *generation {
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
    }
    Ok((state, bytes.len() as u64, records))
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
mod tests {
    use super::*;
    use crate::control::PersistedLease;

    fn state(version: u64, last_sample: u64) -> NodeSessionState {
        NodeSessionState {
            version: 1,
            node_id: crate::id::Id::from(1u128),
            saved_at: 1,
            subscriptions: vec![PersistedSubscription {
                subscription_id: 42,
                remaining_bytes: 1000,
                snapshot_version: version,
                acked_report_seq: 0,
                unreported_bytes: 0,
                reserved_bytes: 0,
                enabled: true,
                request_id: None,
                last_sample,
                lease: None,
            }],
        }
    }

    #[test]
    fn journal_recovers_usage_changes_after_compaction() {
        let dir = std::env::temp_dir().join(format!("sheed-session-{}", crate::id::new()));
        let path = dir.join("session.json");
        let mut store = SessionStore::open(path.clone());
        store.save(&state(1, 0));
        assert!(path.exists());

        let mut usage = state(1, 50);
        store.last_write = Instant::now() - Duration::from_secs(10);
        store.save(&usage);
        assert!(journal_path(&path).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(journal_path(&path))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        let loaded = SessionStore::open(path.clone());
        assert_eq!(loaded.loaded().unwrap().subscriptions[0].last_sample, 50);

        // A second identical save is a no-op.
        let mut store = loaded;
        store.save(&usage);
        let loaded = SessionStore::open(path.clone());
        assert_eq!(loaded.loaded().unwrap().subscriptions[0].last_sample, 50);

        // Structural changes append immediately.
        usage.subscriptions[0].lease = Some(PersistedLease {
            version: 2,
            active_until: 100,
        });
        store.save(&usage);
        let loaded = SessionStore::open(path.clone());
        assert_eq!(
            loaded.loaded().unwrap().subscriptions[0]
                .lease
                .as_ref()
                .map(|lease| lease.active_until),
            Some(100)
        );

        // A removal is journaled as a tombstone.
        usage.subscriptions.clear();
        store.save(&usage);
        let loaded = SessionStore::open(path.clone());
        assert!(loaded.loaded().unwrap().subscriptions.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn old_snapshot_without_generation_still_loads() {
        let dir = std::env::temp_dir().join(format!("sheed-session-{}", crate::id::new()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session.json");
        std::fs::write(&path, serde_json::to_vec(&state(1, 7)).unwrap()).unwrap();
        let store = SessionStore::open(path);
        assert_eq!(store.loaded().unwrap().subscriptions[0].last_sample, 7);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn compaction_clears_the_journal() {
        let dir = std::env::temp_dir().join(format!("sheed-session-{}", crate::id::new()));
        let path = dir.join("session.json");
        let mut store = SessionStore::open(path.clone());
        store.save(&state(1, 0));
        let mut usage = state(1, 10);
        store.last_write = Instant::now() - Duration::from_secs(10);
        store.save(&usage);
        assert!(journal_path(&path).exists());
        usage.saved_at = 2;
        store.compact(&usage);
        assert!(!journal_path(&path).exists());
        let loaded = SessionStore::open(path);
        assert_eq!(loaded.loaded().unwrap().subscriptions[0].last_sample, 10);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
