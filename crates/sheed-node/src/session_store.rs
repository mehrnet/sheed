//! Atomic on-disk snapshots of the node's soft quota state.
//!
//! This is intentionally separate from the rendered data-plane state: it
//! captures what the node must keep enforcing while the panel is unreachable.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context;
use sheed_control::{NodeSessionState, SessionStateSink};

const MIN_WRITE_INTERVAL: Duration = Duration::from_secs(5);

pub(crate) struct SessionStore {
    path: PathBuf,
    last: Option<NodeSessionState>,
    last_write: Instant,
}

impl SessionStore {
    pub(crate) fn open(path: PathBuf) -> Self {
        let last = read_state(&path);
        Self {
            path,
            last,
            last_write: Instant::now(),
        }
    }

    pub(crate) fn loaded(&self) -> Option<&NodeSessionState> {
        self.last.as_ref()
    }

    /// Persist a changed state at most once per `MIN_WRITE_INTERVAL`, except
    /// for structural changes (snapshot version, enablement, lease, or the
    /// subscription set), which are written immediately.
    pub(crate) fn save(&mut self, state: &NodeSessionState) {
        let Some(previous) = &self.last else {
            self.write(state);
            return;
        };
        if previous == state {
            return;
        }
        if structural_change(previous, state) || self.last_write.elapsed() >= MIN_WRITE_INTERVAL {
            self.write(state);
        }
    }

    /// Persist unconditionally, e.g. on graceful shutdown.
    pub(crate) fn save_now(&mut self, state: &NodeSessionState) {
        if self.last.as_ref() != Some(state) {
            self.write(state);
        }
    }

    fn write(&mut self, state: &NodeSessionState) {
        let result = serde_json::to_vec_pretty(state)
            .context("encoding session state")
            .and_then(|bytes| crate::data_plane::write_atomic(&self.path, &bytes, true));
        match result {
            Ok(()) => {
                self.last = Some(state.clone());
                self.last_write = Instant::now();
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

fn read_state(path: &Path) -> Option<NodeSessionState> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            eprintln!("reading node session state {}: {error}", path.display());
            return None;
        }
    };
    match serde_json::from_slice(&bytes) {
        Ok(state) => Some(state),
        Err(error) => {
            eprintln!(
                "ignoring invalid node session state {}: {error}",
                path.display()
            );
            None
        }
    }
}

fn structural_change(previous: &NodeSessionState, next: &NodeSessionState) -> bool {
    previous.version != next.version
        || previous.node_id != next.node_id
        || previous.subscriptions.len() != next.subscriptions.len()
        || previous
            .subscriptions
            .iter()
            .zip(&next.subscriptions)
            .any(|(old, new)| {
                old.subscription_id != new.subscription_id
                    || old.enabled != new.enabled
                    || old.lease.as_ref().map(|lease| lease.active_until)
                        != new.lease.as_ref().map(|lease| lease.active_until)
            })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sheed_control::{NodeSessionState, PersistedSubscription};

    fn state(version: u64, last_sample: u64) -> NodeSessionState {
        NodeSessionState {
            version: 1,
            node_id: sheed_id::Id::from(1u128),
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
    fn structural_changes_are_written_immediately() {
        let dir = std::env::temp_dir().join(format!("sheed-session-{}", sheed_id::new()));
        let path = dir.join("session.json");
        let mut store = SessionStore::open(path.clone());
        store.save(&state(1, 0));
        assert!(path.exists());

        let mut structural = state(2, 0);
        structural.subscriptions[0].enabled = false;
        store.save(&structural);
        let loaded = SessionStore::open(path.clone());
        assert!(!loaded.loaded().unwrap().subscriptions[0].enabled);

        // A usage-only change inside the debounce window is not written.
        let mut usage = structural.clone();
        usage.subscriptions[0].last_sample = 50;
        store.save(&usage);
        let loaded = SessionStore::open(path.clone());
        assert_eq!(loaded.loaded().unwrap().subscriptions[0].last_sample, 0);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
