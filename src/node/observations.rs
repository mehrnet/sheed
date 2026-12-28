//! Durable, bounded source-IP access observation windows.
//!
//! Node cores report `(subscription, protocol, source IP, bytes)` as they see
//! traffic. Windows are merged per key while activity continues, split after
//! an idle gap or maximum window length, and stored in a local SQLite buffer
//! until the panel acknowledges an upload batch. Master upserts use the
//! natural window key, so retries after a reconnect are idempotent.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use rusqlite::{Connection, params};

use crate::control::{
    AccessObservationAck, AccessObservationBatch, AccessObservationRow, CompactIp,
};

use crate::sync::lock_or_recover;

const IDLE_GAP_SECS: u64 = 120;
const MAX_WINDOW_SECS: u64 = 3600;
const MAX_BATCH_ROWS: usize = 512;
const NODE_BUFFER_RETENTION_SECS: u64 = 14 * 24 * 60 * 60;
const MAX_CLEAN_ROWS: i64 = 50_000;
const MAX_TOTAL_ROWS: i64 = 100_000;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct WindowKey {
    subscription_id: u64,
    protocol: String,
    ip: IpAddr,
    started_at: u64,
}

#[derive(Debug, Clone)]
struct WindowState {
    ended_at: u64,
    bytes: u64,
    revision: u64,
    dirty: bool,
    active: bool,
}

#[derive(Debug, Clone)]
struct PersistedObservation {
    subscription_id: u64,
    protocol: String,
    ip: IpAddr,
    started_at: u64,
    ended_at: u64,
    bytes: u64,
    revision: u64,
}

impl PersistedObservation {
    fn key(&self) -> WindowKey {
        WindowKey {
            subscription_id: self.subscription_id,
            protocol: self.protocol.clone(),
            ip: self.ip,
            started_at: self.started_at,
        }
    }
}

struct TrackerInner {
    windows: BTreeMap<WindowKey, WindowState>,
    current: BTreeMap<(u64, String, IpAddr), WindowKey>,
    latest_ip: BTreeMap<(u64, String), (IpAddr, u64)>,
}

/// Shared in-memory collector fed by data-plane cores and flushed by the
/// executor into the durable node store.
#[derive(Clone, Default)]
pub struct ObservationTracker {
    inner: Arc<Mutex<TrackerInner>>,
}

impl Default for TrackerInner {
    fn default() -> Self {
        Self {
            windows: BTreeMap::new(),
            current: BTreeMap::new(),
            latest_ip: BTreeMap::new(),
        }
    }
}

impl ObservationTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an observation at `now` seconds. Zero-byte observations are
    /// allowed so short probes and session starts are visible without being
    /// misrepresented as billable usage.
    pub fn observe(&self, subscription_id: u64, protocol: &str, ip: IpAddr, bytes: u64, now: u64) {
        if protocol.is_empty() || protocol.len() > 64 {
            return;
        }
        let bytes = if bytes == 0 { 0 } else { bytes };
        let mut inner = lock_or_recover(&self.inner);
        inner
            .latest_ip
            .insert((subscription_id, protocol.to_owned()), (ip, now));
        let base = (subscription_id, protocol.to_owned(), ip);
        if let Some(existing_key) = inner.current.get(&base).cloned() {
            let continue_window = inner.windows.get(&existing_key).is_some_and(|state| {
                state.active
                    && now >= state.ended_at
                    && now.saturating_sub(state.ended_at) <= IDLE_GAP_SECS
                    && now.saturating_sub(existing_key.started_at) <= MAX_WINDOW_SECS
            });
            if continue_window {
                if let Some(state) = inner.windows.get_mut(&existing_key) {
                    state.ended_at = state.ended_at.max(now);
                    state.bytes = state.bytes.saturating_add(bytes);
                    state.revision = state.revision.wrapping_add(1);
                    state.dirty = true;
                }
                return;
            }
            if let Some(state) = inner.windows.get_mut(&existing_key) {
                state.active = false;
            }
            inner.current.remove(&base);
        }
        let key = WindowKey {
            subscription_id,
            protocol: protocol.to_owned(),
            ip,
            started_at: now,
        };
        inner.windows.insert(
            key.clone(),
            WindowState {
                ended_at: now,
                bytes,
                revision: 1,
                dirty: true,
                active: true,
            },
        );
        inner.current.insert(base, key);
    }

    /// Attribute stats-API bytes to the latest recently seen source IP for
    /// `(subscription, protocol)` when the protocol core cannot report bytes
    /// per session itself.
    pub fn add_bytes(&self, subscription_id: u64, protocol: &str, bytes: u64, now: u64) {
        if bytes == 0 {
            return;
        }
        let latest = {
            let inner = lock_or_recover(&self.inner);
            inner
                .latest_ip
                .get(&(subscription_id, protocol.to_owned()))
                .copied()
        };
        if let Some((ip, seen_at)) = latest
            && now.saturating_sub(seen_at) <= IDLE_GAP_SECS
        {
            self.observe(subscription_id, protocol, ip, bytes, now);
        }
    }

    fn dirty_snapshots(&self) -> Vec<PersistedObservation> {
        let inner = lock_or_recover(&self.inner);
        inner
            .windows
            .iter()
            .filter(|(_, state)| state.dirty)
            .map(|(key, state)| PersistedObservation {
                subscription_id: key.subscription_id,
                protocol: key.protocol.clone(),
                ip: key.ip,
                started_at: key.started_at,
                ended_at: state.ended_at,
                bytes: state.bytes,
                revision: state.revision,
            })
            .collect()
    }

    fn mark_persisted(&self, rows: &[(WindowKey, u64)]) {
        let mut inner = lock_or_recover(&self.inner);
        for (key, revision) in rows {
            let mut remove = false;
            if let Some(state) = inner.windows.get_mut(key) {
                if state.revision == *revision {
                    state.dirty = false;
                    remove = !state.active;
                }
            }
            if remove {
                inner.windows.remove(key);
            }
        }
        // Drop closed windows that were persisted earlier.
        let removable: Vec<WindowKey> = inner
            .windows
            .iter()
            .filter(|(_, state)| !state.active && !state.dirty)
            .map(|(key, _)| key.clone())
            .collect();
        for key in removable {
            inner.windows.remove(&key);
        }
    }
}

/// Local SQLite outbox for observation windows.
pub struct ObservationStore {
    conn: Connection,
    in_flight: Option<InFlightBatch>,
    next_batch_id: u64,
}

struct InFlightBatch {
    batch_id: u64,
    rows: Vec<(WindowKey, u64)>,
}

impl ObservationStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("opening observation database {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA temp_store=MEMORY;
             CREATE TABLE IF NOT EXISTS meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS windows (
                 subscription_id INTEGER NOT NULL,
                 protocol TEXT NOT NULL,
                 ip_family INTEGER NOT NULL,
                 ip BLOB NOT NULL,
                 started_at INTEGER NOT NULL,
                 ended_at INTEGER NOT NULL,
                 bytes INTEGER NOT NULL,
                 revision INTEGER NOT NULL,
                 dirty INTEGER NOT NULL DEFAULT 1,
                 PRIMARY KEY (subscription_id, protocol, ip_family, ip, started_at)
             );
             CREATE INDEX IF NOT EXISTS windows_dirty
                 ON windows (dirty, ended_at);",
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        let next_batch_id = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'next_batch_id'",
                [],
                |row| row.get::<_, String>(0),
            )
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(1);
        Ok(Self {
            conn,
            in_flight: None,
            next_batch_id,
        })
    }

    pub fn begin_session(&mut self) {
        // An unacknowledged batch remains dirty in SQLite and is replayed under
        // a fresh batch id on the next control session.
        self.in_flight = None;
    }

    pub fn persist(&mut self, tracker: &ObservationTracker) -> Result<()> {
        let snapshots = tracker.dirty_snapshots();
        if snapshots.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut statement = tx.prepare(
                "INSERT INTO windows
                     (subscription_id, protocol, ip_family, ip, started_at, ended_at,
                      bytes, revision, dirty)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1)
                 ON CONFLICT (subscription_id, protocol, ip_family, ip, started_at)
                 DO UPDATE SET
                     ended_at = excluded.ended_at,
                     bytes = excluded.bytes,
                     revision = excluded.revision,
                     dirty = 1",
            )?;
            for row in &snapshots {
                let (family, ip) = ip_blob(row.ip);
                statement.execute(params![
                    i64::try_from(row.subscription_id).unwrap_or(i64::MAX),
                    &row.protocol,
                    family,
                    ip,
                    i64::try_from(row.started_at).unwrap_or(i64::MAX),
                    i64::try_from(row.ended_at).unwrap_or(i64::MAX),
                    i64::try_from(row.bytes).unwrap_or(i64::MAX),
                    i64::try_from(row.revision).unwrap_or(i64::MAX),
                ])?;
            }
        }
        tx.commit()?;
        tracker.mark_persisted(
            &snapshots
                .iter()
                .map(|row| (row.key(), row.revision))
                .collect::<Vec<_>>(),
        );
        Ok(())
    }

    pub fn next_batch(
        &mut self,
        node_id: crate::id::Id,
        _now: u64,
    ) -> Result<Option<AccessObservationBatch>> {
        if self.in_flight.is_some() {
            return Ok(None);
        }
        let mut statement = self.conn.prepare(
            "SELECT subscription_id, protocol, ip_family, ip, started_at, ended_at,
                    bytes, revision
             FROM windows
             WHERE dirty = 1
             ORDER BY ended_at, subscription_id, protocol, started_at
             LIMIT ?1",
        )?;
        let rows = statement
            .query_map(params![MAX_BATCH_ROWS as i64], |row| {
                Ok(PersistedObservation {
                    subscription_id: u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                    protocol: row.get(1)?,
                    ip: ip_from_blob(row.get::<_, i64>(2)?, row.get::<_, Vec<u8>>(3)?),
                    started_at: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                    ended_at: u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                    bytes: u64::try_from(row.get::<_, i64>(6)?).unwrap_or(0),
                    revision: u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if rows.is_empty() {
            return Ok(None);
        }
        let batch_id = self.next_batch_id;
        self.next_batch_id = self.next_batch_id.wrapping_add(1).max(1);
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES ('next_batch_id', ?1)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![self.next_batch_id.to_string()],
        )?;
        let keys: Vec<(WindowKey, u64)> =
            rows.iter().map(|row| (row.key(), row.revision)).collect();
        let rows = rows
            .into_iter()
            .map(|row| AccessObservationRow {
                subscription_id: row.subscription_id,
                protocol: row.protocol,
                ip: CompactIp::from_ip(row.ip),
                started_at: row.started_at,
                ended_at: row.ended_at,
                bytes: row.bytes,
            })
            .collect();
        self.in_flight = Some(InFlightBatch {
            batch_id,
            rows: keys,
        });
        Ok(Some(AccessObservationBatch {
            node_id,
            batch_id,
            rows,
        }))
    }

    pub fn acknowledge(&mut self, ack: &AccessObservationAck) -> Result<()> {
        let Some(in_flight) = self.in_flight.take() else {
            return Ok(());
        };
        if !ack.accepted || ack.batch_id != in_flight.batch_id {
            // Keep rows dirty for retry.
            if ack.accepted && ack.batch_id != in_flight.batch_id {
                self.in_flight = Some(in_flight);
            }
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut statement = tx.prepare(
                "UPDATE windows SET dirty = 0
                 WHERE subscription_id = ?1 AND protocol = ?2
                   AND ip_family = ?3 AND ip = ?4 AND started_at = ?5
                   AND revision = ?6",
            )?;
            for (key, revision) in &in_flight.rows {
                let (family, ip) = ip_blob(key.ip);
                statement.execute(params![
                    i64::try_from(key.subscription_id).unwrap_or(i64::MAX),
                    &key.protocol,
                    family,
                    ip,
                    i64::try_from(key.started_at).unwrap_or(i64::MAX),
                    i64::try_from(*revision).unwrap_or(i64::MAX),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn prune(&mut self, now: u64) -> Result<()> {
        let cutoff = now.saturating_sub(NODE_BUFFER_RETENTION_SECS);
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM windows WHERE dirty = 0 AND ended_at < ?1",
            params![i64::try_from(cutoff).unwrap_or(0)],
        )?;
        tx.execute(
            "DELETE FROM windows
             WHERE dirty = 0 AND rowid IN (
                 SELECT rowid FROM windows WHERE dirty = 0
                 ORDER BY ended_at DESC LIMIT -1 OFFSET ?1
             )",
            params![MAX_CLEAN_ROWS],
        )?;
        tx.execute(
            "DELETE FROM windows
             WHERE rowid IN (
                 SELECT rowid FROM windows
                 ORDER BY ended_at DESC LIMIT -1 OFFSET ?1
             )",
            params![MAX_TOTAL_ROWS],
        )?;
        tx.commit()?;
        Ok(())
    }
}

fn ip_blob(ip: IpAddr) -> (i64, Vec<u8>) {
    match ip {
        IpAddr::V4(ip) => (4, ip.octets().to_vec()),
        IpAddr::V6(ip) => (6, ip.octets().to_vec()),
    }
}

fn ip_from_blob(family: i64, bytes: Vec<u8>) -> IpAddr {
    if family == 4 {
        match <[u8; 4]>::try_from(bytes.as_slice()) {
            Ok(octets) => IpAddr::V4(Ipv4Addr::from(octets)),
            Err(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        }
    } else {
        match <[u8; 16]>::try_from(bytes.as_slice()) {
            Ok(octets) => IpAddr::V6(Ipv6Addr::from(octets)),
            Err(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        }
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn windows_merge_activity_and_split_after_idle_gap() {
        let tracker = ObservationTracker::new();
        tracker.observe(7, "openvpn", ip("203.0.113.5"), 100, 1_000);
        tracker.observe(7, "openvpn", ip("203.0.113.5"), 50, 1_010);
        let rows = tracker.dirty_snapshots();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].started_at, 1_000);
        assert_eq!(rows[0].ended_at, 1_010);
        assert_eq!(rows[0].bytes, 150);

        tracker.observe(7, "openvpn", ip("203.0.113.5"), 25, 1_500);
        let rows = tracker.dirty_snapshots();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows.iter()
                .map(|row| row.bytes)
                .collect::<Vec<_>>()
                .iter()
                .sum::<u64>(),
            175
        );
    }

    #[test]
    fn ipv6_roundtrips_through_compact_protocol_and_store() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = ObservationTracker::new();
        let address = ip("2001:db8::42");
        tracker.observe(9, "wireguard", address, 1234, 100);
        let mut store = ObservationStore::open(&dir.path().join("observations.db")).unwrap();
        store.persist(&tracker).unwrap();
        let batch = store
            .next_batch(crate::id::Id::from(7u128), 110)
            .unwrap()
            .unwrap();
        assert_eq!(batch.rows.len(), 1);
        assert_eq!(batch.rows[0].ip.to_ip(), address);
        assert_eq!(batch.rows[0].bytes, 1234);
        let ack = AccessObservationAck {
            node_id: batch.node_id,
            batch_id: batch.batch_id,
            accepted: true,
            retry_after_ms: 0,
        };
        store.acknowledge(&ack).unwrap();
        assert!(
            store
                .next_batch(crate::id::Id::from(7u128), 120)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn restart_replays_unacknowledged_windows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("observations.db");
        let tracker = ObservationTracker::new();
        tracker.observe(1, "socks", ip("198.51.100.4"), 10, 200);
        {
            let mut store = ObservationStore::open(&path).unwrap();
            store.persist(&tracker).unwrap();
            let first = store
                .next_batch(crate::id::Id::from(7u128), 210)
                .unwrap()
                .unwrap();
            assert_eq!(first.batch_id, 1);
            // Drop without acknowledging to simulate a crash.
        }
        let mut reopened = ObservationStore::open(&path).unwrap();
        let replay = reopened
            .next_batch(crate::id::Id::from(7u128), 220)
            .unwrap()
            .unwrap();
        assert_eq!(replay.rows.len(), 1);
        assert_eq!(replay.rows[0].bytes, 10);
        assert_ne!(replay.batch_id, 1);
    }
}
