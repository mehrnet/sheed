//! Durable node metrics rollups.
//!
//! The node keeps a short in-memory live window elsewhere. This store is the
//! offline buffer: one cumulative counter snapshot per minute, with a bounded
//! retention. The master computes deltas and rates, so a lost sample or a
//! reconnect does not corrupt the series.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, params};

/// Local metrics are an offline buffer, not an archive. Older unacknowledged
/// samples are discarded after this window (30 days) so an unreachable panel
/// cannot grow the node's SQLite database without bound.
pub(super) const METRICS_RETENTION_MINUTES: u64 = 30 * 24 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricSample {
    /// `node`, `core`, `route`, or `inbound`.
    pub scope: String,
    /// Stable identity inside the scope, e.g. core name, mark, inbound id.
    pub key: String,
    /// Counter or gauge name, e.g. `rx_bytes`, `tx_bytes`, `drops`.
    pub metric: String,
    pub value: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSample {
    pub boot_id: String,
    pub minute: u64,
    pub scope: String,
    pub key: String,
    pub metric: String,
    pub value: u64,
}

pub struct MetricsStore {
    conn: Connection,
    boot_id: String,
}

impl MetricsStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("opening metrics database {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA temp_store=MEMORY;
             CREATE TABLE IF NOT EXISTS meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS samples (
                 boot_id TEXT NOT NULL,
                 minute INTEGER NOT NULL,
                 scope TEXT NOT NULL,
                 key TEXT NOT NULL,
                 metric TEXT NOT NULL,
                 value INTEGER NOT NULL,
                 PRIMARY KEY (boot_id, minute, scope, key, metric)
             );
             CREATE INDEX IF NOT EXISTS samples_minute ON samples (minute);",
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        let boot_id =
            match conn.query_row("SELECT value FROM meta WHERE key = 'boot_id'", [], |row| {
                row.get::<_, String>(0)
            }) {
                Ok(value) => value,
                Err(rusqlite::Error::QueryReturnedNoRows) => {
                    let value = crate::id::new().to_string();
                    conn.execute(
                        "INSERT INTO meta (key, value) VALUES ('boot_id', ?1)",
                        params![value],
                    )?;
                    value
                }
                Err(error) => return Err(error.into()),
            };
        Ok(Self { conn, boot_id })
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    pub fn record(&mut self, at: u64, samples: &[MetricSample]) -> Result<()> {
        if samples.is_empty() {
            return Ok(());
        }
        let minute = at / 60;
        let tx = self.conn.transaction()?;
        {
            let mut statement = tx.prepare(
                "INSERT INTO samples (boot_id, minute, scope, key, metric, value)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (boot_id, minute, scope, key, metric)
                 DO UPDATE SET value = excluded.value",
            )?;
            for sample in samples {
                statement.execute(params![
                    self.boot_id,
                    i64::try_from(minute).unwrap_or(i64::MAX),
                    sample.scope,
                    sample.key,
                    sample.metric,
                    i64::try_from(sample.value).unwrap_or(i64::MAX),
                ])?;
            }
        }
        let cutoff = minute.saturating_sub(METRICS_RETENTION_MINUTES);
        tx.execute(
            "DELETE FROM samples WHERE minute < ?1",
            params![i64::try_from(cutoff).unwrap_or(i64::MAX)],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn pending(&self, after_minute: u64, limit: usize) -> Result<Vec<StoredSample>> {
        let limit = i64::try_from(limit.max(1)).unwrap_or(i64::MAX);
        let mut statement = self.conn.prepare(
            "SELECT boot_id, minute, scope, key, metric, value
             FROM samples WHERE minute > ?1
             ORDER BY minute, scope, key, metric LIMIT ?2",
        )?;
        let rows = statement.query_map(
            params![i64::try_from(after_minute).unwrap_or(i64::MAX), limit],
            |row| {
                Ok(StoredSample {
                    boot_id: row.get(0)?,
                    minute: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                    scope: row.get(2)?,
                    key: row.get(3)?,
                    metric: row.get(4)?,
                    value: u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                })
            },
        )?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Fetch completed minutes newer than `after_minute` and older than
    /// `before_minute`, oldest first.
    pub fn pending_before(
        &self,
        after_minute: u64,
        before_minute: u64,
        limit: usize,
    ) -> Result<Vec<StoredSample>> {
        let limit = i64::try_from(limit.max(1)).unwrap_or(i64::MAX);
        let mut statement = self.conn.prepare(
            "SELECT boot_id, minute, scope, key, metric, value
             FROM samples WHERE minute > ?1 AND minute < ?2
             ORDER BY minute, scope, key, metric LIMIT ?3",
        )?;
        let rows = statement.query_map(
            params![
                i64::try_from(after_minute).unwrap_or(i64::MAX),
                i64::try_from(before_minute).unwrap_or(i64::MAX),
                limit
            ],
            |row| {
                Ok(StoredSample {
                    boot_id: row.get(0)?,
                    minute: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                    scope: row.get(2)?,
                    key: row.get(3)?,
                    metric: row.get(4)?,
                    value: u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                })
            },
        )?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Fetch completed minutes newer than `after_minute` and older than
    /// `before_minute`, resuming lexicographically after `cursor` within the
    /// same ordering. A saturated batch can therefore continue through a
    /// minute containing more rows than one message.
    pub fn pending_before_after(
        &self,
        after_minute: u64,
        before_minute: u64,
        cursor: Option<&(u64, String, String, String)>,
        limit: usize,
    ) -> Result<Vec<StoredSample>> {
        let limit = i64::try_from(limit.max(1)).unwrap_or(i64::MAX);
        let mut statement = self.conn.prepare(
            "SELECT boot_id, minute, scope, key, metric, value
             FROM samples
             WHERE minute > ?1 AND minute < ?2
               AND (
                   ?3 IS NULL
                   OR (minute, scope, key, metric) > (?3, ?4, ?5, ?6)
               )
             ORDER BY minute, scope, key, metric LIMIT ?7",
        )?;
        let (cursor_minute, cursor_scope, cursor_key, cursor_metric) = match cursor {
            Some((minute, scope, key, metric)) => (
                Some(i64::try_from(*minute).unwrap_or(i64::MAX)),
                Some(scope.as_str()),
                Some(key.as_str()),
                Some(metric.as_str()),
            ),
            None => (None, None, None, None),
        };
        let rows = statement.query_map(
            params![
                i64::try_from(after_minute).unwrap_or(i64::MAX),
                i64::try_from(before_minute).unwrap_or(i64::MAX),
                cursor_minute,
                cursor_scope,
                cursor_key,
                cursor_metric,
                limit
            ],
            |row| {
                Ok(StoredSample {
                    boot_id: row.get(0)?,
                    minute: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                    scope: row.get(2)?,
                    key: row.get(3)?,
                    metric: row.get(4)?,
                    value: u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                })
            },
        )?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn uploaded_minute(&self) -> Result<u64> {
        match self.conn.query_row(
            "SELECT value FROM meta WHERE key = 'uploaded_minute'",
            [],
            |row| row.get::<_, String>(0),
        ) {
            Ok(value) => Ok(value.parse().unwrap_or(0)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(0),
            Err(error) => Err(error.into()),
        }
    }

    pub fn mark_uploaded(&mut self, minute: u64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES ('uploaded_minute', ?1)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![minute.to_string()],
        )?;
        Ok(())
    }

    pub fn prune(&mut self, before_minute: u64) -> Result<usize> {
        let deleted = self.conn.execute(
            "DELETE FROM samples WHERE minute < ?1",
            params![i64::try_from(before_minute).unwrap_or(0)],
        )?;
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(metric: &str, value: u64) -> MetricSample {
        MetricSample {
            scope: "route".into(),
            key: "1000000".into(),
            metric: metric.into(),
            value,
        }
    }

    #[test]
    fn records_and_reads_minute_rollups() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = MetricsStore::open(&dir.path().join("state/metrics.db")).unwrap();
        assert!(!store.boot_id().is_empty());
        store
            .record(120, &[sample("rx_bytes", 10), sample("tx_bytes", 20)])
            .unwrap();
        let pending = store.pending(0, 10).unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].minute, 2);
        assert_eq!(pending[0].boot_id, store.boot_id());
    }

    #[test]
    fn later_sample_in_the_same_minute_replaces_the_value() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = MetricsStore::open(&dir.path().join("state/metrics.db")).unwrap();
        store.record(120, &[sample("rx_bytes", 10)]).unwrap();
        store.record(179, &[sample("rx_bytes", 30)]).unwrap();
        let pending = store.pending(0, 10).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].value, 30);
    }

    #[test]
    fn pending_before_excludes_the_current_minute() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = MetricsStore::open(&dir.path().join("state/metrics.db")).unwrap();
        store.record(60, &[sample("rx_bytes", 10)]).unwrap();
        store.record(120, &[sample("rx_bytes", 20)]).unwrap();
        store.record(180, &[sample("rx_bytes", 30)]).unwrap();
        let pending = store.pending_before(0, 3, 10).unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[1].minute, 2);
    }

    #[test]
    fn uploaded_minute_and_pruning_work() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = MetricsStore::open(&dir.path().join("state/metrics.db")).unwrap();
        store.record(60, &[sample("rx_bytes", 10)]).unwrap();
        store.record(120, &[sample("rx_bytes", 20)]).unwrap();
        store.mark_uploaded(1).unwrap();
        assert_eq!(store.uploaded_minute().unwrap(), 1);
        assert_eq!(store.prune(2).unwrap(), 1);
        assert_eq!(store.pending(0, 10).unwrap().len(), 1);
    }

    #[test]
    fn pending_before_after_pages_within_one_minute() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = MetricsStore::open(&dir.path().join("state/metrics.db")).unwrap();
        let samples: Vec<_> = ["a", "b", "c"]
            .into_iter()
            .map(|key| MetricSample {
                scope: "route".into(),
                key: key.into(),
                metric: "rx_bytes".into(),
                value: 1,
            })
            .collect();
        store.record(120, &samples).unwrap();

        let (first, first_cursor) = {
            let rows = store.pending_before_after(1, 3, None, 2).unwrap();
            let cursor = rows.last().map(|row| {
                (
                    row.minute,
                    row.scope.clone(),
                    row.key.clone(),
                    row.metric.clone(),
                )
            });
            (rows, cursor)
        };
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].key, "a");
        assert_eq!(first[1].key, "b");
        let rest = store
            .pending_before_after(1, 3, first_cursor.as_ref(), 2)
            .unwrap();
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].key, "c");

        let cursor = Some((120, "route".into(), "c".into(), "rx_bytes".into()));
        assert!(
            store
                .pending_before_after(1, 3, cursor.as_ref(), 2)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn bounding_unacknowledged_retention_runs_on_record() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = MetricsStore::open(&dir.path().join("state/metrics.db")).unwrap();
        let old_minute = 100_000u64;
        store
            .record(old_minute * 60, &[sample("rx_bytes", 1)])
            .unwrap();
        let new_minute = old_minute + METRICS_RETENTION_MINUTES + 1;
        store
            .record(new_minute * 60, &[sample("rx_bytes", 2)])
            .unwrap();
        let pending = store.pending(0, 10).unwrap();
        assert_eq!(pending.len(), 1, "{pending:?}");
        assert_eq!(pending[0].minute, new_minute);
        assert_eq!(pending[0].value, 2);
    }
}
