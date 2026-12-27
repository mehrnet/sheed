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
fn torn_journal_tail_is_discarded_before_future_appends() {
    let dir = std::env::temp_dir().join(format!("sheed-session-{}", crate::id::new()));
    let path = dir.join("session.json");
    let mut store = SessionStore::open(path.clone());
    store.save(&state(1, 0));
    let mut usage = state(1, 10);
    store.last_write = Instant::now() - Duration::from_secs(10);
    store.save(&usage);

    // Simulate a write torn mid-record at the end of the journal.
    {
        let mut file = OpenOptions::new()
            .append(true)
            .open(journal_path(&path))
            .unwrap();
        file.write_all(b"{\"generation\":3,\"subscription_id\":42")
            .unwrap();
        file.sync_data().unwrap();
    }

    let mut store = SessionStore::open(path.clone());
    assert_eq!(store.loaded().unwrap().subscriptions[0].last_sample, 10);
    // A later append must survive a restart rather than sitting behind the
    // unrepaired torn line.
    usage.subscriptions[0].last_sample = 20;
    store.last_write = Instant::now() - Duration::from_secs(10);
    store.save(&usage);
    let loaded = SessionStore::open(path);
    assert_eq!(loaded.loaded().unwrap().subscriptions[0].last_sample, 20);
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
