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
    let value: serde_json::Value = serde_json::from_slice(&fs::read(&checksum).unwrap()).unwrap();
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
    let mut restarted = LogSpool::new(root.join("node.jsonl"), spool.inner.lock().unwrap().node_id);
    assert!(restarted.next_ingest_batch(8).is_none());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn legacy_peek_does_not_ack_until_the_frame_is_written() {
    let (mut spool, root) = temp_spool();
    spool.record(entry("one"));
    spool.record(entry("two"));
    let (peeked, through) = spool.peek_legacy_batch(2);
    assert_eq!(peeked.len(), 2);
    assert_eq!(through, Some(2));
    let (again, through) = spool.peek_legacy_batch(2);
    assert_eq!(again.len(), 2);
    assert_eq!(through, Some(2));
    spool.ack_legacy_batch(1);
    let (remaining, through) = spool.peek_legacy_batch(8);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].message, "two");
    assert_eq!(through, Some(2));
    spool.ack_legacy_batch(2);
    assert!(spool.peek_legacy_batch(8).0.is_empty());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn unacked_records_merge_hot_and_segment_sequences_in_order() {
    use crate::control::LogSink;
    let (mut spool, root) = temp_spool();
    spool.record(entry("segment-one"));
    {
        let mut inner = spool.inner.lock().unwrap();
        inner.rotate_active();
        inner.next_seq = 2;
        inner.hot.push_back(StoredRecord {
            seq: 2,
            level: "info".into(),
            message: "overflowed-two".into(),
            context: None,
        });
        inner.next_seq = 3;
    }
    spool.record(entry("segment-three"));
    let (first, _) = spool.peek_legacy_batch(2);
    assert_eq!(
        first
            .iter()
            .map(|item| item.message.as_str())
            .collect::<Vec<_>>(),
        vec!["segment-one", "overflowed-two"]
    );
    spool.ack_legacy_batch(2);
    let (rest, _) = spool.peek_legacy_batch(8);
    assert_eq!(
        rest.iter()
            .map(|item| item.message.as_str())
            .collect::<Vec<_>>(),
        vec!["segment-three"]
    );
    std::fs::remove_dir_all(root).unwrap();
}
