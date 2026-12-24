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
