use super::*;
use std::path::Path;

fn handle(tag: &str) -> (tempfile::TempDir, ReplicaHandle) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("replica-{tag}.db"));
    let handle = ReplicaHandle::open(&path, dir.path().to_path_buf()).unwrap();
    (dir, handle)
}

fn subscription(id: u64, token: &str, user_id: u64) -> ReplicaSubscription {
    ReplicaSubscription {
        subscription_id: id,
        token_hash: token_hash(token),
        user_id,
        name: Some(format!("Subscription {id}")),
        access_group_id: Some("eco".into()),
        access_group_name: "Eco".into(),
        access_group_description: "desc".into(),
        created_at: 1,
    }
}

fn install(handle: &ReplicaHandle, projection: &crate::replica::ReplicaProjection, lease: u64) {
    let payload = crate::replica::encode_snapshot(projection).unwrap();
    let manifest = ReplicaManifest {
        generation: projection.generation,
        total_bytes: payload.len() as u64,
        sha256: crate::replica::sha256_hex(&payload),
        lease_until: lease,
        upstream_url: "https://panel.example".into(),
        min_generation: projection.generation,
        resume_offset: 0,
    };
    assert!(handle.begin(&manifest));
    for (index, chunk) in payload.chunks(crate::replica::MAX_CHUNK_BYTES).enumerate() {
        let offset = index * crate::replica::MAX_CHUNK_BYTES;
        let outcome = handle.chunk(&ReplicaChunk {
            generation: projection.generation,
            offset: offset as u64,
            data: chunk.to_vec(),
        });
        if offset + chunk.len() == payload.len() {
            assert_eq!(outcome, crate::replica::ReplicaChunkOutcome::Complete);
        } else {
            assert_eq!(outcome, crate::replica::ReplicaChunkOutcome::Partial);
        }
    }
}

fn projection(generation: u64) -> crate::replica::ReplicaProjection {
    crate::replica::ReplicaProjection {
        generation,
        templates: vec![ReplicaTemplate {
            template_id: "t1".into(),
            name: "Default".into(),
            content: "<h1>{{ name }}</h1><p>{{ access_group_name }}</p>".into(),
            enabled: true,
        }],
        pages: vec![ReplicaPage {
            user_id: 7,
            template_id: Some("t1".into()),
            settings: r#"{"title":"Replica"}"#.into(),
        }],
        subscriptions: vec![subscription(1, "token-one", 7)],
    }
}

#[test]
fn snapshot_lookup_and_lease_floor() {
    let (_dir, handle) = handle("lookup");
    install(&handle, &projection(5), 1_000);
    match handle.resolve("token-one", 500).unwrap() {
        ReplicaResponse::Html(html) => {
            assert!(html.contains("Subscription 1"));
            assert!(html.contains("Eco"));
        }
        other => panic!("unexpected response: {other:?}"),
    }
    assert!(matches!(
        handle.resolve("wrong", 500).unwrap(),
        ReplicaResponse::NotFound
    ));
    assert!(matches!(
        handle.resolve("token-one", 2_000).unwrap(),
        ReplicaResponse::Unavailable
    ));
}

#[test]
fn token_rotation_and_revocation_apply_as_deltas() {
    let (_dir, handle) = handle("delta");
    install(&handle, &projection(5), 1_000);
    let rotated = subscription(1, "token-two", 7);
    assert!(handle.delta(&ReplicaDelta {
        from_generation: 5,
        generation: 6,
        templates: Vec::new(),
        pages: Vec::new(),
        subscriptions: vec![rotated],
        deletes: Vec::new(),
        lease_until: 1_000,
        upstream_url: "https://panel.example".into(),
        min_generation: 6,
    }));
    assert!(matches!(
        handle.resolve("token-one", 500).unwrap(),
        ReplicaResponse::NotFound
    ));
    assert!(matches!(
        handle.resolve("token-two", 500).unwrap(),
        ReplicaResponse::Html(_)
    ));
    assert!(handle.delta(&ReplicaDelta {
        from_generation: 6,
        generation: 7,
        templates: Vec::new(),
        pages: Vec::new(),
        subscriptions: Vec::new(),
        deletes: vec![1],
        lease_until: 1_000,
        upstream_url: "https://panel.example".into(),
        min_generation: 7,
    }));
    assert!(matches!(
        handle.resolve("token-two", 500).unwrap(),
        ReplicaResponse::NotFound
    ));
}

#[test]
fn hundred_thousand_subscription_snapshot_applies_in_batches() {
    let (_dir, handle) = handle("dense");
    let subscriptions = (0..100_000)
        .map(|index| {
            subscription(
                index as u64 + 1,
                &format!("token-{index}"),
                index as u64 + 1,
            )
        })
        .collect();
    let projection = crate::replica::ReplicaProjection {
        generation: 9,
        templates: Vec::new(),
        pages: Vec::new(),
        subscriptions,
    };
    install(&handle, &projection, 10_000);
    let count: i64 = handle
        .lock()
        .conn
        .query_row("SELECT count(*) FROM subscriptions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 100_000);
}

#[test]
fn fallback_page_escapes_subscription_metadata() {
    let mut subscription = subscription(1, "token", 7);
    subscription.name = Some("<script>alert(1)</script>".into());
    subscription.access_group_description = "<unsafe>".into();
    let html = fallback_page(&json!({
        "name": subscription.name.clone().unwrap_or_default(),
        "description": subscription.access_group_description,
    }));
    assert!(!html.contains("<script>"));
    assert!(!html.contains("<unsafe>"));
}

#[test]
fn files_are_private() {
    let (dir, handle) = handle("private");
    drop(handle);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.path().join("replica-private.db"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let _: &Path = dir.path();
}

#[tokio::test]
async fn http_listener_serves_pages_and_redirects_files() {
    let (_dir, handle) = handle("http");
    install(&handle, &projection(5), u64::MAX);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(serve_on(listener, handle));
    let response = http_get(address, "/sub/token-one").await;
    assert!(response.starts_with("HTTP/1.1 200"));
    assert!(response.contains("Subscription 1"));
    let redirect = http_get(address, "/sub/token-one?format=wireguard").await;
    assert!(redirect.starts_with("HTTP/1.1 302"));
    assert!(redirect.contains("Location: https://panel.example/sub/token-one?format=wireguard"));
    let missing = http_get(address, "/sub/wrong").await;
    assert!(missing.starts_with("HTTP/1.1 404"));
    task.abort();
}

#[tokio::test]
async fn http_listener_serves_encoded_alias_tokens() {
    let (_dir, handle) = handle("alias");
    let alias = "alias/one?two=three";
    let mut projection = projection(5);
    projection.subscriptions = vec![subscription(1, alias, 7)];
    install(&handle, &projection, u64::MAX);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(serve_on(listener, handle));
    let path = crate::subscription_token::path(alias);
    let response = http_get(address, &path).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let redirect = http_get(address, &format!("{path}?format=wireguard")).await;
    assert!(redirect.starts_with("HTTP/1.1 302"), "{redirect}");
    assert!(
        redirect.contains(&format!(
            "Location: https://panel.example{path}?format=wireguard"
        )),
        "{redirect}"
    );
    task.abort();
}

async fn http_get(address: std::net::SocketAddr, path: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[test]
fn partial_snapshot_resumes_after_reconnect() {
    let (_dir, handle) = handle("resume");
    let projection = projection(11);
    let payload = crate::replica::encode_snapshot(&projection).unwrap();
    let sha256 = crate::replica::sha256_hex(&payload);
    let manifest = ReplicaManifest {
        generation: 11,
        total_bytes: payload.len() as u64,
        sha256: sha256.clone(),
        lease_until: 1_000,
        upstream_url: "https://panel.example".into(),
        min_generation: 11,
        resume_offset: 0,
    };
    assert!(handle.begin(&manifest));
    let split = payload.len() / 2;
    assert_eq!(
        handle.chunk(&ReplicaChunk {
            generation: 11,
            offset: 0,
            data: payload[..split].to_vec(),
        }),
        crate::replica::ReplicaChunkOutcome::Partial
    );
    assert_eq!(handle.resume(), Some((11, split as u64)));
    let resumed = ReplicaManifest {
        resume_offset: split as u64,
        ..manifest
    };
    assert!(handle.begin(&resumed));
    assert_eq!(
        handle.chunk(&ReplicaChunk {
            generation: 11,
            offset: split as u64,
            data: payload[split..].to_vec(),
        }),
        crate::replica::ReplicaChunkOutcome::Complete
    );
    assert!(matches!(
        handle.resolve("token-one", 500).unwrap(),
        ReplicaResponse::Html(_)
    ));
}

#[test]
fn stale_or_out_of_order_replica_state_is_rejected() {
    let (_dir, handle) = handle("stale");
    install(&handle, &projection(5), 1_000);
    let mut delta = ReplicaDelta {
        from_generation: 4,
        generation: 6,
        templates: Vec::new(),
        pages: Vec::new(),
        subscriptions: vec![subscription(1, "token-two", 7)],
        deletes: Vec::new(),
        lease_until: 1_000,
        upstream_url: "https://panel.example".into(),
        min_generation: 6,
    };
    assert!(!handle.delta(&delta));
    assert!(matches!(
        handle.resolve("token-one", 500).unwrap(),
        ReplicaResponse::Html(_)
    ));
    delta.from_generation = 5;
    assert!(handle.delta(&delta));
    assert!(!handle.delta(&delta), "duplicate delta must be rejected");
    assert!(!handle.lease(&ReplicaLease {
        generation: 5,
        lease_until: 2_000,
        upstream_url: "https://panel.example".into(),
        min_generation: 5,
    }));
    assert!(handle.lease(&ReplicaLease {
        generation: 6,
        lease_until: 2_000,
        upstream_url: "https://panel.example".into(),
        min_generation: 6,
    }));
}

#[test]
fn invalid_snapshot_manifests_and_chunks_are_rejected() {
    let (_dir, handle) = handle("bounds");
    let base = ReplicaManifest {
        generation: 1,
        total_bytes: 16,
        sha256: "00".repeat(32),
        lease_until: 1_000,
        upstream_url: "https://panel.example".into(),
        min_generation: 1,
        resume_offset: 0,
    };
    assert!(!handle.begin(&ReplicaManifest {
        total_bytes: 0,
        ..base.clone()
    }));
    assert!(!handle.begin(&ReplicaManifest {
        total_bytes: MAX_SNAPSHOT_BYTES + 1,
        ..base.clone()
    }));
    assert!(!handle.begin(&ReplicaManifest {
        sha256: "not-a-digest".into(),
        ..base.clone()
    }));
    assert!(!handle.begin(&ReplicaManifest {
        min_generation: 2,
        ..base.clone()
    }));
    assert!(handle.begin(&base));
    assert_eq!(
        handle.chunk(&ReplicaChunk {
            generation: 1,
            offset: 0,
            data: vec![0; MAX_CHUNK_BYTES + 1],
        }),
        crate::replica::ReplicaChunkOutcome::Rejected
    );
    assert_eq!(
        handle.resume(),
        None,
        "bad chunk must clear the pending stream"
    );
}

#[test]
fn failed_snapshot_apply_keeps_previous_replica_state_atomic() {
    let (dir, handle) = handle("atomic");
    install(&handle, &projection(5), 1_000);
    let payload = b"not a zstd snapshot";
    let manifest = ReplicaManifest {
        generation: 6,
        total_bytes: payload.len() as u64,
        sha256: crate::replica::sha256_hex(payload),
        lease_until: 2_000,
        upstream_url: "https://panel.example".into(),
        min_generation: 6,
        resume_offset: 0,
    };
    assert!(handle.begin(&manifest));
    assert_eq!(
        handle.chunk(&ReplicaChunk {
            generation: 6,
            offset: 0,
            data: payload.to_vec(),
        }),
        crate::replica::ReplicaChunkOutcome::Rejected
    );
    assert_eq!(handle.generation(), 5);
    assert!(matches!(
        handle.resolve("token-one", 500).unwrap(),
        ReplicaResponse::Html(_)
    ));
    drop(handle);
    let reopened = ReplicaHandle::open(
        &dir.path().join("replica-atomic.db"),
        dir.path().to_path_buf(),
    )
    .unwrap();
    assert_eq!(reopened.generation(), 5);
    assert!(matches!(
        reopened.resolve("token-one", 500).unwrap(),
        ReplicaResponse::Html(_)
    ));
}

#[tokio::test]
async fn http_listener_uses_shared_context_and_rejects_malformed_input() {
    let (_dir, handle) = handle("context");
    let mut projection = projection(5);
    projection.templates[0].content =
        "{{ subscription_url }}|{{ replica }}|{{ live_data }}|{{ description }}|{{ page_template.id }}"
            .into();
    install(&handle, &projection, u64::MAX);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(serve_on(listener, handle));
    let page = http_get(address, "/sub/token-one").await;
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert!(
        page.contains("&#x2f;sub&#x2f;token-one|True|False|desc|t1"),
        "{page}"
    );
    assert!(page.contains("Vary: Accept, User-Agent"), "{page}");
    assert!(
        page.contains(&format!("Content-Security-Policy: {}", PAGE_CSP)),
        "{page}"
    );
    assert!(page.contains("X-Frame-Options: DENY"), "{page}");
    assert!(page.contains("Referrer-Policy: no-referrer"), "{page}");

    let bad_query = http_get(address, "/sub/token-one?format=%ZZ").await;
    assert!(bad_query.starts_with("HTTP/1.1 400"), "{bad_query}");
    let duplicate_query = http_get(address, "/sub/token-one?format=wireguard&format=base64").await;
    assert!(
        duplicate_query.starts_with("HTTP/1.1 400"),
        "{duplicate_query}"
    );
    let bad_token = http_get(address, "/sub/bad%ZZ").await;
    assert!(bad_token.starts_with("HTTP/1.1 400"), "{bad_token}");
    let unknown_query = http_get(address, "/sub/token-one?unknown=1").await;
    assert!(unknown_query.starts_with("HTTP/1.1 200"), "{unknown_query}");
    task.abort();
}
