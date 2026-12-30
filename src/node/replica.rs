//! SQLite-backed subscription-page replica store and tiny HTTP listener.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::replica::{
    MAX_CHUNK_BYTES, MAX_DELTA_DELETES, MAX_DELTA_PAGES, MAX_DELTA_SUBSCRIPTIONS,
    MAX_DELTA_TEMPLATES, MAX_SNAPSHOT_BYTES, REPLICA_PROTOCOL_VERSION, ReplicaChunk,
    ReplicaChunkOutcome, ReplicaContract, ReplicaDelta, ReplicaDeltaV2, ReplicaError, ReplicaLease,
    ReplicaManifest, ReplicaManifestV2, ReplicaPage, ReplicaSubscription, ReplicaTemplate,
    decode_snapshot_versioned, token_hash, valid_sha256_hex,
};
use crate::subscription_render::{
    MAX_RENDERED_BYTES, PAGE_CSP, PageTemplateRef, SubscriptionPageContext, escape_html,
    render_template,
};
use crate::sync::lock_or_recover;
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

const MAX_REQUEST_BYTES: usize = 16 * 1024;
const MAX_CONNECTIONS: usize = 32;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub(crate) struct ReplicaHandle {
    inner: Arc<Mutex<ReplicaStore>>,
    #[cfg(test)]
    pub(crate) render_hook: Option<Arc<RenderTestHook>>,
}

#[cfg(test)]
pub(crate) struct RenderTestHook {
    pub(crate) entered: std::sync::mpsc::Sender<()>,
    pub(crate) release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

struct PendingSnapshot {
    generation: u64,
    total_bytes: u64,
    sha256: String,
    received: u64,
    path: PathBuf,
    lease_until: u64,
    upstream_url: String,
    min_generation: u64,
    version: u32,
    contract: ReplicaContract,
}

pub(crate) struct ReplicaStore {
    conn: Connection,
    pending: Option<PendingSnapshot>,
    temp_dir: PathBuf,
    contract: ReplicaContract,
}

impl Drop for ReplicaStore {
    fn drop(&mut self) {
        self.discard_pending();
    }
}

#[derive(Debug, Clone)]
pub(crate) enum ReplicaResponse {
    Html(String),
    NotFound,
    Unavailable,
}

enum ReplicaLookup {
    Found(Box<ReplicaRenderData>),
    NotFound,
    Unavailable,
}

struct ReplicaRenderData {
    subscription: ReplicaSubscription,
    page: Option<ReplicaPage>,
    template: Option<ReplicaTemplate>,
    contract: ReplicaContract,
}

impl ReplicaHandle {
    pub(crate) fn open(path: &PathBuf, temp_dir: PathBuf) -> Result<Self> {
        let store = ReplicaStore::open(path, temp_dir)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(store)),
            #[cfg(test)]
            render_hook: None,
        })
    }

    pub(crate) fn generation(&self) -> u64 {
        self.lock().generation().unwrap_or(0)
    }

    pub(crate) fn begin(&self, manifest: &ReplicaManifest) -> bool {
        let mut store = self.lock();
        if store.begin_v1(manifest).is_ok() {
            return true;
        }
        store.discard_pending();
        false
    }

    pub(crate) fn begin_v2(&self, manifest: &ReplicaManifestV2) -> bool {
        let mut store = self.lock();
        if store.begin_v2(manifest).is_ok() {
            return true;
        }
        store.discard_pending();
        false
    }

    pub(crate) fn chunk(&self, chunk: &ReplicaChunk) -> ReplicaChunkOutcome {
        let mut store = self.lock();
        match store.chunk(chunk) {
            Ok(true) => ReplicaChunkOutcome::Complete,
            Ok(false) => ReplicaChunkOutcome::Partial,
            Err(_) => {
                store.discard_pending();
                ReplicaChunkOutcome::Rejected
            }
        }
    }

    pub(crate) fn delta(&self, delta: &ReplicaDelta) -> bool {
        self.lock().apply_delta_v1(delta).is_ok()
    }

    pub(crate) fn delta_v2(&self, delta: &ReplicaDeltaV2) -> bool {
        self.lock().apply_delta_v2(delta).is_ok()
    }

    pub(crate) fn lease(&self, lease: &ReplicaLease) -> bool {
        self.lock().lease(lease).is_ok()
    }

    pub(crate) fn resume(&self) -> Option<(u64, u64)> {
        self.lock().resume()
    }

    pub(crate) fn resolve(&self, token: &str, now: u64) -> Result<ReplicaResponse> {
        let lookup = {
            let store = self.lock();
            store.load_for_render(token, now)?
        };
        let ReplicaLookup::Found(data) = lookup else {
            return Ok(match lookup {
                ReplicaLookup::Unavailable => ReplicaResponse::Unavailable,
                ReplicaLookup::NotFound => ReplicaResponse::NotFound,
                ReplicaLookup::Found(_) => unreachable!(),
            });
        };
        // Rendering can be CPU-heavy and runs on a blocking worker outside the
        // SQLite mutex so updates and other requests are never blocked by a
        // large template.
        #[cfg(test)]
        if let Some(hook) = &self.render_hook {
            let _ = hook.entered.send(());
            if let Ok(release) = hook.release.lock() {
                let _ = release.recv();
            }
        }
        let html = render_page(
            &data.subscription,
            data.page.as_ref(),
            data.template.as_ref(),
            token,
            data.contract,
        )?;
        if html.len() > MAX_RENDERED_BYTES {
            anyhow::bail!("rendered replica page exceeds {MAX_RENDERED_BYTES} bytes");
        }
        Ok(ReplicaResponse::Html(html))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ReplicaStore> {
        lock_or_recover(&self.inner)
    }
}

fn set_meta_tx(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

impl ReplicaStore {
    fn discard_pending(&mut self) {
        if let Some(pending) = self.pending.take() {
            let _ = fs::remove_file(pending.path);
        }
    }

    fn open(path: &PathBuf, temp_dir: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir_all(&temp_dir)?;
        if let Ok(entries) = fs::read_dir(&temp_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with("replica-snapshot-") && name.ends_with(".tmp") {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("opening replica store {}", path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS templates (
                 template_id TEXT PRIMARY KEY,
                 payload BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS pages (
                 user_id INTEGER PRIMARY KEY,
                 payload BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS subscriptions (
                 subscription_id INTEGER PRIMARY KEY,
                 token_hash TEXT NOT NULL UNIQUE,
                 user_id INTEGER NOT NULL,
                 payload BLOB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS subscriptions_user ON subscriptions (user_id);
             CREATE INDEX IF NOT EXISTS subscriptions_hash ON subscriptions (token_hash);",
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        let contract = conn
            .query_row("SELECT value FROM meta WHERE key = 'contract'", [], |row| {
                row.get::<_, String>(0)
            })
            .ok()
            .and_then(|value| serde_json::from_str::<ReplicaContract>(&value).ok())
            .filter(|contract| contract.validate().is_ok())
            .unwrap_or_else(ReplicaContract::legacy_v1);
        Ok(Self {
            conn,
            pending: None,
            temp_dir,
            contract,
        })
    }

    fn generation(&self) -> Result<u64> {
        Ok(self
            .meta("generation")?
            .and_then(|value| value.parse().ok())
            .unwrap_or(0))
    }

    fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
                row.get(0)
            })
            .ok())
    }

    fn resume(&self) -> Option<(u64, u64)> {
        self.pending
            .as_ref()
            .map(|pending| (pending.generation, pending.received))
    }

    fn begin_v1(&mut self, manifest: &ReplicaManifest) -> Result<()> {
        self.begin_snapshot(
            1,
            ReplicaContract::legacy_v1(),
            manifest.generation,
            manifest.total_bytes,
            &manifest.sha256,
            manifest.resume_offset,
            manifest.lease_until,
            &manifest.upstream_url,
            manifest.min_generation,
        )
    }

    fn begin_v2(&mut self, manifest: &ReplicaManifestV2) -> Result<()> {
        if manifest.contract.validate().is_err()
            || manifest.contract.protocol_version != REPLICA_PROTOCOL_VERSION
        {
            anyhow::bail!("replica contract is invalid");
        }
        self.begin_snapshot(
            2,
            manifest.contract,
            manifest.generation,
            manifest.total_bytes,
            &manifest.sha256,
            manifest.resume_offset,
            manifest.lease_until,
            &manifest.upstream_url,
            manifest.min_generation,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn begin_snapshot(
        &mut self,
        version: u32,
        contract: ReplicaContract,
        generation: u64,
        total_bytes: u64,
        sha256: &str,
        resume_offset: u64,
        lease_until: u64,
        upstream_url: &str,
        min_generation: u64,
    ) -> Result<()> {
        if total_bytes == 0 || total_bytes > MAX_SNAPSHOT_BYTES {
            anyhow::bail!("replica snapshot size is out of range");
        }
        if !valid_sha256_hex(sha256) {
            anyhow::bail!("replica snapshot digest is invalid");
        }
        if resume_offset > total_bytes {
            anyhow::bail!("replica snapshot resume offset is out of range");
        }
        if min_generation > generation || generation < self.generation()? {
            anyhow::bail!("replica snapshot generation is stale");
        }
        if let Some(pending) = &self.pending
            && pending.generation == generation
            && pending.total_bytes == total_bytes
            && pending.sha256 == sha256
            && pending.received == resume_offset
            && pending.version == version
            && pending.contract == contract
        {
            // Keep the partial file: the panel is resuming this stream.
            return Ok(());
        }
        if resume_offset != 0 {
            anyhow::bail!("replica snapshot resume state does not match");
        }
        if let Some(previous) = self.pending.take() {
            let _ = fs::remove_file(previous.path);
        }
        let path = self
            .temp_dir
            .join(format!("replica-snapshot-{}.tmp", std::process::id()));
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)?;
        file.sync_all()?;
        self.pending = Some(PendingSnapshot {
            generation,
            total_bytes,
            sha256: sha256.to_owned(),
            received: 0,
            path,
            lease_until,
            upstream_url: upstream_url.to_owned(),
            min_generation,
            version,
            contract,
        });
        Ok(())
    }

    fn chunk(&mut self, chunk: &ReplicaChunk) -> Result<bool> {
        let pending = self
            .pending
            .as_ref()
            .context("no replica snapshot pending")?;
        if chunk.generation != pending.generation || chunk.offset != pending.received {
            anyhow::bail!("replica chunk out of order");
        }
        if chunk.data.is_empty() || chunk.data.len() > MAX_CHUNK_BYTES {
            anyhow::bail!("replica chunk size is out of range");
        }
        let next = pending
            .received
            .checked_add(chunk.data.len() as u64)
            .context("replica snapshot size overflow")?;
        if next > pending.total_bytes {
            anyhow::bail!("replica chunk exceeds manifest size");
        }
        let pending = self
            .pending
            .as_mut()
            .context("no replica snapshot pending")?;
        let mut file = OpenOptions::new().append(true).open(&pending.path)?;
        file.write_all(&chunk.data)?;
        file.sync_data()?;
        pending.received = next;
        if pending.received < pending.total_bytes {
            return Ok(false);
        }
        let pending = self
            .pending
            .take()
            .context("replica snapshot disappeared")?;
        if fs::metadata(&pending.path)?.len() != pending.total_bytes
            || sha256_file(&pending.path)? != pending.sha256
        {
            let _ = fs::remove_file(&pending.path);
            anyhow::bail!("replica snapshot checksum mismatch");
        }
        let file = File::open(&pending.path)?;
        let applied = self.apply_snapshot(file, &pending);
        // Whether the snapshot applies or fails, never leave the partial
        // staging file behind.
        let _ = fs::remove_file(&pending.path);
        applied?;
        Ok(true)
    }

    fn apply_snapshot(&mut self, file: File, pending: &PendingSnapshot) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM templates", [])?;
        tx.execute("DELETE FROM pages", [])?;
        tx.execute("DELETE FROM subscriptions", [])?;
        let contract = pending.contract;
        let version = pending.version;
        let apply_record = |record: crate::replica::SnapshotRecord| {
            let sql_result = match record {
                crate::replica::SnapshotRecord::Template(template) => tx.execute(
                    "INSERT OR REPLACE INTO templates (template_id, payload) VALUES (?1, ?2)",
                    params![
                        template.template_id,
                        postcard::to_stdvec(&template)
                            .map_err(|error| ReplicaError::Apply(error.to_string()))?
                    ],
                ),
                crate::replica::SnapshotRecord::Page(page) => tx.execute(
                    "INSERT OR REPLACE INTO pages (user_id, payload) VALUES (?1, ?2)",
                    params![
                        i64::try_from(page.user_id)
                            .map_err(|_| ReplicaError::Apply("user id overflow".into()))?,
                        postcard::to_stdvec(&page)
                            .map_err(|error| ReplicaError::Apply(error.to_string()))?
                    ],
                ),
                crate::replica::SnapshotRecord::Subscription(subscription) => tx.execute(
                    "INSERT OR REPLACE INTO subscriptions
                        (subscription_id, token_hash, user_id, payload)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        i64::try_from(subscription.subscription_id)
                            .map_err(|_| ReplicaError::Apply("subscription id overflow".into()))?,
                        subscription.token_hash,
                        i64::try_from(subscription.user_id)
                            .map_err(|_| ReplicaError::Apply("user id overflow".into()))?,
                        postcard::to_stdvec(&subscription)
                            .map_err(|error| ReplicaError::Apply(error.to_string()))?
                    ],
                ),
                crate::replica::SnapshotRecord::Contract(_) => {
                    return Err(ReplicaError::Invalid("unexpected replica contract record"));
                }
            };
            sql_result
                .map(|_| ())
                .map_err(|error| ReplicaError::Apply(error.to_string()))
        };
        if version >= 2 {
            decode_snapshot_versioned(
                file,
                |decoded| {
                    if decoded != contract {
                        return Err(ReplicaError::Invalid("replica contract changed mid-stream"));
                    }
                    Ok(())
                },
                apply_record,
            )
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        } else {
            decode_snapshot_versioned(file, |_| Ok(()), apply_record)
                .map_err(|error| anyhow::anyhow!("{error}"))?;
        }
        set_meta_tx(&tx, "generation", &pending.generation.to_string())?;
        set_meta_tx(&tx, "lease_until", &pending.lease_until.to_string())?;
        set_meta_tx(&tx, "min_generation", &pending.min_generation.to_string())?;
        set_meta_tx(&tx, "upstream_url", &pending.upstream_url)?;
        set_meta_tx(&tx, "contract", &serde_json::to_string(&contract)?)?;
        tx.commit()?;
        self.contract = contract;
        Ok(())
    }

    fn apply_delta_v1(&mut self, delta: &ReplicaDelta) -> Result<()> {
        self.apply_delta_parts(
            delta.from_generation,
            delta.generation,
            delta.min_generation,
            delta.lease_until,
            &delta.upstream_url,
            &delta.templates,
            &delta.pages,
            &delta.subscriptions,
            &delta.deletes,
            None,
        )
    }

    fn apply_delta_v2(&mut self, delta: &ReplicaDeltaV2) -> Result<()> {
        if delta.contract.validate().is_err()
            || delta.contract.protocol_version != REPLICA_PROTOCOL_VERSION
        {
            anyhow::bail!("replica delta contract is invalid");
        }
        self.apply_delta_parts(
            delta.from_generation,
            delta.generation,
            delta.min_generation,
            delta.lease_until,
            &delta.upstream_url,
            &delta.templates,
            &delta.pages,
            &delta.subscriptions,
            &delta.deletes,
            Some(delta.contract),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_delta_parts(
        &mut self,
        from_generation: u64,
        generation: u64,
        min_generation: u64,
        lease_until: u64,
        upstream_url: &str,
        templates: &[ReplicaTemplate],
        pages: &[ReplicaPage],
        subscriptions: &[ReplicaSubscription],
        deletes: &[u64],
        contract: Option<ReplicaContract>,
    ) -> Result<()> {
        let current_generation = self.generation()?;
        if from_generation != current_generation
            || generation < current_generation
            || min_generation > generation
        {
            anyhow::bail!("replica delta does not follow the current generation");
        }
        if templates.len() > MAX_DELTA_TEMPLATES
            || pages.len() > MAX_DELTA_PAGES
            || subscriptions.len() > MAX_DELTA_SUBSCRIPTIONS
            || deletes.len() > MAX_DELTA_DELETES
        {
            anyhow::bail!("replica delta exceeds manifest limits");
        }
        let tx = self.conn.transaction()?;
        for template in templates {
            tx.execute(
                "INSERT OR REPLACE INTO templates (template_id, payload) VALUES (?1, ?2)",
                params![template.template_id, postcard::to_stdvec(template)?],
            )?;
        }
        for page in pages {
            tx.execute(
                "INSERT OR REPLACE INTO pages (user_id, payload) VALUES (?1, ?2)",
                params![i64::try_from(page.user_id)?, postcard::to_stdvec(page)?],
            )?;
        }
        for subscription in subscriptions {
            let subscription_id = i64::try_from(subscription.subscription_id)?;
            // A token rotation updates the unique hash under the stable id.
            tx.execute(
                "DELETE FROM subscriptions WHERE token_hash = ?1 AND subscription_id <> ?2",
                params![subscription.token_hash, subscription_id],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO subscriptions
                    (subscription_id, token_hash, user_id, payload)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    subscription_id,
                    subscription.token_hash,
                    i64::try_from(subscription.user_id)?,
                    postcard::to_stdvec(subscription)?
                ],
            )?;
        }
        for subscription_id in deletes {
            tx.execute(
                "DELETE FROM subscriptions WHERE subscription_id = ?1",
                [i64::try_from(*subscription_id)?],
            )?;
        }
        set_meta_tx(&tx, "generation", &generation.to_string())?;
        set_meta_tx(&tx, "lease_until", &lease_until.to_string())?;
        set_meta_tx(&tx, "min_generation", &min_generation.to_string())?;
        set_meta_tx(&tx, "upstream_url", upstream_url)?;
        if let Some(contract) = contract {
            set_meta_tx(&tx, "contract", &serde_json::to_string(&contract)?)?;
        }
        tx.commit()?;
        if let Some(contract) = contract {
            self.contract = contract;
        }
        Ok(())
    }

    fn lease(&self, lease: &ReplicaLease) -> Result<()> {
        let current_generation = self.generation()?;
        if lease.generation != current_generation || lease.min_generation > lease.generation {
            anyhow::bail!("replica lease does not match the current generation");
        }
        let tx = self.conn.unchecked_transaction()?;
        set_meta_tx(&tx, "lease_until", &lease.lease_until.to_string())?;
        set_meta_tx(&tx, "min_generation", &lease.min_generation.to_string())?;
        set_meta_tx(&tx, "upstream_url", &lease.upstream_url)?;
        tx.commit()?;
        Ok(())
    }

    fn lease_open(&self, now: u64) -> Result<bool> {
        let Some(until) = self.meta("lease_until")? else {
            return Ok(false);
        };
        let until: u64 = until.parse().unwrap_or(0);
        if now >= until {
            return Ok(false);
        }
        let generation = self.generation()?;
        let min: u64 = self
            .meta("min_generation")?
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        Ok(generation >= min)
    }

    fn load_for_render(&self, token: &str, now: u64) -> Result<ReplicaLookup> {
        if !self.lease_open(now)? {
            return Ok(ReplicaLookup::Unavailable);
        }
        let hash = token_hash(token);
        let payload: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT payload FROM subscriptions WHERE token_hash = ?1",
                params![hash],
                |row| row.get(0),
            )
            .optional()?;
        let Some(payload) = payload else {
            return Ok(ReplicaLookup::NotFound);
        };
        let subscription: ReplicaSubscription = postcard::from_bytes(&payload)?;
        let page_bytes: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT payload FROM pages WHERE user_id = ?1",
                [i64::try_from(subscription.user_id)?],
                |row| row.get(0),
            )
            .optional()?;
        let page: Option<ReplicaPage> = page_bytes
            .as_deref()
            .map(postcard::from_bytes)
            .transpose()?;
        let template = match page.as_ref().and_then(|page| page.template_id.as_deref()) {
            Some(template_id) => {
                let bytes: Option<Vec<u8>> = self
                    .conn
                    .query_row(
                        "SELECT payload FROM templates WHERE template_id = ?1",
                        [template_id],
                        |row| row.get(0),
                    )
                    .optional()?;
                bytes.as_deref().map(postcard::from_bytes).transpose()?
            }
            None => None,
        };
        Ok(ReplicaLookup::Found(Box::new(ReplicaRenderData {
            subscription,
            page,
            template,
            contract: self.contract,
        })))
    }
}

pub(crate) async fn serve(
    handle: ReplicaHandle,
    listen: String,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> Result<()> {
    let listener = TcpListener::bind(&listen)
        .await
        .with_context(|| format!("binding replica listener {listen}"))?;
    let local = listener.local_addr()?;
    if tls.is_none()
        && !local.ip().is_loopback()
        && std::env::var("SHEED_ALLOW_PUBLIC_REPLICA").ok().as_deref() != Some("1")
    {
        anyhow::bail!(
            "refusing non-loopback plaintext replica listener {local}; configure [subscription_replica] tls_cert/tls_key or SHEED_ALLOW_PUBLIC_REPLICA=1 explicitly"
        );
    }
    if tls.is_some() {
        eprintln!("replica page listener on {listen} (TLS)");
    } else {
        eprintln!("replica page listener on {listen}");
    }
    serve_on_with_tls(listener, handle, tls).await
}

#[cfg(test)]
pub(crate) async fn serve_on(listener: TcpListener, handle: ReplicaHandle) -> Result<()> {
    serve_on_with_tls(listener, handle, None).await
}

pub(crate) async fn serve_on_with_tls(
    listener: TcpListener,
    handle: ReplicaHandle,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> Result<()> {
    let limit = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let acceptor = tls.map(crate::transport::TlsAcceptor::from);
    loop {
        let (mut stream, peer) = listener.accept().await?;
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let handle = handle.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let _permit = permit;
            match acceptor {
                Some(acceptor) => {
                    match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
                    {
                        Ok(Ok(mut stream)) => {
                            let _ = handle_connection(&mut stream, handle).await;
                        }
                        Ok(Err(error)) => {
                            eprintln!("replica TLS handshake from {peer} failed: {error}");
                        }
                        Err(_) => eprintln!("replica TLS handshake from {peer} timed out"),
                    }
                }
                None => {
                    let _ = handle_connection(&mut stream, handle).await;
                }
            }
        });
    }
}

async fn handle_connection<S>(stream: &mut S, handle: ReplicaHandle) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; MAX_REQUEST_BYTES];
    let mut filled = 0usize;
    let deadline = tokio::time::Instant::now() + REQUEST_TIMEOUT;
    let (method, path) = loop {
        if filled > 0 {
            let mut headers = [httparse::EMPTY_HEADER; 32];
            let mut request = httparse::Request::new(&mut headers);
            match request.parse(&buffer[..filled]) {
                Ok(httparse::Status::Complete(_)) => {
                    break (
                        request.method.map(str::to_owned),
                        request.path.map(str::to_owned),
                    );
                }
                Ok(httparse::Status::Partial) => {}
                Err(httparse::Error::TooManyHeaders) => {
                    return write_response(
                        stream,
                        431,
                        "text/plain",
                        "request headers too large\n",
                    )
                    .await;
                }
                Err(_) => {
                    return write_response(stream, 400, "text/plain", "bad request\n").await;
                }
            }
        }
        if filled == buffer.len() {
            return write_response(stream, 431, "text/plain", "request headers too large\n").await;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return write_response(stream, 408, "text/plain", "request timeout\n").await;
        }
        match tokio::time::timeout(remaining, stream.read(&mut buffer[filled..])).await {
            Ok(Ok(0)) => {
                if filled == 0 {
                    return Ok(());
                }
                return write_response(stream, 400, "text/plain", "bad request\n").await;
            }
            Ok(Ok(read)) => filled += read,
            Ok(Err(error)) => return Err(error.into()),
            Err(_) => {
                return write_response(stream, 408, "text/plain", "request timeout\n").await;
            }
        }
    };
    let Some(method) = method else {
        return write_response(stream, 400, "text/plain", "bad request\n").await;
    };
    if method != "GET" {
        return write_response(stream, 405, "text/plain", "method not allowed\n").await;
    }
    let Some(path) = path else {
        return write_response(stream, 400, "text/plain", "bad request\n").await;
    };
    if path.len() > MAX_REQUEST_BYTES
        || path.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return write_response(stream, 400, "text/plain", "bad request\n").await;
    }
    let (path, query) = path.split_once('?').unwrap_or((&path, ""));
    if path == "/healthz" {
        return write_response(stream, 200, "text/plain", "ok\n").await;
    }
    let Some(raw_token) = path.strip_prefix("/sub/") else {
        return write_response(stream, 404, "text/plain", "not found\n").await;
    };
    if raw_token.is_empty() {
        return write_response(stream, 404, "text/plain", "not found\n").await;
    }
    let Some(token) = crate::subscription_token::decode_path(raw_token) else {
        return write_response(stream, 400, "text/plain", "bad token\n").await;
    };
    if crate::subscription_token::validate(&token).is_err() {
        return write_response(stream, 404, "text/plain", "not found\n").await;
    }
    let redirect_query = match canonical_redirect_query(query) {
        Ok(query) => query,
        Err(()) => return write_response(stream, 400, "text/plain", "bad query\n").await,
    };
    let upstream = {
        let store = handle.lock();
        store.meta("upstream_url")?.unwrap_or_default()
    };
    let wants_file = !redirect_query.is_empty();
    if wants_file && !upstream.is_empty() {
        let Some(upstream) = crate::url_util::validate_public_url(&upstream).ok() else {
            return write_response(stream, 503, "text/plain", "replica upstream invalid\n").await;
        };
        let mut target = crate::subscription_token::url_for_upstream(&upstream, &token);
        if !redirect_query.is_empty() {
            target.push('?');
            target.push_str(&redirect_query);
        }
        if !target
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\r' && byte != b'\n')
        {
            return write_response(stream, 400, "text/plain", "bad redirect\n").await;
        }
        return write_redirect(stream, &target).await;
    }
    let handle = handle.clone();
    let response = match tokio::task::spawn_blocking(move || handle.resolve(&token, now())).await {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => {
            eprintln!("replica render failed: {error:#}");
            return write_response(stream, 503, "text/plain", "replica unavailable\n").await;
        }
        Err(error) => {
            eprintln!("replica render task failed: {error}");
            return write_response(stream, 503, "text/plain", "replica unavailable\n").await;
        }
    };
    match response {
        ReplicaResponse::Html(html) => {
            write_response(stream, 200, "text/html; charset=utf-8", &html).await
        }
        ReplicaResponse::NotFound => write_response(stream, 404, "text/plain", "not found\n").await,
        ReplicaResponse::Unavailable => {
            write_response(stream, 503, "text/plain", "replica unavailable\n").await
        }
    }
}

fn canonical_redirect_query(query: &str) -> Result<String, ()> {
    if query.is_empty() {
        return Ok(String::new());
    }
    if query.len() > 4096 {
        return Err(());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut kept = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (raw_key, raw_value) = part.split_once('=').unwrap_or((part, ""));
        let Some(key) = crate::url_util::decode_query(raw_key) else {
            return Err(());
        };
        if !matches!(key.as_str(), "format" | "inbound" | "node" | "scheme") {
            continue;
        }
        if !seen.insert(key.clone()) {
            return Err(());
        }
        let Some(value) = crate::url_util::decode_query(raw_value) else {
            return Err(());
        };
        if value.is_empty()
            || value.len() > 256
            || value
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(());
        }
        kept.push(format!(
            "{}={}",
            crate::url_util::percent_encode(&key),
            crate::url_util::percent_encode(&value)
        ));
    }
    Ok(kept.join("&"))
}

async fn write_response<S>(
    stream: &mut S,
    status: u16,
    content_type: &str,
    body: &str,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let content_security_policy = if content_type.starts_with("text/html") {
        format!("Content-Security-Policy: {PAGE_CSP}\r\n")
    } else {
        String::new()
    };
    let response = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nVary: Accept, User-Agent\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nPermissions-Policy: camera=(), microphone=(), geolocation=()\r\n{content_security_policy}Connection: close\r\n\r\n{body}",
        status_text(status),
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn write_redirect<S>(stream: &mut S, target: &str) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let response = format!(
        "HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nVary: Accept, User-Agent\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn render_page(
    subscription: &ReplicaSubscription,
    page: Option<&ReplicaPage>,
    template: Option<&ReplicaTemplate>,
    token_path: &str,
    contract: ReplicaContract,
) -> Result<String> {
    let settings = page
        .and_then(|page| serde_json::from_str::<Value>(&page.settings).ok())
        .unwrap_or_else(|| json!({}));
    let name = subscription
        .name
        .clone()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| {
            if subscription.access_group_name.trim().is_empty() {
                format!("Subscription #{}", subscription.subscription_id)
            } else {
                subscription.access_group_name.clone()
            }
        });
    let page_template = template.map(|template| PageTemplateRef {
        id: Some(template.template_id.clone()),
        name: Some(template.name.clone()),
    });
    let context = SubscriptionPageContext {
        subscription_id: subscription.subscription_id,
        user_id: subscription.user_id,
        name: Some(name),
        access_group_id: subscription.access_group_id.clone(),
        access_group_name: (!subscription.access_group_name.is_empty())
            .then(|| subscription.access_group_name.clone()),
        access_group_description: subscription.access_group_description.clone(),
        subscription_url: crate::subscription_token::path(token_path),
        settings,
        page_template,
        live: None,
        replica: true,
        projection_version: contract.protocol_version,
        voucher_state: contract.voucher_state,
    }
    .to_value();
    if let Some(template) = template
        && let Ok(html) = render_template(&template.content, &context)
    {
        return Ok(html);
    }
    Ok(fallback_page(&context))
}

fn fallback_page(context: &Value) -> String {
    let title = context
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("Subscription");
    let description = context
        .get("access_group_description")
        .or_else(|| context.get("description"))
        .and_then(Value::as_str)
        .unwrap_or("");
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title></head><body><h1>{}</h1><p>{}</p></body></html>",
        escape_html(title),
        escape_html(title),
        escape_html(description)
    )
}

fn sha256_file(path: &PathBuf) -> Result<String> {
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

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests;
