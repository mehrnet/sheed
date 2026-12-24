//! SQLite-backed subscription-page replica store and tiny HTTP listener.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::replica::{
    MAX_CHUNK_BYTES, MAX_DELTA_DELETES, MAX_DELTA_PAGES, MAX_DELTA_SUBSCRIPTIONS,
    MAX_DELTA_TEMPLATES, MAX_SNAPSHOT_BYTES, ReplicaChunk, ReplicaChunkOutcome, ReplicaDelta,
    ReplicaError, ReplicaLease, ReplicaManifest, ReplicaPage, ReplicaSubscription, ReplicaTemplate,
    decode_snapshot, token_hash, valid_sha256_hex,
};
use crate::subscription_render::{
    PAGE_CSP, PageTemplateRef, SubscriptionPageContext, escape_html, render_template,
};
use crate::sync::lock_or_recover;
use anyhow::{Context, Result};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const MAX_REQUEST_BYTES: usize = 16 * 1024;
const MAX_CONNECTIONS: usize = 32;

#[derive(Clone)]
pub(crate) struct ReplicaHandle {
    inner: Arc<Mutex<ReplicaStore>>,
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
}

pub(crate) struct ReplicaStore {
    conn: Connection,
    pending: Option<PendingSnapshot>,
    temp_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub(crate) enum ReplicaResponse {
    Html(String),
    NotFound,
    Unavailable,
}

impl ReplicaHandle {
    pub(crate) fn open(path: &PathBuf, temp_dir: PathBuf) -> Result<Self> {
        let store = ReplicaStore::open(path, temp_dir)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(store)),
        })
    }

    pub(crate) fn generation(&self) -> u64 {
        self.lock().generation().unwrap_or(0)
    }

    pub(crate) fn begin(&self, manifest: &ReplicaManifest) -> bool {
        self.lock().begin(manifest).is_ok()
    }

    pub(crate) fn chunk(&self, chunk: &ReplicaChunk) -> ReplicaChunkOutcome {
        let mut store = self.lock();
        match store.chunk(chunk) {
            Ok(true) => ReplicaChunkOutcome::Complete,
            Ok(false) => ReplicaChunkOutcome::Partial,
            Err(_) => {
                if let Some(pending) = store.pending.take() {
                    let _ = fs::remove_file(pending.path);
                }
                ReplicaChunkOutcome::Rejected
            }
        }
    }

    pub(crate) fn delta(&self, delta: &ReplicaDelta) -> bool {
        self.lock().apply_delta(delta).is_ok()
    }

    pub(crate) fn lease(&self, lease: &ReplicaLease) -> bool {
        self.lock().lease(lease).is_ok()
    }

    pub(crate) fn resume(&self) -> Option<(u64, u64)> {
        self.lock().resume()
    }

    pub(crate) fn resolve(&self, token: &str, now: u64) -> Result<ReplicaResponse> {
        self.lock().resolve(token, now)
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
    fn open(path: &PathBuf, temp_dir: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir_all(&temp_dir)?;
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
        Ok(Self {
            conn,
            pending: None,
            temp_dir,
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

    fn begin(&mut self, manifest: &ReplicaManifest) -> Result<()> {
        if manifest.total_bytes == 0 || manifest.total_bytes > MAX_SNAPSHOT_BYTES {
            anyhow::bail!("replica snapshot size is out of range");
        }
        if !valid_sha256_hex(&manifest.sha256) {
            anyhow::bail!("replica snapshot digest is invalid");
        }
        if manifest.resume_offset > manifest.total_bytes {
            anyhow::bail!("replica snapshot resume offset is out of range");
        }
        if manifest.min_generation > manifest.generation
            || manifest.generation < self.generation()?
        {
            anyhow::bail!("replica snapshot generation is stale");
        }
        if let Some(pending) = &self.pending
            && pending.generation == manifest.generation
            && pending.total_bytes == manifest.total_bytes
            && pending.sha256 == manifest.sha256
            && pending.received == manifest.resume_offset
        {
            // Keep the partial file: the panel is resuming this stream.
            return Ok(());
        }
        if manifest.resume_offset != 0 {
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
            generation: manifest.generation,
            total_bytes: manifest.total_bytes,
            sha256: manifest.sha256.clone(),
            received: 0,
            path,
            lease_until: manifest.lease_until,
            upstream_url: manifest.upstream_url.clone(),
            min_generation: manifest.min_generation,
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
        self.apply_snapshot(file, &pending)?;
        let _ = fs::remove_file(&pending.path);
        Ok(true)
    }

    fn apply_snapshot(&mut self, file: File, pending: &PendingSnapshot) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM templates", [])?;
        tx.execute("DELETE FROM pages", [])?;
        tx.execute("DELETE FROM subscriptions", [])?;
        decode_snapshot(file, |record| {
            let result = match record {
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
            };
            result
                .map(|_| ())
                .map_err(|error| ReplicaError::Apply(error.to_string()))
        })
        .map_err(|error| anyhow::anyhow!("{error}"))?;
        set_meta_tx(&tx, "generation", &pending.generation.to_string())?;
        set_meta_tx(&tx, "lease_until", &pending.lease_until.to_string())?;
        set_meta_tx(&tx, "min_generation", &pending.min_generation.to_string())?;
        set_meta_tx(&tx, "upstream_url", &pending.upstream_url)?;
        tx.commit()?;
        Ok(())
    }

    fn apply_delta(&mut self, delta: &ReplicaDelta) -> Result<()> {
        let current_generation = self.generation()?;
        if delta.from_generation != current_generation
            || delta.generation < current_generation
            || delta.min_generation > delta.generation
        {
            anyhow::bail!("replica delta does not follow the current generation");
        }
        if delta.templates.len() > MAX_DELTA_TEMPLATES
            || delta.pages.len() > MAX_DELTA_PAGES
            || delta.subscriptions.len() > MAX_DELTA_SUBSCRIPTIONS
            || delta.deletes.len() > MAX_DELTA_DELETES
        {
            anyhow::bail!("replica delta exceeds manifest limits");
        }
        let tx = self.conn.transaction()?;
        for template in &delta.templates {
            tx.execute(
                "INSERT OR REPLACE INTO templates (template_id, payload) VALUES (?1, ?2)",
                params![template.template_id, postcard::to_stdvec(template)?],
            )?;
        }
        for page in &delta.pages {
            tx.execute(
                "INSERT OR REPLACE INTO pages (user_id, payload) VALUES (?1, ?2)",
                params![i64::try_from(page.user_id)?, postcard::to_stdvec(page)?],
            )?;
        }
        for subscription in &delta.subscriptions {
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
        for subscription_id in &delta.deletes {
            tx.execute(
                "DELETE FROM subscriptions WHERE subscription_id = ?1",
                [i64::try_from(*subscription_id)?],
            )?;
        }
        set_meta_tx(&tx, "generation", &delta.generation.to_string())?;
        set_meta_tx(&tx, "lease_until", &delta.lease_until.to_string())?;
        set_meta_tx(&tx, "min_generation", &delta.min_generation.to_string())?;
        set_meta_tx(&tx, "upstream_url", &delta.upstream_url)?;
        tx.commit()?;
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

    fn resolve(&self, token: &str, now: u64) -> Result<ReplicaResponse> {
        if !self.lease_open(now)? {
            return Ok(ReplicaResponse::Unavailable);
        }
        let hash = token_hash(token);
        let payload: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT payload FROM subscriptions WHERE token_hash = ?1",
                params![hash],
                |row| row.get(0),
            )
            .ok();
        let Some(payload) = payload else {
            return Ok(ReplicaResponse::NotFound);
        };
        let subscription: ReplicaSubscription = postcard::from_bytes(&payload)?;
        let page = self
            .conn
            .query_row(
                "SELECT payload FROM pages WHERE user_id = ?1",
                [i64::try_from(subscription.user_id)?],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .ok()
            .and_then(|bytes| postcard::from_bytes::<ReplicaPage>(&bytes).ok());
        let template = page
            .as_ref()
            .and_then(|page| page.template_id.as_deref())
            .and_then(|template_id| {
                self.conn
                    .query_row(
                        "SELECT payload FROM templates WHERE template_id = ?1",
                        [template_id],
                        |row| row.get::<_, Vec<u8>>(0),
                    )
                    .ok()
            })
            .and_then(|bytes| postcard::from_bytes::<ReplicaTemplate>(&bytes).ok());
        Ok(ReplicaResponse::Html(render_page(
            &subscription,
            page.as_ref(),
            template.as_ref(),
            token,
        )?))
    }
}

pub(crate) async fn serve(handle: ReplicaHandle, listen: String) -> Result<()> {
    let listener = TcpListener::bind(&listen)
        .await
        .with_context(|| format!("binding replica listener {listen}"))?;
    let local = listener.local_addr()?;
    if !local.ip().is_loopback()
        && std::env::var("SHEED_ALLOW_PUBLIC_REPLICA").ok().as_deref() != Some("1")
    {
        anyhow::bail!(
            "refusing non-loopback replica listener {local}; put a TLS proxy in front or set SHEED_ALLOW_PUBLIC_REPLICA=1 explicitly"
        );
    }
    eprintln!("replica page listener on {listen}");
    serve_on(listener, handle).await
}

pub(crate) async fn serve_on(listener: TcpListener, handle: ReplicaHandle) -> Result<()> {
    let limit = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (mut stream, _) = listener.accept().await?;
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let handle = handle.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_connection(&mut stream, handle).await;
        });
    }
}

async fn handle_connection(
    stream: &mut tokio::net::TcpStream,
    handle: ReplicaHandle,
) -> Result<()> {
    let mut buffer = vec![0u8; MAX_REQUEST_BYTES];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer)).await??;
    if read == 0 {
        return Ok(());
    }
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut headers);
    let status = request.parse(&buffer[..read])?;
    if !status.is_complete() {
        return write_response(stream, 400, "text/plain", "bad request\n").await;
    }
    if request.method != Some("GET") {
        return write_response(stream, 405, "text/plain", "method not allowed\n").await;
    }
    let Some(path) = request.path else {
        return write_response(stream, 400, "text/plain", "bad request\n").await;
    };
    if path.len() > MAX_REQUEST_BYTES
        || path.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return write_response(stream, 400, "text/plain", "bad request\n").await;
    }
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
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
        let mut target = crate::subscription_token::url(&upstream, &token);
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
    let response = tokio::task::spawn_blocking(move || handle.resolve(&token, now())).await??;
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
        let Some(key) = crate::url_util::percent_decode(raw_key) else {
            return Err(());
        };
        if !matches!(key.as_str(), "format" | "inbound" | "node" | "scheme") {
            continue;
        }
        if !seen.insert(key.clone()) {
            return Err(());
        }
        let Some(value) = crate::url_util::percent_decode(raw_value) else {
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

async fn write_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    content_type: &str,
    body: &str,
) -> Result<()> {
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

async fn write_redirect(stream: &mut tokio::net::TcpStream, target: &str) -> Result<()> {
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
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn render_page(
    subscription: &ReplicaSubscription,
    page: Option<&ReplicaPage>,
    template: Option<&ReplicaTemplate>,
    token_path: &str,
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
