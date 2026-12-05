//! SQLite-backed subscription-page replica store and tiny HTTP listener.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use minijinja::{AutoEscape, Environment};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sheed_replica::{
    ReplicaChunk, ReplicaDelta, ReplicaError, ReplicaLease, ReplicaManifest, ReplicaPackage,
    ReplicaPage, ReplicaTemplate, decode_snapshot, token_hash,
};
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

    pub(crate) fn chunk(&self, chunk: &ReplicaChunk) -> bool {
        self.lock().chunk(chunk).unwrap_or(false)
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

    pub(crate) fn resolve(
        &self,
        package_id: &str,
        token: &str,
        now: u64,
    ) -> Result<ReplicaResponse> {
        self.lock().resolve(package_id, token, now)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ReplicaStore> {
        self.inner.lock().expect("replica store poisoned")
    }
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
             CREATE TABLE IF NOT EXISTS packages (
                 package_id TEXT PRIMARY KEY,
                 token_hash TEXT NOT NULL UNIQUE,
                 user_id INTEGER NOT NULL,
                 payload BLOB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS packages_user ON packages (user_id);
             CREATE INDEX IF NOT EXISTS packages_hash ON packages (token_hash);",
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

    fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    fn resume(&self) -> Option<(u64, u64)> {
        self.pending
            .as_ref()
            .map(|pending| (pending.generation, pending.received))
    }

    fn begin(&mut self, manifest: &ReplicaManifest) -> Result<()> {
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
            .as_mut()
            .context("no replica snapshot pending")?;
        if chunk.generation != pending.generation || chunk.offset != pending.received {
            anyhow::bail!("replica chunk out of order");
        }
        let mut file = OpenOptions::new().append(true).open(&pending.path)?;
        file.write_all(&chunk.data)?;
        file.sync_data()?;
        pending.received = pending.received.saturating_add(chunk.data.len() as u64);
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
            anyhow::bail!("replica snapshot checksum mismatch");
        }
        let file = File::open(&pending.path)?;
        self.apply_snapshot(file)?;
        let _ = fs::remove_file(&pending.path);
        self.set_meta("generation", &pending.generation.to_string())?;
        self.set_meta("lease_until", &pending.lease_until.to_string())?;
        self.set_meta("min_generation", &pending.min_generation.to_string())?;
        self.set_meta("upstream_url", &pending.upstream_url)?;
        Ok(true)
    }

    fn apply_snapshot(&mut self, file: File) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM templates", [])?;
        tx.execute("DELETE FROM pages", [])?;
        tx.execute("DELETE FROM packages", [])?;
        decode_snapshot(file, |record| {
            let result = match record {
                sheed_replica::SnapshotRecord::Template(template) => tx.execute(
                    "INSERT OR REPLACE INTO templates (template_id, payload) VALUES (?1, ?2)",
                    params![
                        template.template_id,
                        postcard::to_stdvec(&template)
                            .map_err(|error| ReplicaError::Apply(error.to_string()))?
                    ],
                ),
                sheed_replica::SnapshotRecord::Page(page) => tx.execute(
                    "INSERT OR REPLACE INTO pages (user_id, payload) VALUES (?1, ?2)",
                    params![
                        i64::try_from(page.user_id)
                            .map_err(|_| ReplicaError::Apply("user id overflow".into()))?,
                        postcard::to_stdvec(&page)
                            .map_err(|error| ReplicaError::Apply(error.to_string()))?
                    ],
                ),
                sheed_replica::SnapshotRecord::Package(package) => tx.execute(
                    "INSERT OR REPLACE INTO packages (package_id, token_hash, user_id, payload)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        package.package_id,
                        package.token_hash,
                        i64::try_from(package.user_id)
                            .map_err(|_| ReplicaError::Apply("user id overflow".into()))?,
                        postcard::to_stdvec(&package)
                            .map_err(|error| ReplicaError::Apply(error.to_string()))?
                    ],
                ),
            };
            result
                .map(|_| ())
                .map_err(|error| ReplicaError::Apply(error.to_string()))
        })
        .map_err(|error| anyhow::anyhow!("{error}"))?;
        tx.commit()?;
        Ok(())
    }

    fn apply_delta(&mut self, delta: &ReplicaDelta) -> Result<()> {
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
        for package in &delta.packages {
            // A token rotation updates the unique hash under the stable id.
            tx.execute(
                "DELETE FROM packages WHERE token_hash = ?1 AND package_id <> ?2",
                params![package.token_hash, package.package_id],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO packages (package_id, token_hash, user_id, payload)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    package.package_id,
                    package.token_hash,
                    i64::try_from(package.user_id)?,
                    postcard::to_stdvec(package)?
                ],
            )?;
        }
        for package_id in &delta.deletes {
            tx.execute("DELETE FROM packages WHERE package_id = ?1", [package_id])?;
        }
        tx.commit()?;
        self.set_meta("generation", &delta.generation.to_string())?;
        self.set_meta("lease_until", &delta.lease_until.to_string())?;
        self.set_meta("min_generation", &delta.min_generation.to_string())?;
        self.set_meta("upstream_url", &delta.upstream_url)?;
        Ok(())
    }

    fn lease(&self, lease: &ReplicaLease) -> Result<()> {
        self.set_meta("generation", &lease.generation.to_string())?;
        self.set_meta("lease_until", &lease.lease_until.to_string())?;
        self.set_meta("min_generation", &lease.min_generation.to_string())?;
        self.set_meta("upstream_url", &lease.upstream_url)?;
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

    fn resolve(&self, package_id: &str, token: &str, now: u64) -> Result<ReplicaResponse> {
        if !self.lease_open(now)? {
            return Ok(ReplicaResponse::Unavailable);
        }
        let hash = token_hash(token);
        let payload: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT payload FROM packages WHERE token_hash = ?1 AND package_id = ?2",
                params![hash, package_id],
                |row| row.get(0),
            )
            .ok();
        let Some(payload) = payload else {
            return Ok(ReplicaResponse::NotFound);
        };
        let package: ReplicaPackage = postcard::from_bytes(&payload)?;
        let mut packages = Vec::new();
        let mut statement = self
            .conn
            .prepare("SELECT payload FROM packages WHERE user_id = ?1 ORDER BY package_id")?;
        let rows = statement.query_map([i64::try_from(package.user_id)?], |row| {
            row.get::<_, Vec<u8>>(0)
        })?;
        for row in rows {
            if let Ok(package) = postcard::from_bytes::<ReplicaPackage>(&row?) {
                packages.push(package);
            }
        }
        let page = self
            .conn
            .query_row(
                "SELECT payload FROM pages WHERE user_id = ?1",
                [i64::try_from(package.user_id)?],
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
            &package,
            &packages,
            page.as_ref(),
            template.as_ref(),
            &self.meta("upstream_url")?.unwrap_or_default(),
            package_id,
            token,
        )?))
    }
}

pub(crate) async fn serve(handle: ReplicaHandle, listen: String) -> Result<()> {
    let listener = TcpListener::bind(&listen)
        .await
        .with_context(|| format!("binding replica listener {listen}"))?;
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
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    if path == "/healthz" {
        return write_response(stream, 200, "text/plain", "ok\n").await;
    }
    let Some(rest) = path.strip_prefix("/sub/") else {
        return write_response(stream, 404, "text/plain", "not found\n").await;
    };
    let Some((package_id, token)) = rest.split_once('/') else {
        return write_response(stream, 404, "text/plain", "not found\n").await;
    };
    if package_id.is_empty() || token.is_empty() || token.contains('/') {
        return write_response(stream, 404, "text/plain", "not found\n").await;
    }
    let upstream = {
        let store = handle.lock();
        store.meta("upstream_url")?.unwrap_or_default()
    };
    let wants_file = query.split('&').any(|part| {
        let key = part.split('=').next().unwrap_or_default();
        matches!(key, "format" | "inbound" | "node" | "scheme")
    });
    if wants_file && !upstream.is_empty() {
        let target = format!(
            "{}/sub/{package_id}/{token}{}",
            upstream.trim_end_matches('/'),
            if query.is_empty() {
                String::new()
            } else {
                format!("?{query}")
            }
        );
        return write_redirect(stream, &target).await;
    }
    let handle = handle.clone();
    let package_id = package_id.to_owned();
    let token = token.to_owned();
    let response =
        tokio::task::spawn_blocking(move || handle.resolve(&package_id, &token, now())).await??;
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

async fn write_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    content_type: &str,
    body: &str,
) -> Result<()> {
    let response = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{body}",
        status_text(status),
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn write_redirect(stream: &mut tokio::net::TcpStream, target: &str) -> Result<()> {
    let response = format!(
        "HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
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
    package: &ReplicaPackage,
    packages: &[ReplicaPackage],
    page: Option<&ReplicaPage>,
    template: Option<&ReplicaTemplate>,
    upstream: &str,
    package_id: &str,
    token: &str,
) -> Result<String> {
    let settings = page
        .and_then(|page| serde_json::from_str::<Value>(&page.settings).ok())
        .unwrap_or_else(|| json!({}));
    let base = upstream.trim_end_matches('/');
    let cards = packages
        .iter()
        .map(|item| {
            let url = if item.package_id == package_id {
                Value::String(format!("{base}/sub/{}/{}", item.package_id, token))
            } else {
                Value::Null
            };
            json!({
                "channel_id": item.subscription_id,
                "channel_name": item.subscription_name,
                "package_id": item.package_id,
                "subscription_url": url,
                "template_id": Value::Null,
                "name": item.name,
                "description": item.description,
                "quota_gb": item.quota_gb,
                "duration_h": item.duration_h,
                "device_limit": item.device_limit,
                "burnable": item.burnable,
                "created_at": item.created_at,
                "revoked": false,
                "active": true,
                "total_bytes": Value::Null,
                "remaining_bytes": Value::Null,
                "overage_bytes": Value::Null,
                "net_remaining_bytes": Value::Null,
                "used_bytes": Value::Null,
                "expires_at": Value::Null,
                "profiles": [],
                "quotas": []
            })
        })
        .collect::<Vec<_>>();
    let context = json!({
        "subscription_id": package.subscription_id,
        "user_id": package.user_id,
        "package_id": package_id,
        "name": package.subscription_name.clone().unwrap_or_else(|| package.name.clone()),
        "subscription_url": format!("{base}/sub/{package_id}/{token}"),
        "settings": settings,
        "page_template": {
            "id": template.map(|template| template.template_id.clone()),
            "name": template.map(|template| template.name.clone()),
        },
        "packages": cards,
        "replica": true,
    });
    if let Some(template) = template
        && let Ok(html) = render_template(&template.content, &context)
    {
        return Ok(html);
    }
    Ok(fallback_page(&context))
}

fn render_template(content: &str, context: &Value) -> Result<String, String> {
    let mut environment = Environment::new();
    environment.set_auto_escape_callback(|name| {
        if name.ends_with(".html") {
            AutoEscape::Html
        } else {
            AutoEscape::None
        }
    });
    environment
        .add_template_owned("page.html", content.to_owned())
        .map_err(|error| error.to_string())?;
    environment
        .get_template("page.html")
        .map_err(|error| error.to_string())?
        .render(context)
        .map_err(|error| error.to_string())
}

fn fallback_page(context: &Value) -> String {
    let title = context
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("Subscription");
    let mut cards = String::new();
    if let Some(packages) = context.get("packages").and_then(Value::as_array) {
        for package in packages {
            let name = package.get("name").and_then(Value::as_str).unwrap_or("");
            let description = package
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            let url = package
                .get("subscription_url")
                .and_then(Value::as_str)
                .unwrap_or("");
            if url.is_empty() {
                cards.push_str(&format!(
                    "<li><strong>{}</strong><br>{}</li>",
                    escape_html(name),
                    escape_html(description)
                ));
            } else {
                cards.push_str(&format!(
                    "<li><strong>{}</strong><br>{}<br><a href=\"{}\">{}</a></li>",
                    escape_html(name),
                    escape_html(description),
                    escape_html(url),
                    escape_html(url)
                ));
            }
        }
    }
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title></head><body><h1>{}</h1><ul>{}</ul></body></html>",
        escape_html(title),
        escape_html(title),
        cards
    )
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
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
mod tests {
    use super::*;
    use std::path::Path;

    fn handle(tag: &str) -> (tempfile::TempDir, ReplicaHandle) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("replica-{tag}.db"));
        let handle = ReplicaHandle::open(&path, dir.path().to_path_buf()).unwrap();
        (dir, handle)
    }

    fn package(id: &str, token: &str, user_id: u64) -> ReplicaPackage {
        ReplicaPackage {
            package_id: id.into(),
            token_hash: token_hash(token),
            subscription_id: user_id,
            user_id,
            subscription_name: Some("sub".into()),
            name: format!("Package {id}"),
            description: "desc".into(),
            quota_gb: 10,
            duration_h: 720,
            device_limit: 2,
            burnable: true,
            created_at: 1,
        }
    }

    fn install(handle: &ReplicaHandle, projection: &sheed_replica::ReplicaProjection, lease: u64) {
        let payload = sheed_replica::encode_snapshot(projection).unwrap();
        let manifest = ReplicaManifest {
            generation: projection.generation,
            total_bytes: payload.len() as u64,
            sha256: sheed_replica::sha256_hex(&payload),
            lease_until: lease,
            upstream_url: "https://panel.example".into(),
            min_generation: projection.generation,
            resume_offset: 0,
        };
        assert!(handle.begin(&manifest));
        for (index, chunk) in payload.chunks(sheed_replica::MAX_CHUNK_BYTES).enumerate() {
            let offset = index * sheed_replica::MAX_CHUNK_BYTES;
            let complete = handle.chunk(&ReplicaChunk {
                generation: projection.generation,
                offset: offset as u64,
                data: chunk.to_vec(),
            });
            if offset + chunk.len() == payload.len() {
                assert!(complete);
            }
        }
    }

    fn projection(generation: u64) -> sheed_replica::ReplicaProjection {
        sheed_replica::ReplicaProjection {
            generation,
            templates: vec![ReplicaTemplate {
                template_id: "t1".into(),
                name: "Default".into(),
                content: "<h1>{{ name }}</h1>{% for package in packages %}<p>{{ package.name }}</p>{% endfor %}".into(),
                enabled: true,
            }],
            pages: vec![ReplicaPage {
                user_id: 7,
                template_id: Some("t1".into()),
                settings: r#"{"title":"Replica"}"#.into(),
            }],
            packages: vec![package("p1", "token-one", 7)],
        }
    }

    #[test]
    fn snapshot_lookup_and_lease_floor() {
        let (_dir, handle) = handle("lookup");
        install(&handle, &projection(5), 1_000);
        match handle.resolve("p1", "token-one", 500).unwrap() {
            ReplicaResponse::Html(html) => {
                assert!(html.contains("Package p1"));
                assert!(html.contains("sub"));
            }
            other => panic!("unexpected response: {other:?}"),
        }
        assert!(matches!(
            handle.resolve("p1", "wrong", 500).unwrap(),
            ReplicaResponse::NotFound
        ));
        assert!(matches!(
            handle.resolve("p1", "token-one", 2_000).unwrap(),
            ReplicaResponse::Unavailable
        ));
    }

    #[test]
    fn token_rotation_and_revocation_apply_as_deltas() {
        let (_dir, handle) = handle("delta");
        install(&handle, &projection(5), 1_000);
        let rotated = package("p1", "token-two", 7);
        assert!(handle.delta(&ReplicaDelta {
            from_generation: 5,
            generation: 6,
            templates: Vec::new(),
            pages: Vec::new(),
            packages: vec![rotated],
            deletes: Vec::new(),
            lease_until: 1_000,
            upstream_url: "https://panel.example".into(),
            min_generation: 6,
        }));
        assert!(matches!(
            handle.resolve("p1", "token-one", 500).unwrap(),
            ReplicaResponse::NotFound
        ));
        assert!(matches!(
            handle.resolve("p1", "token-two", 500).unwrap(),
            ReplicaResponse::Html(_)
        ));
        assert!(handle.delta(&ReplicaDelta {
            from_generation: 6,
            generation: 7,
            templates: Vec::new(),
            pages: Vec::new(),
            packages: Vec::new(),
            deletes: vec!["p1".into()],
            lease_until: 1_000,
            upstream_url: "https://panel.example".into(),
            min_generation: 7,
        }));
        assert!(matches!(
            handle.resolve("p1", "token-two", 500).unwrap(),
            ReplicaResponse::NotFound
        ));
    }

    #[test]
    fn hundred_thousand_package_snapshot_applies_in_batches() {
        let (_dir, handle) = handle("dense");
        let packages = (0..100_000)
            .map(|index| {
                package(
                    &format!("p{index}"),
                    &format!("token-{index}"),
                    index as u64 + 1,
                )
            })
            .collect();
        let projection = sheed_replica::ReplicaProjection {
            generation: 9,
            templates: Vec::new(),
            pages: Vec::new(),
            packages,
        };
        install(&handle, &projection, 10_000);
        let count: i64 = handle
            .lock()
            .conn
            .query_row("SELECT count(*) FROM packages", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 100_000);
    }

    #[test]
    fn fallback_page_escapes_package_metadata() {
        let mut package = package("p1", "token", 7);
        package.name = "<script>alert(1)</script>".into();
        let html = fallback_page(&json!({
            "name": "<unsafe>",
            "packages": [{
                "name": package.name,
                "description": "",
                "subscription_url": "/sub/p1/token"
            }]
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
        let response = http_get(address, "/sub/p1/token-one").await;
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(response.contains("Package p1"));
        let redirect = http_get(address, "/sub/p1/token-one?format=wireguard").await;
        assert!(redirect.starts_with("HTTP/1.1 302"));
        assert!(
            redirect.contains("Location: https://panel.example/sub/p1/token-one?format=wireguard")
        );
        let missing = http_get(address, "/sub/p1/wrong").await;
        assert!(missing.starts_with("HTTP/1.1 404"));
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
        let payload = sheed_replica::encode_snapshot(&projection).unwrap();
        let sha256 = sheed_replica::sha256_hex(&payload);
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
        assert!(!handle.chunk(&ReplicaChunk {
            generation: 11,
            offset: 0,
            data: payload[..split].to_vec(),
        }));
        assert_eq!(handle.resume(), Some((11, split as u64)));
        let resumed = ReplicaManifest {
            resume_offset: split as u64,
            ..manifest
        };
        assert!(handle.begin(&resumed));
        assert!(handle.chunk(&ReplicaChunk {
            generation: 11,
            offset: split as u64,
            data: payload[split..].to_vec(),
        }));
        assert!(matches!(
            handle.resolve("p1", "token-one", 500).unwrap(),
            ReplicaResponse::Html(_)
        ));
    }
}
