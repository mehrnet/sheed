//! Node runtime: dial the owning panel and run the control loop.
//!
//! The node has no panel API, no login, and no authoritative user store. It
//! connects to the panel over mTLS, receives assignments/snapshots, and reports
//! usage. The actual data-plane meter and throttle sink will be replaced by
//! Xray/WireGuard adapters; the transport and session logic are already real.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use serde_json::json;
use sheed_control::node::NodeToken;
use sheed_control::{
    LogSink, NodeConfig, NodeError, NodeLogEntry, NodeSession, NoopMeter, ThrottleSink,
    run_node_forever_with_logs, unix_time_ms,
};
use sheed_transport::{client_config, connect_tls};

use crate::config::{NodeInstance, control_address};

pub async fn run(instance: NodeInstance) -> Result<()> {
    let node = instance.config.node.clone();
    let node_id = node
        .id
        .context("node.id is not configured; run `sheed-node init`")?;
    let token = instance.read_token()?;

    let (address, host) = control_address(&instance.config.panel.control)?;
    let address = address.to_owned();
    let server_name = if instance.config.panel.server_name.trim().is_empty() {
        host
    } else {
        instance.config.panel.server_name.clone()
    };

    let ca = read(&instance.ca_path(), "CA certificate")?;
    let cert = read(&instance.cert_path(), "node certificate")?;
    let key = read(&instance.key_path(), "node private key")?;
    let tls = client_config(&cert, &key, &ca).context("building node TLS config")?;

    let mut config = NodeConfig::new(node_id);
    config.auth_token = NodeToken::new(token);
    config.report_interval_ms = node.report_interval_ms;
    config.heartbeat_interval_ms = node.heartbeat_interval_ms;
    config.software_version = format!("sheed-node/{}", env!("CARGO_PKG_VERSION"));
    let mut session = NodeSession::new(config, 0)?;

    // The Xray/WireGuard meter and throttle adapter replace these two values.
    // For now the node proves the control link and logs assignment changes.
    let mut meter = NoopMeter;
    let log_path = instance.root.join("logs").join("node.jsonl");
    if let Some(parent) = log_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let mut logs = LogBuffer::new(log_path);
    let mut sink = LoggingSink::new(logs.clone());
    logs.log(
        "info",
        format!("node runtime starting for {}", node.name),
        json!({ "node_id": node_id.to_string(), "control": address }),
    );
    let _pid = PidGuard::create(&instance)?;

    eprintln!(
        "sheed-node {} (node {node_id}) connecting to {address}",
        node.name
    );
    let connect = move || {
        let tls = tls.clone();
        let address = address.clone();
        let server_name = server_name.clone();
        async move {
            connect_tls(address, &server_name, tls)
                .await
                .map_err(|error| NodeError::Transport(error.to_string()))
        }
    };

    tokio::select! {
        result = run_node_forever_with_logs(connect, &mut session, &mut meter, &mut sink, &mut logs) => {
            result.context("node control loop")?;
        }
        _ = shutdown_signal() => {
            logs.log("info", "node runtime shutting down", json!({}));
            eprintln!("sheed-node shutting down");
        }
    }
    Ok(())
}

#[derive(Clone)]
struct LogBuffer {
    inner: Arc<Mutex<LogBufferInner>>,
}

struct LogBufferInner {
    path: PathBuf,
    entries: Vec<NodeLogEntry>,
}

impl LogBuffer {
    fn new(path: PathBuf) -> Self {
        Self {
            inner: Arc::new(Mutex::new(LogBufferInner {
                path,
                entries: Vec::new(),
            })),
        }
    }

    fn log(&mut self, level: &str, message: impl Into<String>, context: serde_json::Value) {
        self.record(NodeLogEntry {
            level: level.to_owned(),
            message: message.into(),
            context: Some(context.to_string()),
        });
    }
}

impl LogSink for LogBuffer {
    fn drain(&mut self) -> Vec<NodeLogEntry> {
        let mut inner = self.inner.lock().expect("node log buffer poisoned");
        std::mem::take(&mut inner.entries)
    }

    fn record(&mut self, entry: NodeLogEntry) {
        let context = entry
            .context
            .as_ref()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
        let record = json!({
            "at": unix_time_ms(),
            "level": &entry.level,
            "message": &entry.message,
            "context": context,
        });
        let mut inner = self.inner.lock().expect("node log buffer poisoned");
        inner.entries.push(entry);
        if inner.entries.len() > 128 {
            inner.entries.remove(0);
        }
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&inner.path)
        {
            let _ = writeln!(file, "{record}");
        }
    }
}

struct LoggingSink {
    last: BTreeMap<u64, (u64, bool)>,
    logs: LogBuffer,
}

impl LoggingSink {
    fn new(logs: LogBuffer) -> Self {
        Self {
            last: BTreeMap::new(),
            logs,
        }
    }
}

impl ThrottleSink for LoggingSink {
    fn apply(&mut self, subscription_id: u64, rate_bps: u64, enabled: bool) {
        let next = (rate_bps, enabled);
        if self.last.get(&subscription_id) != Some(&next) {
            self.logs.log(
                "info",
                format!("node assignment {subscription_id}: rate={rate_bps} enabled={enabled}"),
                json!({
                    "subscription_id": subscription_id,
                    "rate_bps": rate_bps,
                    "enabled": enabled,
                }),
            );
            eprintln!("node assignment {subscription_id}: rate={rate_bps} enabled={enabled}");
            self.last.insert(subscription_id, next);
        }
    }
}

fn read(path: &std::path::Path, label: &str) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("reading {label} {}", path.display()))
}

/// True when a pid file points at a live process.
pub fn running_pid(instance: &NodeInstance) -> Option<u32> {
    let text = std::fs::read_to_string(instance.pid_path()).ok()?;
    let pid: u32 = text.trim().parse().ok()?;
    if process_alive(pid) { Some(pid) } else { None }
}

#[cfg(target_os = "linux")]
fn process_alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

#[cfg(not(target_os = "linux"))]
fn process_alive(_pid: u32) -> bool {
    false
}

struct PidGuard {
    path: PathBuf,
}

impl PidGuard {
    fn create(instance: &NodeInstance) -> Result<Self> {
        let path = instance.pid_path();
        std::fs::write(&path, format!("{}\n", std::process::id()))
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(Self { path })
    }
}

impl Drop for PidGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = match signal(SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = terminate.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
