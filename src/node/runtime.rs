//! Node runtime: dial the owning panel and run the control loop.
//!
//! The node has no panel API, no login, and no authoritative user store. It
//! connects to the panel over mTLS, receives assignments/snapshots, and reports
//! usage. The actual data-plane meter and throttle sink will be replaced by
//! WireGuard/OpenVPN adapters; the transport and session logic are already real.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::time::MissedTickBehavior;

use crate::control::node::NodeToken;
use crate::control::ws_bridge::{ChannelStream, websocket_bridge};
use crate::control::{
    InboundSet, Meter, NodeConfig, NodeError, NodeMetrics, NodePolicy, NodeSession, ThrottleSink,
    run_node_connection_with_state, run_node_forever_with_state, unix_time_ms,
};
use crate::transport::{TlsAcceptor, client_config, connect_tls};
use anyhow::{Context, Result};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::time::{Duration, timeout};
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

use crate::node::config::{DataPlaneKind, NodeInstance, control_address};
use crate::node::executor::NodeExecutor;
use crate::node::log_spool::LogSpool;
use crate::node::meter::{CompositeMeter, KernelMeter};
use crate::node::replica::ReplicaHandle;
use crate::node::session_store::SessionStore;
use crate::node::shadowsocks_stats::SharedUsage;
use crate::node::state::{NodeStateTracker, detect};
use crate::node::updater::{self, NodeUpdateRuntime};

/// Select the executor-owned usage maps that feed the billing meter.
///
/// WireGuard and OpenVPN share one listener per egress group, so their kernel
/// marks are group-level and cannot attribute bytes to a subscription. Their
/// usage comes from peer dumps and status files instead. Native proxy usage is
/// likewise per-session. AmneziaWG keeps per-subscription kernel marks and must
/// not be added here or it would be billed twice.
fn executor_usage(
    kinds: &[DataPlaneKind],
    tunnel: Option<SharedUsage>,
    proxy: Option<SharedUsage>,
) -> Vec<SharedUsage> {
    let mut usage = Vec::new();
    if kinds
        .iter()
        .any(|kind| matches!(kind, DataPlaneKind::Wireguard | DataPlaneKind::Openvpn))
        && let Some(tunnel) = tunnel
    {
        usage.push(tunnel);
    }
    if kinds.contains(&DataPlaneKind::Proxy)
        && let Some(proxy) = proxy
    {
        usage.push(proxy);
    }
    usage
}

pub async fn run(instance: NodeInstance) -> Result<()> {
    instance.config.subscription_replica.validate()?;
    updater::startup_exec_if_pending(&instance).await?;
    updater::spawn_confirm_running(instance.clone());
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
    config.software_version = format!(
        "sheed-node/{}{}{}{}{}",
        crate::update::VERSION,
        crate::control::LOG_INGEST_FEATURE,
        crate::control::LEASE_FEATURE,
        crate::control::OBSERVATION_FEATURE,
        crate::control::UPDATE_FEATURE
    );
    if instance.config.subscription_replica.enabled {
        config
            .software_version
            .push_str(crate::replica::REPLICA_LEGACY_FEATURE);
        config
            .software_version
            .push_str(crate::replica::REPLICA_FEATURE);
    }
    let mut session = NodeSession::new(config, 0)?;

    let log_path = instance.root.join("logs").join("node.jsonl");
    if let Some(parent) = log_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let mut logs = LogSpool::new(log_path, node_id);
    let mut session_store = SessionStore::open(instance.session_state_path());
    let replica = if instance.config.subscription_replica.enabled {
        Some(ReplicaHandle::open(
            &instance.replica_db_path(),
            instance.state_dir(),
        )?)
    } else {
        None
    };
    let replica_tls = if replica.is_some() {
        match instance.replica_tls_paths()? {
            Some((cert_path, key_path, client_ca_path)) => {
                let cert = read(&cert_path, "replica TLS certificate")?;
                let key = read(&key_path, "replica TLS private key")?;
                let config = match client_ca_path {
                    Some(ca_path) => {
                        let ca = read(&ca_path, "replica client CA certificate")?;
                        crate::transport::server_config(&cert, &key, &ca)
                            .context("building replica mTLS server config")?
                    }
                    None => crate::transport::server_config_no_client(&cert, &key)
                        .context("building replica TLS server config")?,
                };
                Some(config)
            }
            None => None,
        }
    } else {
        None
    };
    let executor = NodeExecutor::new(&instance, node_id)?;
    let observation_tracker = executor
        .as_ref()
        .and_then(NodeExecutor::observation_tracker);
    // Usage comes from the same nftables counters that drive live metrics.
    let kernel = executor
        .as_ref()
        .and_then(NodeExecutor::meter_routes)
        .map(KernelMeter::new)
        .unwrap_or_else(KernelMeter::disabled);
    // Shadowsocks and Hysteria 2 serve every user on one port, so their
    // per-user bytes come from the core's own stats API, not kernel marks.
    let kinds = instance.config.data_plane.effective_kinds();
    let mut extra_usage = Vec::new();
    if instance.config.data_plane.apply && kinds.contains(&DataPlaneKind::Shadowsocks) {
        let usage = crate::node::shadowsocks_stats::shared_usage();
        tokio::spawn(crate::node::shadowsocks_stats::run(
            instance.clone(),
            usage.clone(),
        ));
        extra_usage.push(usage);
    }
    if instance.config.data_plane.apply && kinds.contains(&DataPlaneKind::Hysteria2) {
        let usage = crate::node::shadowsocks_stats::shared_usage();
        tokio::spawn(crate::node::hysteria2_stats::run(
            instance.clone(),
            usage.clone(),
            observation_tracker.clone(),
        ));
        extra_usage.push(usage);
    }
    if instance.config.data_plane.apply && kinds.contains(&DataPlaneKind::Trojan) {
        let usage = crate::node::shadowsocks_stats::shared_usage();
        tokio::spawn(crate::node::trojan_stats::run(
            instance.clone(),
            usage.clone(),
        ));
        extra_usage.push(usage);
    }
    if instance.config.data_plane.apply && kinds.contains(&DataPlaneKind::Xray) {
        let usage = crate::node::shadowsocks_stats::shared_usage();
        tokio::spawn(crate::node::xray_stats::run(
            instance.clone(),
            usage.clone(),
        ));
        extra_usage.push(usage);
    }
    extra_usage.extend(executor_usage(
        &kinds,
        executor.as_ref().and_then(NodeExecutor::tunnel_usage),
        executor.as_ref().and_then(NodeExecutor::proxy_usage),
    ));
    let mut meter = CompositeMeter::new(kernel, extra_usage);
    if let Some(executor) = &executor
        && let Some(state) = executor.last_good()
    {
        logs.log(
            "info",
            format!(
                "loaded last-good data-plane state generation {} with {} assignment(s)",
                state.generation,
                state.assignments.len()
            ),
            json!({
                "generation": state.generation,
                "assignments": state.assignments.len(),
            }),
        );
    }
    let state = NodeStateTracker::new(node_id, detect(&instance));
    let update_runtime = NodeUpdateRuntime::new(&instance);
    let mut sink = LoggingSink::new(
        logs.clone(),
        executor,
        state,
        replica.clone(),
        Some(update_runtime),
    );
    if let Some(replica) = replica.clone() {
        let listen = instance.config.subscription_replica.listen.clone();
        logs.log(
            "info",
            format!("subscription replica listener on {listen}"),
            json!({ "listen": listen }),
        );
        tokio::spawn(async move {
            if let Err(error) = crate::node::replica::serve(replica, listen, replica_tls).await {
                eprintln!("replica listener stopped: {error:#}");
            }
        });
    }
    if let Some(saved) = session_store.loaded().cloned() {
        match session.restore_state(saved) {
            Ok(()) => {
                session.reapply_restored(&mut sink, unix_time_ms());
                logs.log(
                    "info",
                    format!(
                        "restored {} offline subscription state(s)",
                        session.assignment_count()
                    ),
                    json!({ "assignments": session.assignment_count() }),
                );
            }
            Err(error) => logs.log(
                "warn",
                format!("ignoring persisted session state: {error}"),
                json!({ "node_id": node_id.to_string() }),
            ),
        }
    }
    logs.log(
        "info",
        format!("node runtime starting for {}", node.name),
        json!({ "node_id": node_id.to_string(), "control": address }),
    );
    let _pid = PidGuard::create(&instance)?;

    if !instance.config.panel.listen.trim().is_empty() {
        eprintln!(
            "sheed-node {} (node {node_id}) listening for panel on {}",
            node.name, instance.config.panel.listen
        );
        logs.log(
            "info",
            format!(
                "node reverse control listening on {}",
                instance.config.panel.listen
            ),
            json!({ "node_id": node_id.to_string(), "listen": instance.config.panel.listen }),
        );
        let result = run_reverse_listener(
            instance,
            node_id,
            &mut session,
            &mut meter,
            &mut sink,
            &mut logs,
            &mut session_store,
        )
        .await;
        session_store.save_now(&session.export_state(unix_time_ms()));
        return result;
    }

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

    let result = tokio::select! {
        result = run_node_forever_with_state(
            connect,
            &mut session,
            &mut meter,
            &mut sink,
            &mut logs,
            &mut session_store,
        ) => result.context("node control loop"),
        _ = shutdown_signal() => {
            logs.log("info", "node runtime shutting down", json!({}));
            eprintln!("sheed-node shutting down");
            Ok(())
        }
    };
    session_store.save_now(&session.export_state(unix_time_ms()));
    result
}

fn spawn_accepted_panel(
    accepted: std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)>,
    acceptor: &TlsAcceptor,
    token: &str,
    ready_tx: &tokio::sync::mpsc::Sender<(std::net::SocketAddr, ChannelStream)>,
    handshake_limit: &Arc<tokio::sync::Semaphore>,
) {
    match accepted {
        Ok((tcp, peer)) => match handshake_limit.clone().try_acquire_owned() {
            Ok(permit) => spawn_handshake(
                tcp,
                peer,
                acceptor.clone(),
                token.to_owned(),
                ready_tx.clone(),
                permit,
            ),
            Err(_) => {
                eprintln!("dropping panel connection from {peer}: too many pending handshakes")
            }
        },
        Err(error) => eprintln!("accepting panel connection: {error}"),
    }
}

fn drain_latest_ready(
    first: (std::net::SocketAddr, ChannelStream),
    ready_rx: &mut tokio::sync::mpsc::Receiver<(std::net::SocketAddr, ChannelStream)>,
) -> (std::net::SocketAddr, ChannelStream) {
    let mut latest = first;
    while let Ok(next) = ready_rx.try_recv() {
        // Dropping the older stream closes its socket instead of leaving a
        // half-open handshake behind.
        latest = next;
    }
    latest
}

async fn run_reverse_listener<M: Meter + Send + 'static>(
    instance: NodeInstance,
    node_id: crate::id::Id,
    session: &mut NodeSession,
    meter: &mut M,
    sink: &mut LoggingSink,
    logs: &mut LogSpool,
    session_store: &mut SessionStore,
) -> Result<()> {
    let cert = read(&instance.cert_path(), "node certificate")?;
    let key = read(&instance.key_path(), "node private key")?;
    let ca = read(&instance.ca_path(), "panel CA certificate")?;
    // The panel's reverse client certificate must be signed by the same CA the
    // node trusts for the panel control certificate, in addition to the
    // per-node reverse bearer token.
    let server = crate::transport::server_config(&cert, &key, &ca)
        .context("building node reverse mTLS server config")?;
    let acceptor = TlsAcceptor::from(server);
    let listener = TcpListener::bind(&instance.config.panel.listen)
        .await
        .with_context(|| format!("binding {}", instance.config.panel.listen))?;
    let token = instance.config.panel.reverse_token.clone();
    if token.is_empty()
        || token.len() > 512
        || token
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        anyhow::bail!("panel.reverse_token must be set when panel.listen is enabled");
    }
    let (ready_tx, mut ready_rx) =
        tokio::sync::mpsc::channel::<(std::net::SocketAddr, ChannelStream)>(8);
    // Bound concurrent handshakes so a flood cannot spawn unbounded tasks.
    let handshake_limit = Arc::new(tokio::sync::Semaphore::new(16));
    let mut shutdown = std::pin::pin!(shutdown_signal());
    let mut pending: Option<(std::net::SocketAddr, ChannelStream)> = None;
    let tick_interval = Duration::from_millis(u64::from(session.tick_interval_ms()));
    let mut ticker = tokio::time::interval(tick_interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        if pending.is_none() {
            tokio::select! {
                accepted = listener.accept() => {
                    spawn_accepted_panel(accepted, &acceptor, &token, &ready_tx, &handshake_limit);
                }
                ready = ready_rx.recv() => match ready {
                    Some(value) => pending = Some(drain_latest_ready(value, &mut ready_rx)),
                    None => break,
                },
                _ = ticker.tick() => {
                    let now = unix_time_ms();
                    let _ = session.on_tick(now, meter, sink);
                    session_store.save(&session.export_state(now));
                }
                _ = &mut shutdown => break,
            }
            continue;
        }
        let Some((peer, stream)) = pending.take() else {
            continue;
        };
        logs.log(
            "info",
            format!("panel control connected from {peer}"),
            json!({ "peer": peer.to_string(), "node_id": node_id.to_string() }),
        );
        let epoch = session.epoch().wrapping_add(1);
        session.begin_session(epoch, unix_time_ms());
        let mut replaced = None;
        let mut channel_closed = false;
        let mut shutdown_requested = false;
        let result = {
            let running =
                run_node_connection_with_state(stream, session, meter, sink, logs, session_store);
            tokio::pin!(running);
            loop {
                tokio::select! {
                    result = &mut running => break result,
                    ready = ready_rx.recv() => {
                        // A newer panel connection supersedes this one. Keep
                        // accepting while active so a reconnecting panel can
                        // preempt a half-open session behind a proxy.
                        match ready {
                            Some(value) => replaced = Some(value),
                            None => channel_closed = true,
                        }
                        break Ok(());
                    }
                    accepted = listener.accept(), if replaced.is_none() && !shutdown_requested => {
                        spawn_accepted_panel(accepted, &acceptor, &token, &ready_tx, &handshake_limit);
                    }
                    _ = &mut shutdown => {
                        shutdown_requested = true;
                        break Ok(());
                    }
                }
            }
        };
        // Cancelling the running future on preemption skips its own cleanup;
        // flush any deferred data-plane writes and persist local state.
        crate::control::ThrottleSink::assignments_end(sink);
        if let Some((peer, _)) = &replaced {
            logs.log(
                "info",
                format!("panel control session replaced by {peer}"),
                json!({ "peer": peer.to_string(), "node_id": node_id.to_string() }),
            );
        }
        if let Err(error) = result {
            logs.log(
                "warn",
                format!("panel control connection ended: {error}"),
                json!({ "node_id": node_id.to_string() }),
            );
        }
        session_store.save(&session.export_state(unix_time_ms()));
        if let Some(next) = replaced {
            pending = Some(drain_latest_ready(next, &mut ready_rx));
        }
        if channel_closed || shutdown_requested {
            break;
        }
    }
    Ok(())
}

// tungstenite fixes the WebSocket handshake callback error type to
// `Response<Option<String>>`, so the large-error lint is unavoidable here.
#[allow(clippy::result_large_err)]
fn spawn_handshake(
    tcp: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    acceptor: TlsAcceptor,
    token: String,
    ready_tx: tokio::sync::mpsc::Sender<(std::net::SocketAddr, ChannelStream)>,
    permit: tokio::sync::OwnedSemaphorePermit,
) {
    tokio::spawn(async move {
        let tls = match timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                eprintln!("panel TLS handshake from {peer} failed: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                return;
            }
            Err(_) => {
                eprintln!("panel TLS handshake from {peer} timed out");
                return;
            }
        };
        let ws = timeout(
            Duration::from_secs(10),
            accept_hdr_async(tls, move |request: &Request, response: Response| {
                let presented = request
                    .headers()
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.strip_prefix("Bearer "))
                    .unwrap_or_default();
                if token_matches(&token, presented) {
                    Ok(response)
                } else {
                    Err(http_error(401, "invalid reverse control token"))
                }
            }),
        )
        .await;
        let ws = match ws {
            Ok(Ok(ws)) => ws,
            Ok(Err(error)) => {
                eprintln!("panel WebSocket handshake from {peer} failed: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                return;
            }
            Err(_) => {
                eprintln!("panel WebSocket handshake from {peer} timed out");
                return;
            }
        };
        // Handshake complete: release the handshake slot before waiting for
        // room in the ready queue or starting the long-lived session.
        drop(permit);
        let _ = ready_tx.send((peer, websocket_bridge(ws))).await;
    });
}

fn token_matches(expected: &str, presented: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let expected = Sha256::digest(expected.as_bytes());
    let presented = Sha256::digest(presented.as_bytes());
    expected
        .iter()
        .zip(presented.iter())
        .fold(0u8, |acc, (left, right)| acc | (left ^ right))
        == 0
}

fn http_error(status: u16, message: &str) -> ErrorResponse {
    let body = format!("{{\"error\":\"{message}\"}}");
    tokio_tungstenite::tungstenite::http::Response::builder()
        .status(
            tokio_tungstenite::tungstenite::http::StatusCode::from_u16(status)
                .unwrap_or(tokio_tungstenite::tungstenite::http::StatusCode::BAD_REQUEST),
        )
        .body(Some(body))
        .expect("static HTTP error response")
}

struct LoggingSink {
    last: BTreeMap<u64, (u64, bool)>,
    logs: LogSpool,
    executor: Option<NodeExecutor>,
    state: NodeStateTracker,
    replica: Option<ReplicaHandle>,
    update: Option<NodeUpdateRuntime>,
}

impl LoggingSink {
    fn new(
        logs: LogSpool,
        executor: Option<NodeExecutor>,
        state: NodeStateTracker,
        replica: Option<ReplicaHandle>,
        update: Option<NodeUpdateRuntime>,
    ) -> Self {
        Self {
            last: BTreeMap::new(),
            logs,
            executor,
            state,
            replica,
            update,
        }
    }
}

impl ThrottleSink for LoggingSink {
    fn begin_control_session(&mut self) {
        if let Some(executor) = &mut self.executor {
            executor.begin_control_session();
        }
    }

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
        if let Some(executor) = &mut self.executor {
            executor.apply(subscription_id, rate_bps, enabled);
        }
    }

    fn assigned(&mut self, subscription_id: u64) {
        self.logs.log(
            "info",
            format!("node assignment {subscription_id}: added"),
            json!({ "subscription_id": subscription_id }),
        );
        if let Some(executor) = &mut self.executor {
            executor.assigned(subscription_id);
        }
    }

    fn unassigned(&mut self, subscription_id: u64) {
        self.logs.log(
            "info",
            format!("node assignment {subscription_id}: removed"),
            json!({ "subscription_id": subscription_id }),
        );
        self.last.remove(&subscription_id);
        if let Some(executor) = &mut self.executor {
            executor.unassigned(subscription_id);
        }
    }

    fn assignments_begin(&mut self) {
        if let Some(executor) = &mut self.executor {
            executor.assignments_begin();
        }
    }

    fn assignments_end(&mut self) {
        if let Some(executor) = &mut self.executor {
            executor.assignments_end();
        }
    }

    fn policy(&mut self, policy: &NodePolicy) {
        self.logs.log(
            "info",
            format!(
                "node policy generation {}: {} inbound(s), {} outbound(s), {} route(s)",
                policy.generation,
                policy.inbounds.len(),
                policy.outbounds.len(),
                policy.routes.len()
            ),
            json!({
                "generation": policy.generation,
                "inbounds": policy.inbounds.len(),
                "outbounds": policy.outbounds.len(),
                "routes": policy.routes.len(),
                "blackholed": policy.routes.iter().filter(|route| route.blackhole).count(),
            }),
        );
        let mut failure = None;
        let mut stats = None;
        if let Some(executor) = &mut self.executor {
            match executor.apply_policy(policy) {
                Ok(()) => {}
                Err(error) => {
                    let message = format!("{error:#}");
                    self.logs.log(
                        "error",
                        format!(
                            "applying node policy generation {}: {message}",
                            policy.generation
                        ),
                        json!({ "generation": policy.generation }),
                    );
                    eprintln!(
                        "applying node policy generation {}: {message}",
                        policy.generation
                    );
                    failure = Some(message);
                }
            }
            stats = Some(executor.last_apply());
        }
        if let Some((apply_ms, blackholed)) = stats {
            self.state.apply_stats(apply_ms, blackholed);
        }
        self.state.policy_applied(policy, failure);
    }

    fn inbounds(&mut self, set: &InboundSet) {
        self.logs.log(
            "info",
            format!(
                "desired inbounds generation {}: {} inbound(s)",
                set.generation,
                set.inbounds.len()
            ),
            json!({
                "generation": set.generation,
                "inbounds": set.inbounds.iter().map(|inbound| json!({
                    "id": inbound.id,
                    "protocol": inbound.protocol,
                    "enabled": inbound.enabled,
                    "users": inbound.users.len(),
                })).collect::<Vec<_>>(),
            }),
        );
        if let Some(executor) = &mut self.executor {
            executor.inbounds(set);
        }
        self.state.inbounds_applied(set);
    }

    fn state(&mut self, now_ms: u64) -> Option<crate::control::NodeStateReport> {
        self.state.report(now_ms)
    }

    fn metrics_batch(&mut self, now_ms: u64) -> Option<crate::control::MetricsBatch> {
        self.executor.as_mut()?.metrics_batch(now_ms)
    }

    fn metrics_uploaded(&mut self, through_minute: u64) {
        if let Some(executor) = &mut self.executor {
            executor.metrics_uploaded(through_minute);
        }
    }

    fn observation_batch(&mut self, now_ms: u64) -> Option<crate::control::AccessObservationBatch> {
        self.executor.as_mut()?.observation_batch(now_ms)
    }

    fn observation_uploaded(&mut self, ack: &crate::control::AccessObservationAck) {
        if let Some(executor) = &mut self.executor {
            executor.observation_uploaded(ack);
        }
    }

    fn metrics(&mut self, now_ms: u64) -> Option<NodeMetrics> {
        self.executor.as_mut()?.metrics(now_ms)
    }

    fn replica_enabled(&self) -> bool {
        self.replica.is_some()
    }

    fn replica_generation(&self) -> u64 {
        self.replica
            .as_ref()
            .map(ReplicaHandle::generation)
            .unwrap_or(0)
    }

    fn replica_begin(&mut self, manifest: &crate::replica::ReplicaManifest) -> bool {
        self.replica
            .as_ref()
            .is_some_and(|replica| replica.begin(manifest))
    }

    fn replica_begin_v2(&mut self, manifest: &crate::replica::ReplicaManifestV2) -> bool {
        self.replica
            .as_ref()
            .is_some_and(|replica| replica.begin_v2(manifest))
    }

    fn replica_chunk(
        &mut self,
        chunk: &crate::replica::ReplicaChunk,
    ) -> crate::replica::ReplicaChunkOutcome {
        let Some(replica) = &self.replica else {
            return crate::replica::ReplicaChunkOutcome::Rejected;
        };
        let outcome = replica.chunk(chunk);
        if outcome == crate::replica::ReplicaChunkOutcome::Complete {
            self.logs.log(
                "info",
                "replica snapshot applied",
                json!({
                    "generation": chunk.generation,
                    "bytes": chunk.offset + chunk.data.len() as u64,
                }),
            );
        } else if outcome == crate::replica::ReplicaChunkOutcome::Rejected {
            self.logs.log(
                "warn",
                "replica snapshot chunk rejected",
                json!({
                    "generation": chunk.generation,
                    "offset": chunk.offset,
                    "bytes": chunk.data.len(),
                }),
            );
        }
        outcome
    }

    fn replica_delta(&mut self, delta: &crate::replica::ReplicaDelta) -> bool {
        let Some(replica) = &self.replica else {
            return false;
        };
        let applied = replica.delta(delta);
        self.logs.log(
            if applied { "info" } else { "warn" },
            "replica delta received",
            json!({
                "generation": delta.generation,
                "subscriptions": delta.subscriptions.len(),
                "pages": delta.pages.len(),
                "deletes": delta.deletes.len(),
                "applied": applied,
            }),
        );
        applied
    }

    fn replica_delta_v2(&mut self, delta: &crate::replica::ReplicaDeltaV2) -> bool {
        let Some(replica) = &self.replica else {
            return false;
        };
        let applied = replica.delta_v2(delta);
        self.logs.log(
            if applied { "info" } else { "warn" },
            "replica delta received",
            json!({
                "generation": delta.generation,
                "subscriptions": delta.subscriptions.len(),
                "pages": delta.pages.len(),
                "deletes": delta.deletes.len(),
                "applied": applied,
                "projection_version": delta.contract.protocol_version,
            }),
        );
        applied
    }

    fn replica_lease(&mut self, lease: &crate::replica::ReplicaLease) -> bool {
        let Some(replica) = &self.replica else {
            return false;
        };
        replica.lease(lease)
    }

    fn replica_resume(&self) -> Option<(u64, u64)> {
        self.replica.as_ref().and_then(ReplicaHandle::resume)
    }

    fn update_command(&mut self, command: &crate::control::NodeUpdateCommand) -> bool {
        self.update
            .as_ref()
            .is_some_and(|runtime| runtime.start(command))
    }

    fn poll_update_messages(&mut self) -> Vec<crate::control::Message> {
        self.update
            .as_mut()
            .map(NodeUpdateRuntime::take_messages)
            .unwrap_or_default()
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

#[cfg(test)]
mod usage_tests {
    use super::*;

    #[test]
    fn reverse_tokens_are_compared_exactly_and_reject_empty_values() {
        assert!(token_matches("secret", "secret"));
        assert!(!token_matches("secret", "secre"));
        assert!(!token_matches("secret", "Secret"));
        assert!(!token_matches("", ""));
        assert!(!token_matches("secret", ""));
    }

    #[test]
    fn wireguard_and_openvpn_bill_tunnel_usage() {
        for kind in [DataPlaneKind::Wireguard, DataPlaneKind::Openvpn] {
            let usage = crate::node::shadowsocks_stats::shared_usage();
            let selected = executor_usage(&[kind], Some(usage.clone()), None);
            assert_eq!(selected.len(), 1);
            usage.lock().unwrap().insert(7, 123);
            let mut meter = CompositeMeter::new(KernelMeter::disabled(), selected);
            assert_eq!(meter.sample(7), 123);
        }
    }

    #[test]
    fn amneziawg_does_not_double_count_tunnel_usage() {
        let usage = crate::node::shadowsocks_stats::shared_usage();
        assert!(executor_usage(&[DataPlaneKind::Amneziawg], Some(usage), None).is_empty());
    }

    #[test]
    fn proxy_usage_is_selected_only_for_proxy() {
        let usage = crate::node::shadowsocks_stats::shared_usage();
        assert!(executor_usage(&[DataPlaneKind::Proxy], None, Some(usage)).len() == 1);
        assert!(
            executor_usage(
                &[DataPlaneKind::Shadowsocks],
                None,
                Some(crate::node::shadowsocks_stats::shared_usage())
            )
            .is_empty()
        );
    }
}
