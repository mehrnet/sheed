//! Local instance serving: Postgres store, control actor, and HTTP API.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::control::{DrainReason, MasterConfig};
use crate::muv::MasterKey;
use crate::panel::MasterService;
use crate::panel::server::{
    self, serve_listener_with_shutdown, serve_tls_listener_with_shutdown, spawn,
};
use crate::panel::{ApiState, serve_api};
use anyhow::{Context, Result, bail};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::panel::config::{self, Instance};

#[derive(Debug, Clone, Default)]
pub struct ServeOptions {
    pub api_listen: Option<String>,
    pub control_listen: Option<String>,
    pub database_url: Option<String>,
    pub key_file: Option<PathBuf>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub client_ca: Option<PathBuf>,
    pub no_control: bool,
    pub insecure_control: bool,
    pub drain_timeout_seconds: Option<u64>,
}

/// Start one instance and block until SIGTERM/SIGINT or a fatal error.
pub async fn serve(instance: Instance, options: ServeOptions) -> Result<()> {
    let mut config = instance.config.clone();
    if let Some(listen) = options.api_listen.clone() {
        config.api.listen = listen;
    }
    if let Some(listen) = options.control_listen.clone() {
        config.control.listen = listen;
    }
    let drain_timeout = Duration::from_secs(
        options
            .drain_timeout_seconds
            .unwrap_or(config.master.drain_timeout_seconds),
    );

    let database_url = match options.database_url.clone() {
        Some(url) => url,
        None => instance.database_url()?,
    };
    let key_path = options
        .key_file
        .as_ref()
        .map(|path| resolve_override(&instance, path))
        .unwrap_or_else(|| instance.key_path());
    let key = load_key(&key_path)?;

    let tls_paths = resolve_tls(&instance, &config, &options)?;
    if config.control.is_partial_tls() && tls_paths.is_none() {
        bail!("control.tls_cert, control.tls_key, and control.client_ca must be set together");
    }
    let public_url = crate::url_util::PublicUrl::parse(&instance.api_url())
        .map_err(|reason| anyhow::anyhow!("invalid api.public_url or api.listen URL: {reason}"))?;
    let subscription_base_path =
        crate::subscription_token::normalize_base_path(&config.api.sub_base_path)
            .map_err(|reason| anyhow::anyhow!("invalid api.sub_base_path: {reason}"))?;
    let replica_upstream_url = if subscription_base_path == "sub" {
        public_url.origin()
    } else {
        crate::subscription_token::base_url(&public_url.origin(), &subscription_base_path)
    };

    let mut master_config = MasterConfig {
        require_node_auth: config.control.require_node_auth,
        public_url: replica_upstream_url,
        ..MasterConfig::default()
    };
    if tls_paths.is_none() && master_config.require_node_auth {
        eprintln!(
            "warning: control TLS is not configured; node authentication is disabled \
             because there is no client certificate to verify"
        );
        master_config.require_node_auth = false;
    }

    instance.ensure_layout()?;
    let updates_dir = instance.root.join("updates");
    std::fs::create_dir_all(&updates_dir)
        .with_context(|| format!("creating {}", updates_dir.display()))?;
    crate::panel::updater::startup_exec_if_pending(&updates_dir).await?;
    let service = MasterService::open(&database_url, key.clone(), master_config)
        .await
        .context("opening Postgres store")?;
    let store = service.store().clone();
    crate::panel::updater::reconcile_startup(&store, &updates_dir, now_secs())
        .await
        .context("reconciling pending panel update")?;
    crate::panel::updater::spawn_confirm_running(updates_dir.clone());

    let api_listener = TcpListener::bind(&config.api.listen)
        .await
        .with_context(|| format!("binding API listener {}", config.api.listen))?;
    let api_local = api_listener
        .local_addr()
        .context("reading API listener address")?;
    if !api_local.ip().is_loopback()
        && std::env::var("SHEED_ALLOW_PUBLIC_API").ok().as_deref() != Some("1")
    {
        bail!(
            "refusing non-loopback API listener {api_local}; terminate TLS at a \
             loopback proxy or set SHEED_ALLOW_PUBLIC_API=1 for a deliberate deployment"
        );
    }
    let control_listener = if options.no_control {
        None
    } else {
        Some(
            TcpListener::bind(&config.control.listen)
                .await
                .with_context(|| format!("binding control listener {}", config.control.listen))?,
        )
    };

    if let Some(listener) = &control_listener
        && tls_paths.is_none()
    {
        let local = listener
            .local_addr()
            .context("reading control listener address")?;
        if !local.ip().is_loopback() && !options.insecure_control {
            bail!(
                "refusing insecure control listener on {local}; configure mTLS or \
                 pass --insecure-control for a loopback-only development setup"
            );
        }
    }
    if let Some(listener) = &control_listener
        && let Ok(local) = listener.local_addr()
        && !local.ip().is_loopback()
    {
        eprintln!(
            "warning: control listener {local} is reachable off-host; keep mTLS enabled and firewall it"
        );
    }

    let (handle, actor) = spawn(service).await.context("starting control actor")?;
    if !config.control.reverse.is_empty() {
        if let Some((cert, key, ca)) = &tls_paths {
            crate::panel::reverse::spawn_all(
                handle.clone(),
                cert.clone(),
                key.clone(),
                ca.clone(),
                config.control.reverse.clone(),
            );
        } else {
            eprintln!("reverse control entries ignored: control TLS is not configured");
        }
    }
    let mut api_state = ApiState::new(store, key, handle.state(), Some(handle.clone()))
        .with_public_url(Some(public_url.clone()))
        .with_certs_dir(instance.certs_dir())
        .with_updates_dir(updates_dir);
    api_state.subscription_base_path = subscription_base_path;
    let _pid = PidGuard::create(&instance)?;

    let api_display = if config.api.public_url.is_some() {
        public_url.as_str().to_owned()
    } else {
        let local = api_listener
            .local_addr()
            .context("reading API listener address")?;
        format!("http://{}", display_addr(local))
    };
    eprintln!(
        "sheed instance {} ({})",
        config.instance.name,
        instance.root.display()
    );
    eprintln!("  api: {api_display}  (listen {})", config.api.listen);
    match (&control_listener, &tls_paths) {
        (Some(listener), Some(_)) => {
            let local = listener
                .local_addr()
                .map(|address| address.to_string())
                .unwrap_or_else(|_| config.control.listen.clone());
            eprintln!("  control: mTLS on {local}");
        }
        (Some(listener), None) => {
            let local = listener
                .local_addr()
                .map(|address| address.to_string())
                .unwrap_or_else(|_| config.control.listen.clone());
            eprintln!("  control: insecure on {local} (development only)");
        }
        (None, _) => eprintln!("  control: disabled"),
    }

    let (stop_tx, stop_rx) = watch::channel(false);
    let signal_stop = stop_tx.clone();
    tokio::spawn(async move {
        server::shutdown_signal().await;
        let _ = signal_stop.send(true);
    });

    let mut api = tokio::spawn(serve_api(
        api_listener,
        api_state,
        until_stopped(stop_rx.clone()),
    ));

    match control_listener {
        Some(control_listener) => {
            let mut control = match tls_paths {
                Some((cert, key, ca)) => {
                    let tls = load_tls(&cert, &key, &ca)?;
                    tokio::spawn(serve_tls_listener_with_shutdown(
                        control_listener,
                        handle,
                        actor,
                        tls,
                        until_stopped(stop_rx.clone()),
                        drain_timeout,
                    ))
                }
                None => tokio::spawn(serve_listener_with_shutdown(
                    control_listener,
                    handle,
                    actor,
                    until_stopped(stop_rx.clone()),
                    drain_timeout,
                )),
            };
            // If either side fails, stop the other one instead of leaving a
            // half-dead process behind. A supervisor restarts us from cleanly.
            let (first, second) = tokio::select! {
                result = &mut api => {
                    let _ = stop_tx.send(true);
                    (result, control.await)
                }
                result = &mut control => {
                    let _ = stop_tx.send(true);
                    (result, api.await)
                }
            };
            first.context("API/control task panicked")??;
            second.context("API/control task panicked")??;
        }
        None => {
            let mut actor = actor;
            tokio::select! {
                result = &mut api => {
                    let _ = stop_tx.send(true);
                    let deadline = now_secs().saturating_add(drain_timeout.as_secs());
                    let drain_result = handle.drain(deadline, DrainReason::Shutdown).await;
                    let actor_result = actor.await;
                    result.context("API task panicked")??;
                    drain_result.context("draining control actor")?;
                    actor_result.context("control actor panicked")??;
                }
                result = &mut actor => {
                    let _ = stop_tx.send(true);
                    let api_result = api.await;
                    api_result.context("API task panicked")??;
                    result.context("control actor panicked")??;
                }
            }
        }
    }
    Ok(())
}

/// Resolve when the shared stop flag is set.
async fn until_stopped(mut stop: watch::Receiver<bool>) {
    loop {
        if *stop.borrow() {
            return;
        }
        if stop.changed().await.is_err() {
            return;
        }
    }
}

fn resolve_override(instance: &Instance, path: &Path) -> PathBuf {
    config::resolve(&instance.root, &path.to_string_lossy())
}

fn resolve_tls(
    instance: &Instance,
    config: &config::Config,
    options: &ServeOptions,
) -> Result<Option<(PathBuf, PathBuf, PathBuf)>> {
    let any_override =
        options.tls_cert.is_some() || options.tls_key.is_some() || options.client_ca.is_some();
    if any_override {
        let cert = options
            .tls_cert
            .as_ref()
            .context("--tls-cert is required when any TLS override is used")?;
        let key = options
            .tls_key
            .as_ref()
            .context("--tls-key is required when any TLS override is used")?;
        let ca = options
            .client_ca
            .as_ref()
            .context("--client-ca is required when any TLS override is used")?;
        return Ok(Some((
            resolve_override(instance, cert),
            resolve_override(instance, key),
            resolve_override(instance, ca),
        )));
    }
    if config.control.has_tls() {
        Ok(Some(
            instance
                .tls_paths()
                .context("control TLS paths are incomplete")?,
        ))
    } else {
        Ok(None)
    }
}

fn load_key(path: &Path) -> Result<MasterKey> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading master key {}", path.display()))?;
    MasterKey::from_hex(&text).with_context(|| format!("parsing master key {}", path.display()))
}

fn load_tls(cert: &Path, key: &Path, ca: &Path) -> Result<std::sync::Arc<rustls::ServerConfig>> {
    let cert =
        std::fs::read_to_string(cert).with_context(|| format!("reading {}", cert.display()))?;
    let key = std::fs::read_to_string(key).with_context(|| format!("reading {}", key.display()))?;
    let ca = std::fs::read_to_string(ca).with_context(|| format!("reading {}", ca.display()))?;
    crate::transport::server_config(&cert, &key, &ca).context("building mTLS server config")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn display_addr(address: std::net::SocketAddr) -> String {
    if address.ip().is_unspecified() {
        format!("127.0.0.1:{}", address.port())
    } else {
        address.to_string()
    }
}

struct PidGuard {
    path: PathBuf,
}

impl PidGuard {
    fn create(instance: &Instance) -> Result<Self> {
        let path = instance.run_dir().join("sheed.pid");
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
