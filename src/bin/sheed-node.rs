//! `sheed-node` — data-plane node agent.
//!
//! There is deliberately no panel here: no HTTP API, no login, no users, no
//! action manifest. The node connects to its owning panel and waits for
//! assignments.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use serde_json::json;

use sheed::node::config::{self, NodeInstance};
use sheed::node::data_plane::read_last_good;
use sheed::node::executor::read_status;
use sheed::node::init::{self, InitOptions};
use sheed::node::runtime;
use sheed::node::snapshot::{self, SnapshotOptions};

#[derive(Debug, Parser)]
#[command(
    name = "sheed-node",
    version = sheed::VERSION,
    about = "Lightweight sheed data-plane node agent"
)]
struct Cli {
    /// Node directory (default: $SHEED_NODE_HOME or the current directory).
    #[arg(
        short = 'C',
        long = "directory",
        global = true,
        env = "SHEED_NODE_HOME",
        value_name = "DIR"
    )]
    directory: Option<PathBuf>,

    /// Node configuration file (default: <dir>/sheed-node.toml).
    #[arg(long, global = true, env = "SHEED_NODE_CONFIG", value_name = "FILE")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Create a node directory, config, token, and optional certificate copies.
    Init {
        /// Panel-issued node id (26-character ULID).
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// Node name (default: the directory name).
        #[arg(long)]
        name: Option<String>,
        /// Panel control endpoint, for example tls://panel.example:54331.
        #[arg(long, value_name = "URL")]
        control: Option<String>,
        /// TLS server name used for verification and SNI.
        #[arg(long, value_name = "NAME")]
        server_name: Option<String>,
        /// Node bearer token. Generated and printed once when omitted.
        #[arg(long, hide_env_values = true)]
        token: Option<String>,
        /// Token file, relative to the node root.
        #[arg(long, value_name = "FILE")]
        token_file: Option<String>,
        /// CA certificate to copy into the node directory.
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
        /// Client certificate to copy into the node directory.
        #[arg(long, value_name = "FILE")]
        cert: Option<PathBuf>,
        /// Client private key to copy into the node directory.
        #[arg(long, value_name = "FILE")]
        key: Option<PathBuf>,
        /// Rewrite the config and copy certificates again.
        #[arg(long)]
        force: bool,
    },

    /// Print the resolved node configuration.
    Config {
        #[arg(long)]
        json: bool,
    },

    /// Show whether the node process is running and what it is configured to do.
    Status,

    /// Validate configuration and runtime prerequisites without changing the data plane.
    Check {
        /// Emit a machine-readable report.
        #[arg(long)]
        json: bool,
    },

    /// Run the node control loop in the foreground.
    Run,

    /// Check for or install an official sheed-node release.
    Update {
        /// Only check the latest release version.
        #[arg(long)]
        check: bool,
        /// Release tag or version to install (default: latest release).
        #[arg(long, value_name = "VERSION")]
        version: Option<String>,
        /// Optional mirror base URL or template for release asset downloads.
        #[arg(long, value_name = "URL")]
        mirror: Option<String>,
        /// Do not prompt for confirmation.
        #[arg(long)]
        yes: bool,
        /// Install the binary without restarting the service.
        #[arg(long)]
        no_restart: bool,
        /// systemd unit to restart when active.
        #[arg(long, default_value = "sheed-node", value_name = "UNIT")]
        unit: String,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },

    /// Create, verify, or restore a local node snapshot.
    Snapshot {
        #[command(subcommand)]
        action: SnapshotCommand,
    },

    /// OpenVPN auth-user-pass-verify helper. Not for interactive use.
    #[command(hide = true)]
    OpenvpnAuth {
        #[arg(value_name = "FILE")]
        credentials: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum SnapshotCommand {
    /// Write an atomic snapshot of local node state.
    Create {
        /// Snapshot root (default: <node>/snapshots or $SHEED_NODE_SNAPSHOT_DIR).
        #[arg(long, value_name = "DIR")]
        output: Option<PathBuf>,
        #[arg(long)]
        label: Option<String>,
        /// Include certificates, encrypted with --passphrase-file.
        #[arg(long)]
        include_certs: bool,
        /// Include the node token and full config, encrypted.
        #[arg(long)]
        include_secrets: bool,
        /// Encrypt sensitive files with GPG symmetric encryption.
        #[arg(long)]
        encrypt: bool,
        /// File containing the GPG passphrase.
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify every file in a snapshot against its manifest.
    Verify {
        #[arg(value_name = "DIR")]
        snapshot: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Restore a snapshot into a node directory.
    Restore {
        #[arg(value_name = "DIR")]
        snapshot: PathBuf,
        #[arg(long, value_name = "DIR")]
        into: PathBuf,
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    if let Command::OpenvpnAuth { credentials } = &cli.command {
        match sheed::node::openvpn_auth::verify_file(credentials) {
            Ok(true) => std::process::exit(0),
            Ok(false) => std::process::exit(1),
            Err(error) => {
                eprintln!("sheed-node openvpn-auth: {error}");
                std::process::exit(2);
            }
        }
    }
    let instance = NodeInstance::discover(cli.directory.clone(), cli.config.clone())?;

    match cli.command {
        Command::Init {
            id,
            name,
            control,
            server_name,
            token,
            token_file,
            ca,
            cert,
            key,
            force,
        } => {
            let report = init::init(
                instance,
                InitOptions {
                    id,
                    name,
                    control,
                    server_name,
                    token,
                    token_file,
                    ca,
                    cert,
                    key,
                    force,
                },
            )?;
            println!("initialized {}", report.root.display());
            println!("  config: {}", report.config_path.display());
            if let Some(id) = report.node_id {
                println!("  id:     {id}");
            }
            println!("  token:  {}", report.token_path.display());
            println!("  panel:  {}", report.control);
            if let Some(fingerprint) = &report.fingerprint {
                println!("  fingerprint: {fingerprint}");
            }
            if report.copied_certs {
                println!("  certs:  copied");
            }
            println!();
            println!("next:");
            println!("  sheed-node -C {} run", report.root.display());
        }
        Command::Config { json } => print_config(&instance, json)?,
        Command::Status => {
            let instance = instance.require_config()?;
            let id = instance
                .config
                .node
                .id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "<not assigned>".to_owned());
            println!("name:  {}", instance.config.node.name);
            println!("id:    {id}");
            println!("panel: {}", instance.config.panel.control);
            println!("token: {}", instance.token_path().display());
            println!("data plane: {}", kinds_label(&instance));
            if !instance.config.data_plane.effective_kinds().is_empty() {
                println!(
                    "apply:          {}",
                    if instance.config.data_plane.apply {
                        "enabled"
                    } else {
                        "disabled"
                    }
                );
                println!(
                    "kernel route:   {}",
                    instance.config.data_plane.kernel_routing
                );
                println!("desired state: {}", instance.desired_state_path().display());
                match read_last_good(&instance.desired_state_path()) {
                    Ok(Some(state)) => println!(
                        "last good: generation {} ({} assignments, {} inbounds)",
                        state.generation,
                        state.assignments.len(),
                        state.inbounds.len()
                    ),
                    Ok(None) => println!("last good: none"),
                    Err(error) => println!("last good: unreadable ({error})"),
                }
                match read_status(&instance.executor_status_path()) {
                    Ok(Some(status)) => {
                        println!(
                            "executor: policy {} ({} inbound, {} outbound, {} route, {} kernel route, {} source)",
                            status.policy_generation,
                            status.inbounds,
                            status.outbounds,
                            status.routes,
                            status.kernel_routes,
                            status.kernel_sources
                        );
                        if let Some(error) = status.last_error {
                            println!("executor error: {error}");
                        }
                    }
                    Ok(None) => println!("executor: no applied policy"),
                    Err(error) => println!("executor: unreadable ({error})"),
                }
            }
            match runtime::running_pid(&instance) {
                Some(pid) => println!("state: running (pid {pid})"),
                None => println!("state: not running"),
            }
        }
        Command::Check { json } => {
            let report = sheed::node::check::check(&instance)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("check: {}", if report.ok { "ok" } else { "failed" });
                for (key, value) in &report.details {
                    println!("  {key}: {value}");
                }
                for warning in &report.warnings {
                    println!("  warning: {warning}");
                }
                for error in &report.errors {
                    println!("  error: {error}");
                }
            }
            if !report.ok {
                std::process::exit(1);
            }
        }
        Command::Run => {
            let instance = instance.require_config()?;
            runtime::run(instance).await?;
        }
        Command::Update {
            check,
            version,
            mirror,
            yes,
            no_restart,
            unit,
            json,
        } => {
            let instance = instance.require_config()?;
            sheed::node::updater::cli_update(
                instance,
                sheed::node::updater::NodeUpdateOptions {
                    check,
                    version,
                    mirror,
                    yes,
                    no_restart,
                    unit,
                    json,
                },
            )
            .await?;
        }
        Command::Snapshot { action } => match action {
            SnapshotCommand::Create {
                output,
                label,
                include_certs,
                include_secrets,
                encrypt,
                passphrase_file,
                json,
            } => {
                let instance = instance.require_config()?;
                let report = snapshot::create(
                    &instance,
                    &SnapshotOptions {
                        output: output
                            .map(|path| config::resolve(&instance.root, &path.to_string_lossy())),
                        label,
                        include_certs,
                        include_secrets,
                        encrypt,
                        passphrase_file: passphrase_file
                            .map(|path| config::resolve(&instance.root, &path.to_string_lossy())),
                    },
                )?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "path": report.path.display().to_string(),
                            "manifest_path": report.manifest_path.display().to_string(),
                            "manifest_sha256": report.manifest_sha256,
                            "files": report.files,
                            "size_bytes": report.size_bytes,
                        }))?
                    );
                } else {
                    println!("snapshot: {}", report.path.display());
                    println!("manifest: {}", report.manifest_path.display());
                    println!("sha256:   {}", report.manifest_sha256);
                    println!("files:    {}", report.files);
                    println!("size:     {} bytes", report.size_bytes);
                }
            }
            SnapshotCommand::Verify { snapshot, json } => {
                let manifest = snapshot::verify(&snapshot)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&manifest)?);
                } else {
                    println!(
                        "snapshot ok: {} files, node {}, created {}",
                        manifest.files.len(),
                        manifest.node_id,
                        manifest.created_at
                    );
                }
            }
            SnapshotCommand::Restore {
                snapshot,
                into,
                passphrase_file,
                force,
                json,
            } => {
                let instance = instance.require_config()?;
                let into = config::resolve(&instance.root, &into.to_string_lossy());
                let report = snapshot::restore(
                    &snapshot,
                    &into,
                    passphrase_file
                        .map(|path| config::resolve(&instance.root, &path.to_string_lossy()))
                        .as_deref(),
                    force,
                )?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "path": report.path.display().to_string(),
                            "files": report.files,
                            "decrypted": report.decrypted,
                        }))?
                    );
                } else {
                    println!("restored: {}", report.path.display());
                    println!("files:    {}", report.files);
                    println!("decrypted: {}", report.decrypted);
                }
            }
        },
        Command::OpenvpnAuth { .. } => unreachable!("handled before node discovery"),
    }
    Ok(())
}

fn kinds_label(instance: &NodeInstance) -> String {
    let kinds = instance.config.data_plane.effective_kinds();
    if kinds.is_empty() {
        "none".to_owned()
    } else {
        kinds
            .iter()
            .map(|kind| kind.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn print_config(instance: &NodeInstance, json: bool) -> Result<()> {
    let id = instance
        .config
        .node
        .id
        .map(|id| id.to_string())
        .unwrap_or_else(|| "<not assigned>".to_owned());
    let fingerprint = instance
        .certificate_fingerprint()?
        .unwrap_or_else(|| "<missing>".to_owned());
    let values = json!({
        "root": instance.root.display().to_string(),
        "config": instance.config_path.display().to_string(),
        "name": instance.config.node.name.clone(),
        "id": id,
        "panel": instance.config.panel.control.clone(),
        "server_name": instance.config.panel.server_name.clone(),
        "token_file": instance.token_path().display().to_string(),
        "fingerprint": fingerprint.clone(),
        "ca": instance.ca_path().display().to_string(),
        "cert": instance.cert_path().display().to_string(),
        "key": instance.key_path().display().to_string(),
        "state": instance.state_dir().display().to_string(),
        "data": instance.data_dir().display().to_string(),
        "logs": instance.log_dir().display().to_string(),
        "data_plane": kinds_label(instance),
        "data_plane_kinds": instance
            .config
            .data_plane
            .effective_kinds()
            .iter()
            .map(|kind| kind.as_str())
            .collect::<Vec<_>>(),
        "data_plane_apply": instance.config.data_plane.apply,
        "kernel_routing": instance.config.data_plane.kernel_routing,
        "desired_state": instance.desired_state_path().display().to_string(),
        "wireguard_config": instance.wireguard_config_path().display().to_string(),
    });
    if json {
        println!("{}", serde_json::to_string_pretty(&values)?);
    } else {
        println!("root:        {}", instance.root.display());
        println!("config:      {}", instance.config_path.display());
        println!("name:        {}", instance.config.node.name);
        println!("id:          {id}");
        println!("panel:       {}", instance.config.panel.control);
        println!("server name: {}", instance.config.panel.server_name);
        println!("token:       {}", instance.token_path().display());
        println!("fingerprint: {fingerprint}");
        println!("ca:          {}", instance.ca_path().display());
        println!("cert:        {}", instance.cert_path().display());
        println!("key:         {}", instance.key_path().display());
        println!("state:       {}", instance.state_dir().display());
        println!("data:        {}", instance.data_dir().display());
        println!("logs:        {}", instance.log_dir().display());
        println!("data plane:  {}", kinds_label(instance));
        println!("apply:       {}", instance.config.data_plane.apply);
        println!(
            "kernel route: {}",
            instance.config.data_plane.kernel_routing
        );
        println!("desired:     {}", instance.desired_state_path().display());
        for kind in instance.config.data_plane.effective_kinds() {
            match kind {
                sheed::node::config::DataPlaneKind::Wireguard => println!(
                    "wg config:   {}",
                    instance.wireguard_config_path().display()
                ),
                sheed::node::config::DataPlaneKind::Amneziawg => println!(
                    "awg config:  {}",
                    instance.amneziawg_config_path().display()
                ),
                sheed::node::config::DataPlaneKind::Openvpn => {
                    println!("ovpn config: {}", instance.openvpn_config_path().display())
                }
                sheed::node::config::DataPlaneKind::L2tp => {
                    println!("l2tp config: {}", instance.l2tp_config_path().display())
                }
                sheed::node::config::DataPlaneKind::Ikev2 => {
                    println!(
                        "swanctl config: {}",
                        instance.swanctl_config_path().display()
                    )
                }
                sheed::node::config::DataPlaneKind::Shadowsocks => {
                    println!(
                        "ss config:   {}",
                        instance.shadowsocks_config_path().display()
                    )
                }
                sheed::node::config::DataPlaneKind::Hysteria2 => {
                    println!(
                        "hy2 config:  {}",
                        instance.hysteria2_config_path().display()
                    )
                }
                sheed::node::config::DataPlaneKind::Trojan => {
                    println!("trojan config: {}", instance.trojan_config_path().display())
                }
                sheed::node::config::DataPlaneKind::Xray => {
                    println!("xray config: {}", instance.xray_config_path().display())
                }
                sheed::node::config::DataPlaneKind::Proxy => {
                    println!("proxy:       built-in SOCKS5/HTTP/mixed listeners")
                }
                sheed::node::config::DataPlaneKind::None => {}
            }
        }
    }
    Ok(())
}
