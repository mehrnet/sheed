//! `sheed-node` — data-plane node agent.
//!
//! There is deliberately no panel here: no HTTP API, no login, no users, no
//! action manifest. The node connects to its owning panel and waits for
//! assignments.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use serde_json::json;

use sheed_node::config::NodeInstance;
use sheed_node::data_plane::read_last_good;
use sheed_node::executor::read_status;
use sheed_node::init::{self, InitOptions};
use sheed_node::runtime;

#[derive(Debug, Parser)]
#[command(
    name = "sheed-node",
    version,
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

    /// Run the node control loop in the foreground.
    Run,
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
    let instance = NodeInstance::discover(cli.directory.clone(), cli.config.clone())?;

    match cli.command {
        Command::Init {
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
            println!("data plane: {}", instance.config.data_plane.kind.as_str());
            if instance.config.data_plane.kind != sheed_node::config::DataPlaneKind::None {
                match instance.config.data_plane.kind {
                    sheed_node::config::DataPlaneKind::Wireguard => println!(
                        "wg apply:   {}",
                        if instance.config.data_plane.apply {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    ),
                    sheed_node::config::DataPlaneKind::Amneziawg => println!(
                        "awg apply:  {}",
                        if instance.config.data_plane.apply {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    ),
                    sheed_node::config::DataPlaneKind::Openvpn => println!(
                        "ovpn apply: {}",
                        if instance.config.data_plane.apply {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    ),
                    sheed_node::config::DataPlaneKind::L2tp => println!(
                        "l2tp apply:  {}",
                        if instance.config.data_plane.apply {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    ),
                    sheed_node::config::DataPlaneKind::Ikev2 => println!(
                        "ikev2 apply: {}",
                        if instance.config.data_plane.apply {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    ),
                    sheed_node::config::DataPlaneKind::Mtproto => println!(
                        "mtproto apply: {}",
                        if instance.config.data_plane.apply {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    ),
                    _ => {}
                }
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
        Command::Run => {
            let instance = instance.require_config()?;
            runtime::run(instance).await?;
        }
    }
    Ok(())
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
        "data_plane": instance.config.data_plane.kind.as_str(),
        "data_plane_apply": instance.config.data_plane.apply,
        "kernel_routing": instance.config.data_plane.kernel_routing,
        "desired_state": instance.desired_state_path().display().to_string(),
        "wireguard_config": instance.wireguard_config_path().display().to_string(),
        "xray_config": instance.xray_config_path().display().to_string(),
        "xray_api": instance.config.data_plane.xray_api.clone(),
        "xray_binary": instance.config.data_plane.xray_binary.clone(),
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
        println!("data plane:  {}", instance.config.data_plane.kind.as_str());
        match instance.config.data_plane.kind {
            sheed_node::config::DataPlaneKind::Wireguard => {
                println!("wg apply:    {}", instance.config.data_plane.apply)
            }
            sheed_node::config::DataPlaneKind::Amneziawg => {
                println!("awg apply:   {}", instance.config.data_plane.apply)
            }
            sheed_node::config::DataPlaneKind::Openvpn => {
                println!("ovpn apply:  {}", instance.config.data_plane.apply)
            }
            sheed_node::config::DataPlaneKind::L2tp => {
                println!("l2tp apply:  {}", instance.config.data_plane.apply)
            }
            sheed_node::config::DataPlaneKind::Ikev2 => {
                println!("ikev2 apply: {}", instance.config.data_plane.apply)
            }
            sheed_node::config::DataPlaneKind::Mtproto => {
                println!("mtproto apply: {}", instance.config.data_plane.apply)
            }
            sheed_node::config::DataPlaneKind::Xray => {
                println!("xray apply:  {}", instance.config.data_plane.apply);
                println!("xray api:    {}", instance.config.data_plane.xray_api);
            }
            sheed_node::config::DataPlaneKind::None => {}
        }
        println!(
            "kernel route: {}",
            instance.config.data_plane.kernel_routing
        );
        println!("desired:     {}", instance.desired_state_path().display());
        match instance.config.data_plane.kind {
            sheed_node::config::DataPlaneKind::Wireguard => println!(
                "wg config:   {}",
                instance.wireguard_config_path().display()
            ),
            sheed_node::config::DataPlaneKind::Amneziawg => println!(
                "awg config:  {}",
                instance.amneziawg_config_path().display()
            ),
            sheed_node::config::DataPlaneKind::Openvpn => {
                println!("ovpn config: {}", instance.openvpn_config_path().display())
            }
            sheed_node::config::DataPlaneKind::L2tp => {
                println!("l2tp config: {}", instance.l2tp_config_path().display())
            }
            sheed_node::config::DataPlaneKind::Ikev2 => {
                println!(
                    "swanctl config: {}",
                    instance.swanctl_config_path().display()
                )
            }
            sheed_node::config::DataPlaneKind::Mtproto => {
                println!("halfmt config: {}", instance.halfmt_config_path().display())
            }
            sheed_node::config::DataPlaneKind::Xray => {
                println!("xray config: {}", instance.xray_config_path().display())
            }
            sheed_node::config::DataPlaneKind::None => {}
        }
    }
    Ok(())
}
