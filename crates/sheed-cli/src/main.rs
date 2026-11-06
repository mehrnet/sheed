//! `sheedctl` — compatibility wrapper around the manifest-driven client.
//!
//! New deployments should use the `sheed` binary, which adds instance
//! directories (`-C`) and local serving. This binary keeps the original
//! `--server`/`--token` invocation working.

use anyhow::Result;
use clap::{Parser, Subcommand};
use sheed_client::{ClientCommand, ClientOptions};

#[derive(Debug, Parser)]
#[command(name = "sheedctl", about = "Manifest-driven sheed CLI")]
struct Cli {
    #[arg(
        long,
        env = "SHEED_SERVER",
        default_value = "http://127.0.0.1:54330",
        global = true
    )]
    server: String,

    #[arg(long, env = "SHEED_TOKEN", global = true)]
    token: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the owner account (only if no owner exists).
    Setup {
        #[arg(long)]
        username: String,
        /// Omit to be prompted securely.
        #[arg(long)]
        password: Option<String>,
    },
    /// Log in and print a bearer token.
    Login {
        #[arg(long)]
        username: String,
        #[arg(long)]
        password: Option<String>,
    },
    /// Print the raw action manifest.
    Manifest,
    /// List available actions.
    Actions,
    /// Show one action's fields, permissions, and confirmation.
    Show { action: String },
    /// Execute an action. Field values are `name=value`.
    Run {
        action: String,
        #[arg(long = "field", value_name = "NAME=VALUE")]
        fields: Vec<String>,
        /// Provide the whole request body as JSON.
        #[arg(long)]
        json: Option<String>,
        /// Skip the confirmation dialog.
        #[arg(long)]
        yes: bool,
    },
    /// Show the authenticated principal.
    Me,
    /// Show master status.
    Status,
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
    let command = match cli.command {
        Command::Setup { username, password } => ClientCommand::Setup { username, password },
        Command::Login { username, password } => ClientCommand::Login { username, password },
        Command::Manifest => ClientCommand::Manifest,
        Command::Actions => ClientCommand::Actions,
        Command::Show { action } => ClientCommand::Show { action },
        Command::Run {
            action,
            fields,
            json,
            yes,
        } => ClientCommand::Run {
            action,
            fields,
            json,
            yes,
        },
        Command::Me => ClientCommand::Me,
        Command::Status => ClientCommand::Status,
    };
    sheed_client::execute(
        command,
        ClientOptions {
            api_url: cli.server,
            token: cli.token,
            ..ClientOptions::default()
        },
    )
    .await
}
