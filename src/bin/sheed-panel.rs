//! `sheed-panel` — directory-scoped sheed panel and CLI.

use std::io::IsTerminal;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use serde_json::json;
use sheed::client::{ClientCommand, ClientOptions};

use sheed::panel::config::{self, Instance};
use sheed::panel::init::{self, InitOptions};
use sheed::panel::serve::{self, ServeOptions};
use sheed::panel::service::{self, systemd_unit};
use sheed::store::{PgStore, StoreError};

#[derive(Debug, Parser)]
#[command(
    name = "sheed-panel",
    version = sheed::VERSION,
    about = "Directory-scoped sheed panel and CLI"
)]
struct Cli {
    /// Instance directory (default: $SHEED_HOME or the current directory).
    #[arg(
        short = 'C',
        long = "directory",
        global = true,
        env = "SHEED_HOME",
        value_name = "DIR"
    )]
    directory: Option<PathBuf>,

    /// Instance configuration file (default: <dir>/sheed.toml).
    #[arg(long, global = true, env = "SHEED_CONFIG", value_name = "FILE")]
    config: Option<PathBuf>,

    /// Remote API URL (default: this instance's api.public_url or listen).
    #[arg(long, global = true, env = "SHEED_API_URL", value_name = "URL")]
    api_url: Option<String>,

    /// Bearer token for remote control.
    #[arg(long, global = true, env = "SHEED_TOKEN", hide_env_values = true)]
    token: Option<String>,

    /// Username for automatic login when no token is supplied.
    #[arg(long, global = true, env = "SHEED_USER", value_name = "USER")]
    user: Option<String>,

    /// Password for automatic login. Prompted on a TTY when omitted.
    #[arg(long, global = true, env = "SHEED_PASSWORD", hide_env_values = true)]
    password: Option<String>,

    /// Persist a newly issued token to this file.
    #[arg(long, global = true, value_name = "FILE")]
    save_token: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create or update an instance directory.
    Init {
        /// Instance name (default: the directory name).
        #[arg(long)]
        name: Option<String>,
        /// Postgres URL (default: postgres://sheed@127.0.0.1:5432/<name>).
        #[arg(long, value_name = "URL")]
        database_url: Option<String>,
        /// Generate a local CA and master certificate.
        #[arg(long)]
        generate_certs: bool,
        /// Rewrite the config and certificates; never rotates the master key.
        #[arg(long)]
        force: bool,
    },

    /// Print the resolved instance configuration and paths.
    Config {
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
    },

    /// Serve this instance (control listener + HTTP API + web shell).
    Serve {
        /// Override api.listen.
        #[arg(long, value_name = "ADDR")]
        api_listen: Option<String>,
        /// Override control.listen.
        #[arg(long, value_name = "ADDR")]
        control_listen: Option<String>,
        /// Override database.url.
        #[arg(long, value_name = "URL")]
        database_url: Option<String>,
        /// Override master.key_file.
        #[arg(long, value_name = "FILE")]
        key_file: Option<PathBuf>,
        /// PEM master certificate (with --tls-key and --client-ca).
        #[arg(long, value_name = "FILE")]
        tls_cert: Option<PathBuf>,
        /// PEM master private key (with --tls-cert and --client-ca).
        #[arg(long, value_name = "FILE")]
        tls_key: Option<PathBuf>,
        /// PEM CA used to verify node certificates.
        #[arg(long, value_name = "FILE")]
        client_ca: Option<PathBuf>,
        /// Do not open the node-control listener.
        #[arg(long)]
        no_control: bool,
        /// Allow an insecure non-loopback control listener (do not use in production).
        #[arg(long)]
        insecure_control: bool,
        /// Override the drain grace period in seconds.
        #[arg(long, value_name = "SECONDS")]
        drain_timeout: Option<u64>,
    },

    /// Render service-manager files for this instance.
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },

    /// Issue a node client certificate from this instance's local CA.
    NodeCert {
        /// Machine-appointed node id (26-character ULID) to embed in the certificate.
        #[arg(long)]
        node_id: String,
        /// Output directory (default: certs/issued/node-<id>).
        #[arg(long, value_name = "DIR")]
        output: Option<PathBuf>,
        /// CA certificate (default: this instance's certs/ca.crt).
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
        /// CA private key (default: this instance's certs/ca.key).
        #[arg(long, value_name = "FILE")]
        ca_key: Option<PathBuf>,
        /// Extra DNS SAN for reverse control, for example the node's public
        /// name. May be repeated.
        #[arg(long = "dns-name", value_name = "NAME")]
        dns_names: Vec<String>,
    },

    /// Hash and clear legacy raw voucher tokens in redemption history.
    BackfillRedemptions {
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
    },

    /// Create a database backup outside the panel process.
    Backup {
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        json: bool,
    },

    /// Create the owner account directly in the instance database (CLI only).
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

    /// Remove the cached instance token.
    Logout,

    /// Show the authenticated principal.
    Me,

    /// Open the interactive terminal UI.
    Tui,

    /// Print the raw action manifest.
    #[command(hide = true)]
    Manifest,

    /// List available actions.
    #[command(hide = true)]
    Actions,

    /// Show one action's fields, permissions, and confirmation.
    #[command(hide = true)]
    Show { action: String },

    /// Execute an action. Field values are `name=value`.
    #[command(hide = true)]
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

    /// Show master status (`server.status`).
    Status,

    /// Curated domain commands from the embedded CLI catalog.
    #[command(external_subcommand)]
    Curated(Vec<String>),
}

#[derive(Debug, Subcommand)]
enum ServiceCommand {
    /// Print a systemd unit, or write it with `--output`.
    Unit {
        /// Write the unit to this file instead of stdout.
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Run the service as this user.
        #[arg(long, value_name = "USER")]
        user: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    sheed::panel::telemetry::init();
    if let Err(error) = run().await {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

fn parse_cli() -> Cli {
    let mut command = Cli::command();
    if let Ok(catalog) = sheed::panel::surface::cli::CliCatalog::parse() {
        command = command.after_help(catalog.help_overview());
    }
    let matches = command.get_matches();
    <Cli as FromArgMatches>::from_arg_matches(&matches).unwrap_or_else(|error| error.exit())
}

async fn run() -> Result<()> {
    let cli = parse_cli();
    let instance = Instance::discover(cli.directory.clone(), cli.config.clone())?;
    let connection = ConnectionFlags::from_cli(&cli);

    match cli.command {
        Command::Init {
            name,
            database_url,
            generate_certs,
            force,
        } => {
            let report = init::init(
                instance,
                InitOptions {
                    name,
                    database_url,
                    generate_certs,
                    force,
                },
            )?;
            println!("initialized {}", report.root.display());
            println!("  config:     {}", report.config_path.display());
            if let Some(id) = report.instance_id {
                println!("  instance id: {id}");
            }
            println!(
                "  master key: {} ({})",
                report.key_path.display(),
                if report.created_key {
                    "created"
                } else {
                    "kept"
                }
            );
            println!("  token file: {}", report.token_path.display());
            println!("  database:   {}", redact_url(&report.database_url));
            println!(
                "  certs:      {}",
                if report.generated_certs {
                    "generated local CA + master certificate"
                } else {
                    "not configured (control runs insecure on loopback)"
                }
            );
            println!();
            println!("next:");
            println!("  sheed-panel -C {} serve", report.root.display());
            println!(
                "  sheed-panel -C {} setup --username root",
                report.root.display()
            );
        }
        Command::Config { json } => print_config(&instance, json)?,
        Command::Serve {
            api_listen,
            control_listen,
            database_url,
            key_file,
            tls_cert,
            tls_key,
            client_ca,
            no_control,
            insecure_control,
            drain_timeout,
        } => {
            let instance = instance.require_config()?;
            serve::serve(
                instance,
                ServeOptions {
                    api_listen,
                    control_listen,
                    database_url,
                    key_file,
                    tls_cert,
                    tls_key,
                    client_ca,
                    no_control,
                    insecure_control,
                    drain_timeout_seconds: drain_timeout,
                },
            )
            .await?;
        }
        Command::BackfillRedemptions { json } => {
            let instance = instance.require_config()?;
            let database_url = instance.database_url()?;
            let store = PgStore::connect_without_backfill(&database_url)
                .await
                .context("connecting to the instance database")?;
            let updated = store
                .backfill_redemption_tokens()
                .await
                .context("backfilling legacy redemption tokens")?;
            if json {
                println!("{}", serde_json::json!({ "updated": updated }));
            } else {
                println!("hashed and cleared {updated} legacy voucher token row(s)");
            }
        }
        Command::Backup { label, json } => {
            let instance = instance.require_config()?;
            let database_url = instance.database_url()?;
            let store = PgStore::connect(&database_url)
                .await
                .context("connecting to the instance database")?;
            let report = sheed::panel::backup::run(
                &store,
                &sheed::panel::backup::backup_directory(),
                label,
                now_secs(),
            )
            .await?;
            let value = json!({
                "path": report.path.display().to_string(),
                "manifest_path": report.manifest_path.display().to_string(),
                "size_bytes": report.size_bytes,
                "sha256": report.sha256,
                "label": report.label,
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                println!("backup: {}", report.path.display());
                println!("manifest: {}", report.manifest_path.display());
                println!("sha256: {}", report.sha256);
                println!("size:   {} bytes", report.size_bytes);
            }
        }
        Command::Service { command } => {
            let instance = instance.require_config()?;
            match command {
                ServiceCommand::Unit { output, user } => {
                    let executable =
                        std::env::current_exe().context("resolving the sheed executable")?;
                    match output {
                        Some(output) => {
                            let output = config::resolve(&instance.root, &output.to_string_lossy());
                            let path = service::write_unit(
                                &instance,
                                &executable,
                                user.as_deref(),
                                Some(&output),
                            )?;
                            println!("wrote {}", path.display());
                        }
                        None => print!("{}", systemd_unit(&instance, &executable, user.as_deref())),
                    }
                }
            }
        }
        Command::NodeCert {
            node_id,
            output,
            ca,
            ca_key,
            dns_names,
        } => {
            let instance = instance.require_config()?;
            issue_node_cert(&instance, &node_id, output, ca, ca_key, &dns_names)?;
        }
        Command::Setup { username, password } => {
            let instance = instance.require_config()?;
            let password = match password {
                Some(password) => password,
                None => prompt_new_password()?,
            };
            setup_owner(&instance, &username, &password, cli.save_token.clone()).await?;
        }
        Command::Logout => {
            let path = instance.token_path();
            match std::fs::remove_file(&path) {
                Ok(()) => println!("removed {}", path.display()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    eprintln!("no cached token at {}", path.display());
                }
                Err(error) => {
                    return Err(error).with_context(|| format!("removing {}", path.display()));
                }
            }
        }
        Command::Tui => {
            let options = connection.options(&instance, connection.save_token.clone())?;
            sheed::client::tui::run(options).await?;
        }
        Command::Curated(args) => {
            sheed::client::curated::run(&args, || {
                connection.options(&instance, connection.save_token.clone())
            })
            .await?;
        }
        command => {
            let command = to_client_command(command);
            let save_token = match &command {
                ClientCommand::Login { .. } => connection
                    .save_token
                    .clone()
                    .or_else(|| instance.config_path.exists().then(|| instance.token_path())),
                _ => connection.save_token.clone(),
            };
            let options = connection.options(&instance, save_token)?;
            sheed::client::execute(command, options).await?;
        }
    }
    Ok(())
}

async fn setup_owner(
    instance: &Instance,
    username: &str,
    password: &str,
    save_token: Option<PathBuf>,
) -> Result<()> {
    let username = username.trim();
    sheed::panel::actions::validate_panel_username(username).map_err(anyhow::Error::msg)?;
    if password.len() < 8 || password.len() > 256 {
        bail!("password must be between 8 and 256 characters");
    }

    let database_url = instance.database_url()?;
    let store = PgStore::connect(&database_url)
        .await
        .context("connecting to the instance database")?;
    if store.owner_exists().await? {
        bail!(
            "owner account already exists; use `sheed-panel -C {} login`",
            instance.root.display()
        );
    }

    let owner = store
        .create_owner(username, password, now_secs())
        .await
        .map_err(|error| match error {
            StoreError::Conflict(_) => anyhow::anyhow!("owner account already exists"),
            other => other.into(),
        })?;
    let now = now_secs();
    let token = store
        .create_api_key(
            owner.user_id,
            "cli",
            "Owner setup token",
            None,
            None,
            now,
            Some(now + 90 * 24 * 3600),
        )
        .await?
        .0;

    let token_path = save_token.unwrap_or_else(|| instance.token_path());
    config::write_private(&token_path, token.as_bytes())?;
    eprintln!("owner created: {} ({})", owner.username, owner.role);
    println!("{token}");
    eprintln!("saved token to {}", token_path.display());
    Ok(())
}

fn prompt_new_password() -> Result<String> {
    if !std::io::stdin().is_terminal() {
        bail!("pass --password when stdin is not a terminal");
    }
    let first = rpassword::prompt_password("Password: ")?;
    let second = rpassword::prompt_password("Confirm password: ")?;
    if first != second {
        bail!("passwords do not match");
    }
    Ok(first)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn issue_node_cert(
    instance: &Instance,
    node_id: &str,
    output: Option<PathBuf>,
    ca: Option<PathBuf>,
    ca_key: Option<PathBuf>,
    dns_names: &[String],
) -> Result<()> {
    let node_id = sheed::id::parse(node_id)
        .context("node id must be a machine-appointed 26-character ULID")?;
    let ca_path = ca
        .map(|path| config::resolve(&instance.root, &path.to_string_lossy()))
        .unwrap_or_else(|| instance.certs_dir().join("ca.crt"));
    let key_path = ca_key
        .map(|path| config::resolve(&instance.root, &path.to_string_lossy()))
        .or_else(|| std::env::var_os("SHEED_NODE_CA_KEY").map(std::path::PathBuf::from))
        .unwrap_or_else(|| instance.certs_dir().join("ca.key"));
    let ca_pem = std::fs::read_to_string(&ca_path)
        .with_context(|| format!("reading {}", ca_path.display()))?;
    let key_pem = std::fs::read_to_string(&key_path)
        .with_context(|| format!("reading {}", key_path.display()))?;
    let ca = sheed::transport::certs::GeneratedCa::from_pem(&ca_pem, &key_pem)
        .context("loading the CA certificate/key")?;
    let extra = dns_names.iter().map(String::as_str).collect::<Vec<&str>>();
    let cert = ca
        .issue_node(node_id, &extra)
        .context("issuing the node certificate")?;

    let output = output
        .map(|path| config::resolve(&instance.root, &path.to_string_lossy()))
        .unwrap_or_else(|| {
            instance
                .certs_dir()
                .join("issued")
                .join(format!("node-{node_id}"))
        });
    std::fs::create_dir_all(&output).with_context(|| format!("creating {}", output.display()))?;
    let cert_path = output.join("node.crt");
    let node_key_path = output.join("node.key");
    let ca_out = output.join("ca.crt");
    std::fs::write(&cert_path, &cert.cert_pem)
        .with_context(|| format!("writing {}", cert_path.display()))?;
    config::write_private(&node_key_path, cert.key_pem.as_bytes())?;
    std::fs::write(&ca_out, &ca.cert_pem)
        .with_context(|| format!("writing {}", ca_out.display()))?;

    println!("issued node {node_id} certificate");
    println!("  cert:        {}", cert_path.display());
    println!("  key:         {}", node_key_path.display());
    println!("  ca:          {}", ca_out.display());
    println!("  fingerprint: {}", hex::encode(cert.fingerprint));
    println!();
    println!("next on the node:");
    println!("  # the node config already contains id {node_id}; no --id is passed");
    println!("  sheed-node -C <node-dir> init --control tls://<panel>:54331 \\");
    println!(
        "    --ca {} --cert {} --key {}",
        ca_out.display(),
        cert_path.display(),
        node_key_path.display()
    );
    println!();
    println!("  # reverse control instead of dialing the panel:");
    println!("  # set [panel] listen and reverse_token, then point the panel at");
    println!("  # [[control.reverse]] url = wss://<this-cert-SAN>:<port>/control");
    Ok(())
}

struct ConnectionFlags {
    api_url: Option<String>,
    token: Option<String>,
    user: Option<String>,
    password: Option<String>,
    save_token: Option<PathBuf>,
}

impl ConnectionFlags {
    fn from_cli(cli: &Cli) -> Self {
        Self {
            api_url: cli.api_url.clone(),
            token: cli.token.clone(),
            user: cli.user.clone(),
            password: cli.password.clone(),
            save_token: cli.save_token.clone(),
        }
    }

    fn options(&self, instance: &Instance, save_token: Option<PathBuf>) -> Result<ClientOptions> {
        let token = if self.token.is_some() {
            self.token.clone()
        } else if self.user.is_some() {
            None
        } else {
            config::read_secret(&instance.token_path())?
        };
        let api_url = self.api_url.clone().unwrap_or_else(|| instance.api_url());
        Ok(ClientOptions {
            api_url,
            token,
            username: self.user.clone(),
            password: self.password.clone(),
            save_token,
        })
    }
}

fn to_client_command(command: Command) -> ClientCommand {
    match command {
        Command::Login { username, password } => ClientCommand::Login { username, password },
        Command::Me => ClientCommand::Me,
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
        Command::Status => ClientCommand::Status,
        Command::Tui => ClientCommand::Tui,
        other => unreachable!("not a client command: {other:?}"),
    }
}

fn print_config(instance: &Instance, json: bool) -> Result<()> {
    let database = instance
        .database_url()
        .map(|url| redact_url(&url))
        .unwrap_or_else(|_| "<not configured>".to_owned());
    let paths = json!({
        "root": instance.root.display().to_string(),
        "config": instance.config_path.display().to_string(),
        "name": instance.config.instance.name.clone(),
        "id": instance.config.instance.id.map(|id| id.to_string()),
        "api_url": instance.api_url(),
        "api_listen": instance.config.api.listen.clone(),
        "control_listen": instance.config.control.listen.clone(),
        "control_tls": instance.config.control.has_tls(),
        "database": database,
        "key_file": instance.key_path().display().to_string(),
        "token_file": instance.token_path().display().to_string(),
        "data": instance.data_dir().display().to_string(),
        "run": instance.run_dir().display().to_string(),
        "logs": instance.log_dir().display().to_string(),
        "certs": instance.certs_dir().display().to_string(),
        "secrets": instance.secrets_dir().display().to_string(),
        "services": instance.services_dir().display().to_string(),
    });
    if json {
        println!("{}", serde_json::to_string_pretty(&paths)?);
    } else {
        println!("root:      {}", instance.root.display());
        println!("config:    {}", instance.config_path.display());
        println!("name:      {}", instance.config.instance.name);
        println!(
            "id:        {}",
            instance
                .config
                .instance
                .id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "<missing>".to_owned())
        );
        println!(
            "api:       {} (listen {})",
            instance.api_url(),
            instance.config.api.listen
        );
        println!(
            "control:   {} ({})",
            instance.config.control.listen,
            if instance.config.control.has_tls() {
                "mTLS"
            } else {
                "insecure"
            }
        );
        println!("database:  {database}");
        println!("key:       {}", instance.key_path().display());
        println!("token:     {}", instance.token_path().display());
        println!("data:      {}", instance.data_dir().display());
        println!("run:       {}", instance.run_dir().display());
        println!("logs:      {}", instance.log_dir().display());
        println!("certs:     {}", instance.certs_dir().display());
        println!("secrets:   {}", instance.secrets_dir().display());
        println!("services:  {}", instance.services_dir().display());
    }
    Ok(())
}

/// Hide credentials in a database URL before printing it.
fn redact_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_owned();
    };
    let rest = &url[scheme_end + 3..];
    let Some(at) = rest.find('@') else {
        return url.to_owned();
    };
    format!("{}://***@{}", &url[..scheme_end], &rest[at + 1..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_database_credentials() {
        assert_eq!(
            redact_url("postgres://user:secret@db.example/sheed"),
            "postgres://***@db.example/sheed"
        );
        assert_eq!(
            redact_url("postgres://db.example/sheed"),
            "postgres://db.example/sheed"
        );
        assert_eq!(redact_url("not a url"), "not a url");
    }
}
