//! `sheedctl` — a shell around the sheed action manifest.
//!
//! It fetches the manifest from the API and renders/executes whatever the
//! authenticated principal can see. There are no hardcoded per-action
//! arguments; the API's fields and confirmation dialogs are the contract.

use std::io::{IsTerminal, Write};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use reqwest::Client as HttpClient;
use serde_json::{Map, Value, json};
use sheed_api::{ActionSpec, ApiErrorBody, Field, FieldKind, Manifest};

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
}

struct ApiClient {
    http: HttpClient,
    base: String,
    token: Option<String>,
}

impl ApiClient {
    fn new(base: String, token: Option<String>) -> Result<Self> {
        Ok(Self {
            http: HttpClient::builder()
                .timeout(Duration::from_secs(30))
                .build()?,
            base: base.trim_end_matches('/').to_owned(),
            token,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    async fn get(&self, path: &str) -> Result<Value> {
        let mut request = self.http.get(self.url(path));
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        self.finish(request.send().await?).await
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        let mut request = self.http.post(self.url(path)).json(body);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        self.finish(request.send().await?).await
    }

    async fn finish(&self, response: reqwest::Response) -> Result<Value> {
        let status = response.status();
        let value: Value = response.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            if let Ok(error) = serde_json::from_value::<ApiErrorBody>(value.clone()) {
                bail!("{} ({})", error.error.message, error.error.code);
            }
            bail!("HTTP {status}: {value}");
        }
        Ok(value)
    }

    async fn manifest(&self) -> Result<Manifest> {
        let value = self.get("/api/v1/manifest").await?;
        serde_json::from_value(value).context("manifest response was not a valid manifest")
    }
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
    let client = ApiClient::new(cli.server.clone(), cli.token.clone())?;

    match cli.command {
        Command::Setup { username, password } => {
            let password = password.unwrap_or_else(read_password);
            let value = client
                .post(
                    "/api/v1/setup",
                    &json!({ "username": username, "password": password }),
                )
                .await?;
            print_auth("owner setup", &value);
        }
        Command::Login { username, password } => {
            let password = password.unwrap_or_else(read_password);
            let value = client
                .post(
                    "/api/v1/auth/login",
                    &json!({ "username": username, "password": password }),
                )
                .await?;
            print_auth("login", &value);
        }
        Command::Manifest => {
            let manifest = client.manifest().await?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        Command::Actions => {
            let manifest = client.manifest().await?;
            println!("{:<34} {:<16} TITLE", "ID", "CATEGORY");
            for action in &manifest.actions {
                println!("{:<34} {:<16} {}", action.id, action.category, action.title);
            }
        }
        Command::Show { action } => {
            let manifest = client.manifest().await?;
            let action = find_action(&manifest, &action)?;
            print_action(action);
        }
        Command::Run {
            action,
            fields,
            json,
            yes,
        } => {
            let manifest = client.manifest().await?;
            let action = find_action(&manifest, &action)?;
            let body = build_input(action, &fields, json.as_deref())?;
            confirm(action, yes)?;
            let value = client.post(&action.path, &Value::Object(body)).await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
    }
    Ok(())
}

fn print_auth(label: &str, value: &Value) {
    let token = value["token"].as_str().unwrap_or("<missing>");
    let username = value["principal"]["username"]
        .as_str()
        .unwrap_or("<unknown>");
    let role = value["principal"]["role"].as_str().unwrap_or("<unknown>");
    eprintln!("{label}: {username} ({role})");
    println!("{token}");
    eprintln!("Export it as SHEED_TOKEN for subsequent commands.");
}

fn read_password() -> String {
    rpassword::prompt_password("Password: ").unwrap_or_default()
}

fn find_action<'a>(manifest: &'a Manifest, id: &str) -> Result<&'a ActionSpec> {
    manifest
        .actions
        .iter()
        .find(|action| action.id == id)
        .with_context(|| format!("action `{id}` is not available to this principal"))
}

fn print_action(action: &ActionSpec) {
    println!("{} — {}", action.id, action.title);
    println!("{}", action.description);
    println!(
        "category={} safe={} permissions={}",
        action.category,
        action.safe,
        if action.permissions.is_empty() {
            "none".to_owned()
        } else {
            action.permissions.join(",")
        }
    );
    println!("result: {}", action.result);
    if let Some(confirm) = &action.confirm {
        println!("confirm: {} — {}", confirm.title, confirm.body);
    }
    if action.fields.is_empty() {
        println!("fields: none");
    } else {
        println!("fields:");
        for field in &action.fields {
            let required = if field.required {
                "required"
            } else {
                "optional"
            };
            let default = field
                .default
                .as_ref()
                .map(|value| format!(" default={value}"))
                .unwrap_or_default();
            println!(
                "  {:<24} {:<10} {:<12} {}{}",
                field.name,
                kind_name(field.kind),
                required,
                field.label,
                default
            );
            if !field.description.is_empty() {
                println!("      {}", field.description);
            }
            if !field.choices.is_empty() {
                let choices = field
                    .choices
                    .iter()
                    .map(|choice| format!("{}={}", choice.value, choice.label))
                    .collect::<Vec<_>>()
                    .join(", ");
                println!("      choices: {choices}");
            }
        }
    }
}

fn kind_name(kind: FieldKind) -> &'static str {
    match kind {
        FieldKind::String => "string",
        FieldKind::Text => "text",
        FieldKind::Secret => "secret",
        FieldKind::Integer => "integer",
        FieldKind::Boolean => "boolean",
        FieldKind::Select => "select",
        FieldKind::Json => "json",
    }
}

fn build_input(
    action: &ActionSpec,
    fields: &[String],
    json_body: Option<&str>,
) -> Result<Map<String, Value>> {
    let mut body = match json_body {
        Some(raw) => {
            let value: Value = serde_json::from_str(raw).context("--json is not valid JSON")?;
            value
                .as_object()
                .cloned()
                .context("--json must be a JSON object")?
        }
        None => Map::new(),
    };

    for pair in fields {
        let (name, raw) = pair
            .split_once('=')
            .with_context(|| format!("field `{pair}` must be name=value"))?;
        let field = action
            .fields
            .iter()
            .find(|field| field.name == name)
            .with_context(|| format!("action `{}` has no field `{name}`", action.id))?;
        body.insert(name.to_owned(), parse_field_value(field, raw)?);
    }

    let interactive = std::io::stdin().is_terminal();
    let mut missing = Vec::new();
    for field in &action.fields {
        if field.required && !body.contains_key(&field.name) {
            if !interactive {
                missing.push(field.name.clone());
                continue;
            }
            let value = prompt_field(field)?;
            body.insert(field.name.clone(), value);
        }
    }
    if !missing.is_empty() {
        bail!(
            "missing required fields: {}. Use --field name=value or --json",
            missing.join(", ")
        );
    }
    Ok(body)
}

fn prompt_field(field: &Field) -> Result<Value> {
    let raw = if field.kind == FieldKind::Secret {
        rpassword::prompt_password(format!("{}: ", field.label))?
    } else {
        print!("{}: ", field.label);
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        line.trim_end().to_owned()
    };
    parse_field_value(field, &raw)
}

fn parse_field_value(field: &Field, raw: &str) -> Result<Value> {
    let value = match field.kind {
        FieldKind::Integer => {
            let number: i64 = raw
                .parse()
                .with_context(|| format!("`{}` must be an integer", field.label))?;
            Value::from(number)
        }
        FieldKind::Boolean => {
            let boolean = match raw {
                "true" | "1" | "yes" | "y" => true,
                "false" | "0" | "no" | "n" => false,
                _ => bail!("`{}` must be true or false", field.label),
            };
            Value::Bool(boolean)
        }
        FieldKind::Json => serde_json::from_str(raw)
            .with_context(|| format!("`{}` must be valid JSON", field.label))?,
        FieldKind::Select => {
            if !field.choices.iter().any(|choice| choice.value == raw) {
                let choices = field
                    .choices
                    .iter()
                    .map(|choice| choice.value.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                bail!("`{}` must be one of: {choices}", field.label);
            }
            Value::String(raw.to_owned())
        }
        FieldKind::String | FieldKind::Text | FieldKind::Secret => Value::String(raw.to_owned()),
    };
    Ok(value)
}

fn confirm(action: &ActionSpec, yes: bool) -> Result<()> {
    if yes {
        return Ok(());
    }
    let Some(confirm) = &action.confirm else {
        return Ok(());
    };
    if !std::io::stdin().is_terminal() {
        bail!("`{}` requires confirmation; pass --yes", action.id);
    }
    println!("\n{}\n{}", confirm.title, confirm.body);
    print!("Type 'y' to {}: ", confirm.confirm_label);
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    if matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        bail!("cancelled")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sheed_api::{ActionSpec, DangerLevel, Field, FieldKind};

    fn action() -> ActionSpec {
        ActionSpec {
            id: "test.echo".into(),
            title: "Echo".into(),
            description: String::new(),
            category: "overview".into(),
            method: "POST".into(),
            path: "/api/v1/actions/test.echo".into(),
            permissions: vec![],
            fields: vec![
                Field::new("text", "Text", FieldKind::String).required(),
                Field::new("count", "Count", FieldKind::Integer)
                    .required()
                    .min(1),
                Field::new("enabled", "Enabled", FieldKind::Boolean),
                Field::new("mode", "Mode", FieldKind::Select)
                    .choices([("fast", "Fast"), ("safe", "Safe")]),
                Field::new("extra", "Extra", FieldKind::Json),
            ],
            confirm: None,
            danger: DangerLevel::Normal,
            result: String::new(),
            safe: false,
        }
    }

    #[test]
    fn parses_typed_fields() {
        let action = action();
        let body = build_input(
            &action,
            &[
                "text=hello".into(),
                "count=3".into(),
                "enabled=yes".into(),
                "mode=safe".into(),
                "extra={\"a\":1}".into(),
            ],
            None,
        )
        .unwrap();
        assert_eq!(body["text"], "hello");
        assert_eq!(body["count"], 3);
        assert_eq!(body["enabled"], true);
        assert_eq!(body["mode"], "safe");
        assert_eq!(body["extra"]["a"], 1);
    }

    #[test]
    fn rejects_unknown_invalid_and_missing_fields() {
        let action = action();
        assert!(build_input(&action, &["bogus=1".into()], None).is_err());
        assert!(build_input(&action, &["count=no".into()], None).is_err());
        assert!(build_input(&action, &["mode=slow".into()], None).is_err());
        assert!(build_input(&action, &["text=hello".into()], None).is_err());
    }

    #[test]
    fn json_body_and_field_override() {
        let action = action();
        let body = build_input(
            &action,
            &["text=field".into()],
            Some("{\"count\":2,\"text\":\"json\"}"),
        )
        .unwrap();
        assert_eq!(body["count"], 2);
        assert_eq!(body["text"], "field");
    }
}
