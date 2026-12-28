//! Manifest-driven client for the sheed HTTP API.
//!
//! This is the shared implementation behind `sheed-panel` and the compatibility
//! `sheed-panel` binary. The client never hardcodes an action: it fetches
//! `/api/v1/manifest`, then renders, prompts for, and executes the fields the
//! API describes.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use crate::api::{ActionSpec, ApiErrorBody, Field, FieldKind, Manifest};
use crate::config_fs::write_private_line;
use anyhow::{Context, Result, bail};
use reqwest::Client as HttpClient;
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::{Map, Value, json};

/// Connection and credential options for one CLI invocation.
#[derive(Debug, Clone, Default)]
pub struct ClientOptions {
    /// Base URL, for example `http://127.0.0.1:54330`.
    pub api_url: String,
    /// Pre-authenticated bearer token.
    pub token: Option<String>,
    /// Username for automatic login when no token is supplied.
    pub username: Option<String>,
    /// Password for automatic login. Prompted on a TTY when absent.
    pub password: Option<String>,
    /// Write a newly issued token here with mode `0600`.
    pub save_token: Option<PathBuf>,
}

/// Client-side commands. Server/instance commands live in the `sheed-panel` binary.
#[derive(Debug, Clone)]
pub enum ClientCommand {
    /// Log in and print a bearer token.
    Login {
        username: String,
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
        fields: Vec<String>,
        json: Option<String>,
        yes: bool,
    },
    /// Show the authenticated principal.
    Me,
    /// Show master status (`server.status`).
    Status,
    /// Open the interactive terminal UI.
    Tui,
}

/// Execute one client command against `options.api_url`.
pub async fn execute(command: ClientCommand, options: ClientOptions) -> Result<()> {
    if matches!(&command, ClientCommand::Tui) {
        return tui::run(options).await;
    }
    let client =
        ApiClient::new(options.api_url.clone(), options.token.clone())?.with_credentials(&options);

    match command {
        ClientCommand::Login { username, password } => {
            let password = password.unwrap_or_else(read_password);
            let value = client
                .post_public(
                    "/api/v1/auth/login",
                    &json!({ "username": username, "password": password }),
                )
                .await?;
            print_auth("login", &value);
            save_token(&value, options.save_token.as_ref())?;
        }
        ClientCommand::Manifest => {
            let manifest = client.manifest().await?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        ClientCommand::Actions => {
            let manifest = client.manifest().await?;
            println!("{:<34} {:<16} TITLE", "ID", "CATEGORY");
            for action in &manifest.actions {
                println!("{:<34} {:<16} {}", action.id, action.category, action.title);
            }
        }
        ClientCommand::Show { action } => {
            let manifest = client.manifest().await?;
            let action = find_action(&manifest, &action)?;
            print_action(action);
        }
        ClientCommand::Run {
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
        ClientCommand::Me => {
            let value = client.authenticated().await?.get("/api/v1/me").await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        ClientCommand::Status => {
            let value = client
                .authenticated()
                .await?
                .post("/api/v1/actions/server.status", &json!({}))
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        ClientCommand::Tui => unreachable!("handled before building the base client"),
    }
    Ok(())
}

pub struct ApiClient {
    http: HttpClient,
    base: String,
    base_url: reqwest::Url,
    token: Option<String>,
    options: ClientOptions,
}

impl ApiClient {
    /// Build an authenticated API client from CLI/TUI connection options.
    pub async fn from_options(options: &ClientOptions) -> Result<Self> {
        Self::new(options.api_url.clone(), options.token.clone())?
            .with_credentials(options)
            .authenticated()
            .await
    }

    /// Execute one panel action by id.
    pub async fn action(&self, action_id: &str, body: &Value) -> Result<Value> {
        let path = format!("/api/v1/actions/{action_id}");
        validate_local_api_path(&path)?;
        self.post(&path, body).await
    }

    /// Read the authenticated principal.
    pub async fn principal(&self) -> Result<crate::api::Principal> {
        let value = self.get("/api/v1/me").await?;
        serde_json::from_value(value).context("decoding principal")
    }

    fn new(base: String, token: Option<String>) -> Result<Self> {
        let base = base.trim_end_matches('/').to_owned();
        if base.is_empty() {
            bail!("no API URL; pass --api-url or set SHEED_API_URL");
        }
        let base_url = reqwest::Url::parse(&base).context("API URL is not a valid URL")?;
        if !matches!(base_url.scheme(), "http" | "https") {
            bail!("API URL must use http or https");
        }
        if base_url.query().is_some() || base_url.fragment().is_some() {
            bail!("API URL must not contain a query or fragment");
        }
        let mut headers = HeaderMap::new();
        headers.insert("x-sheed-client", HeaderValue::from_static("cli"));
        headers.insert(
            "x-sheed-client-version",
            HeaderValue::from_static(crate::update::VERSION),
        );
        Ok(Self {
            http: HttpClient::builder()
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .default_headers(headers)
                .build()?,
            base,
            base_url,
            token,
            options: ClientOptions::default(),
        })
    }

    /// Attach credentials for automatic login.
    fn with_credentials(mut self, options: &ClientOptions) -> Self {
        self.options.username = options.username.clone();
        self.options.password = options.password.clone();
        self
    }

    fn url(&self, path: &str) -> Result<String> {
        validate_local_api_path(path)?;
        let joined = reqwest::Url::parse(&format!("{}{}", self.base, path))
            .context("resolved API path is not a valid URL")?;
        if joined.origin() != self.base_url.origin() || joined.scheme() != self.base_url.scheme() {
            bail!("refusing to send credentials outside the API origin");
        }
        Ok(joined.to_string())
    }

    async fn get(&self, path: &str) -> Result<Value> {
        let mut request = self.http.get(self.url(path)?);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        self.finish(request.send().await?).await
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        let mut request = self.http.post(self.url(path)?).json(body);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        self.finish(request.send().await?).await
    }

    async fn post_public(&self, path: &str, body: &Value) -> Result<Value> {
        self.finish(self.http.post(self.url(path)?).json(body).send().await?)
            .await
    }

    /// Ensure a token exists, logging in with the supplied credentials if not.
    async fn authenticated(mut self) -> Result<Self> {
        if self.token.is_some() {
            return Ok(self);
        }
        let Some(username) = self.options.username.clone() else {
            bail!("no API token; pass --token, --user/--password, or run `sheed login`");
        };
        let password = self.options.password.clone().unwrap_or_else(read_password);
        let value = self
            .post_public(
                "/api/v1/auth/login",
                &json!({ "username": username, "password": password }),
            )
            .await?;
        let token = value["token"]
            .as_str()
            .context("login response did not contain a token")?
            .to_owned();
        eprintln!("authenticated as {username}");
        self.token = Some(token);
        Ok(self)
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
        let client = self.clone_authenticated().await?;
        let value = client.get("/api/v1/manifest").await?;
        let manifest: Manifest =
            serde_json::from_value(value).context("manifest response was not a valid manifest")?;
        for action in &manifest.actions {
            validate_local_api_path(&action.path)
                .with_context(|| format!("manifest action `{}` has an unsafe path", action.id))?;
            client.url(&action.path).with_context(|| {
                format!("manifest action `{}` escapes the API origin", action.id)
            })?;
        }
        Ok(manifest)
    }

    async fn clone_authenticated(&self) -> Result<Self> {
        Self {
            http: self.http.clone(),
            base: self.base.clone(),
            base_url: self.base_url.clone(),
            token: self.token.clone(),
            options: self.options.clone(),
        }
        .authenticated()
        .await
    }
}

fn print_auth(label: &str, value: &Value) {
    let token = value["token"].as_str().unwrap_or("<missing>");
    let username = value["principal"]["username"]
        .as_str()
        .unwrap_or("<unknown>");
    let role = value["principal"]["role"].as_str().unwrap_or("<unknown>");
    eprintln!("{label}: {username} ({role})");
    println!("{token}");
    eprintln!("Use it with --token or SHEED_TOKEN for subsequent commands.");
}

fn save_token(value: &Value, path: Option<&PathBuf>) -> Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    let token = value["token"]
        .as_str()
        .context("response did not contain a token")?;
    write_private_line(path, token.as_bytes())?;
    eprintln!("saved token to {}", path.display());
    Ok(())
}

fn read_password() -> String {
    rpassword::prompt_password("Password: ").unwrap_or_default()
}

fn validate_local_api_path(path: &str) -> Result<()> {
    if !path.starts_with('/') || path.starts_with("//") {
        bail!("API path must be a single leading-slash local path");
    }
    if path.contains("://")
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
        || path.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        bail!("API path contains unsafe URL characters");
    }
    if path
        .split('/')
        .any(|segment| segment == ".." || segment == ".")
    {
        bail!("API path must not contain dot segments");
    }
    Ok(())
}

/// Find an action in a manifest.
pub fn find_action<'a>(manifest: &'a Manifest, id: &str) -> Result<&'a ActionSpec> {
    manifest
        .actions
        .iter()
        .find(|action| action.id == id)
        .with_context(|| format!("action `{id}` is not available to this principal"))
}

/// Render one action's contract for `sheed show`.
pub fn print_action(action: &ActionSpec) {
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
        FieldKind::MultiSelect => "multi_select",
        FieldKind::Json => "json",
    }
}

/// Build a typed request body from `--field` pairs and/or `--json`.
pub fn build_input(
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

pub(crate) fn parse_field_value(field: &Field, raw: &str) -> Result<Value> {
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
        FieldKind::MultiSelect => {
            let selected: Vec<String> = if raw.trim_start().starts_with('[') {
                serde_json::from_str(raw)
                    .with_context(|| format!("`{}` must be a JSON string array", field.label))?
            } else {
                raw.split([',', ' '])
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_owned)
                    .collect()
            };
            for item in &selected {
                if !field.choices.iter().any(|choice| choice.value == *item) {
                    let choices = field
                        .choices
                        .iter()
                        .map(|choice| choice.value.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    bail!(
                        "`{}` must contain only these choices: {choices}",
                        field.label
                    );
                }
            }
            Value::Array(selected.into_iter().map(Value::String).collect())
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
mod tests;

pub mod curated;
pub mod tui;
