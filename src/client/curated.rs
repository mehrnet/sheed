//! Curated CLI commands driven by the static CLI catalog.

use std::io::{IsTerminal, Write};

use anyhow::{Context, Result, bail};
use clap::{Arg, ArgAction, Command, error::ErrorKind};
use serde_json::{Map, Value};

use crate::api::FieldKind;
use crate::panel::surface::cli::{CliAction, CliCatalog, CliOutput};

use super::{ApiClient, ClientOptions, parse_field_value};

const GROUP_ORDER: &[&str] = &[
    "users",
    "nodes",
    "inbounds",
    "outbounds",
    "access-groups",
    "templates",
    "vouchers",
    "subscription-page",
    "api-keys",
    "admins",
    "notifications",
    "alerts",
    "jobs",
    "journal",
    "system",
    "routing",
    "update",
    "account",
];

pub fn command(catalog: &CliCatalog) -> Command {
    let mut root = Command::new("sheed-panel")
        .bin_name("sheed-panel")
        .about("Curated sheed panel commands")
        .arg(
            Arg::new("json")
                .long("json")
                .action(ArgAction::SetTrue)
                .global(true)
                .help("Print the raw JSON response"),
        )
        .arg(
            Arg::new("yes")
                .long("yes")
                .short('y')
                .action(ArgAction::SetTrue)
                .global(true)
                .help("Skip confirmation prompts"),
        );
    let mut groups = Vec::new();
    for name in GROUP_ORDER {
        if catalog.group_names().iter().any(|group| group == name) {
            groups.push((*name).to_owned());
        }
    }
    for name in catalog.group_names() {
        if !groups.contains(&name) {
            groups.push(name);
        }
    }
    for group_name in groups {
        let mut group = Command::new(group_name.clone()).about(format!("Manage {group_name}"));
        let mut has_subcommand = false;
        for action in catalog
            .actions
            .iter()
            .filter(|entry| entry.command.first().map(String::as_str) == Some(group_name.as_str()))
        {
            let Some(sub_name) = action.command.get(1) else {
                continue;
            };
            let mut sub = Command::new(sub_name.clone()).about(action.summary.clone());
            if !action.description.is_empty() {
                sub = sub.long_about(action.description.clone());
            }
            for field in &action.fields {
                sub = sub.arg(field_arg(field));
            }
            group = group.subcommand(sub);
            has_subcommand = true;
        }
        if has_subcommand {
            root = root.subcommand(group);
        }
    }
    root
}

fn field_arg(field: &crate::panel::surface::cli::CliField) -> Arg {
    let flag = field.flag();
    let value_name = flag.replace('-', "_").to_uppercase();
    let mut help = field.field.label.clone();
    if !field.field.description.is_empty() {
        help.push_str(" — ");
        help.push_str(&field.field.description);
    }
    if !field.field.choices.is_empty() {
        help.push_str(" (choices: ");
        help.push_str(
            &field
                .field
                .choices
                .iter()
                .map(|choice| choice.value.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        );
        help.push(')');
    }
    let mut arg = Arg::new(field.field.name.clone())
        .long(flag)
        .help(help)
        .action(ArgAction::Set);
    if field.field.kind == FieldKind::Boolean {
        arg = arg
            .num_args(0..=1)
            .default_missing_value("true")
            .value_name("BOOL");
    } else {
        arg = arg.value_name(value_name);
    }
    if field.field.required && field.field.default.is_none() {
        arg = arg.required(true);
    }
    arg
}

pub async fn run(args: &[String], options: impl FnOnce() -> Result<ClientOptions>) -> Result<()> {
    let catalog = CliCatalog::parse().map_err(anyhow::Error::msg)?;
    let command = command(&catalog);
    let matches = match command
        .try_get_matches_from(std::iter::once("sheed-panel".to_owned()).chain(args.iter().cloned()))
    {
        Ok(matches) => matches,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            error.print()?;
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    let Some((group_name, group_matches)) = matches.subcommand() else {
        bail!("missing curated command; run `sheed-panel --help`");
    };
    let Some((sub_name, sub_matches)) = group_matches.subcommand() else {
        bail!("missing subcommand for `{group_name}`");
    };
    let action = catalog
        .find(&[group_name.to_owned(), sub_name.to_owned()])
        .with_context(|| format!("unknown curated command `{group_name} {sub_name}`"))?;
    let json = matches.get_flag("json");
    let yes = matches.get_flag("yes");
    let body = build_body(action, sub_matches)?;
    confirm(action, yes)?;
    let options = options()?;
    let api = ApiClient::from_options(&options).await?;
    let result = api.action(&action.action, &Value::Object(body)).await?;
    print_result(action, &result, json)?;
    Ok(())
}

fn build_body(action: &CliAction, matches: &clap::ArgMatches) -> Result<Map<String, Value>> {
    let mut body = Map::new();
    for field in &action.fields {
        let Some(raw) = matches.get_one::<String>(&field.field.name) else {
            if field.field.required && field.field.default.is_none() {
                bail!(
                    "missing required option --{} ({})",
                    field.flag(),
                    field.field.label
                );
            }
            continue;
        };
        let value = parse_field_value(&field.field, raw)
            .with_context(|| format!("invalid --{}", field.flag()))?;
        field
            .field
            .validate(&value)
            .with_context(|| format!("invalid --{}", field.flag()))?;
        body.insert(field.field.name.clone(), value);
    }
    Ok(body)
}

fn confirm(action: &CliAction, yes: bool) -> Result<()> {
    if yes {
        return Ok(());
    }
    let Some(confirm) = &action.confirm else {
        return Ok(());
    };
    if !std::io::stdin().is_terminal() {
        bail!("`{}` requires confirmation; pass --yes", action.action);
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

fn print_result(action: &CliAction, result: &Value, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(result)?);
        return Ok(());
    }
    if let Some(CliOutput::Table { list_key, columns }) = &action.output
        && let Some(rows) = result.get(list_key.as_str()).and_then(Value::as_array)
    {
        print_table(columns, rows);
        return Ok(());
    }
    if let Some(CliOutput::Json) = &action.output {
        println!("{}", serde_json::to_string_pretty(result)?);
        return Ok(());
    }
    if let Some(CliOutput::Table { .. }) = &action.output {
        // Unexpected shape: keep the response inspectable.
        println!("{}", serde_json::to_string_pretty(result)?);
        return Ok(());
    }
    println!("{}", serde_json::to_string_pretty(result)?);
    Ok(())
}

fn print_table(columns: &[crate::panel::surface::cli::CliColumn], rows: &[Value]) {
    let mut widths: Vec<usize> = columns.iter().map(|column| column.label.len()).collect();
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            columns
                .iter()
                .enumerate()
                .map(|(index, column)| {
                    let text = value_at(row, &column.path)
                        .map(display_value)
                        .unwrap_or_else(|| "—".to_owned());
                    widths[index] = widths[index].max(text.chars().count().min(48));
                    text
                })
                .collect()
        })
        .collect();
    let header = columns
        .iter()
        .enumerate()
        .map(|(index, column)| format!("{:<width$}", column.label, width = widths[index]))
        .collect::<Vec<_>>()
        .join("  ");
    println!("{header}");
    let divider = widths
        .iter()
        .map(|width| "-".repeat(*width))
        .collect::<Vec<_>>()
        .join("  ");
    println!("{divider}");
    for row in cells {
        let line = row
            .iter()
            .enumerate()
            .map(|(index, cell)| {
                let truncated: String = cell.chars().take(48).collect();
                format!("{:<width$}", truncated, width = widths[index])
            })
            .collect::<Vec<_>>()
            .join("  ");
        println!("{}", line.trim_end());
    }
}

fn value_at<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.')
        .try_fold(value, |current, segment| current.get(segment))
}

fn display_value(value: &Value) -> String {
    let text = match value {
        Value::Null => "—".to_owned(),
        Value::String(value) => value.clone(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        other => other.to_string(),
    };
    text.replace(['\n', '\r'], " ")
}
