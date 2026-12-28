//! Curated CLI command catalog parsed from `cli.json`.
//!
//! The catalog is the CLI's design source: command paths, flags, help text,
//! confirmation copy, and table columns are authored here rather than derived
//! from the API manifest at runtime.

use serde::Deserialize;

use crate::api::{Confirm, Field};

use super::CLI_CATALOG;

#[derive(Debug, Clone, Deserialize)]
pub struct CliCatalog {
    pub surface: String,
    pub actions: Vec<CliAction>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CliAction {
    pub action: String,
    #[serde(default)]
    pub entries: Vec<String>,
    pub command: Vec<String>,
    pub summary: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub danger: String,
    #[serde(default)]
    pub confirm: Option<Confirm>,
    pub fields: Vec<CliField>,
    #[serde(default)]
    pub output: Option<CliOutput>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CliField {
    #[serde(flatten)]
    pub field: Field,
    #[serde(default)]
    pub flag: Option<String>,
}

impl CliField {
    pub fn flag(&self) -> String {
        self.flag
            .clone()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| self.field.name.replace('_', "-"))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CliOutput {
    Json,
    Table {
        list_key: String,
        columns: Vec<CliColumn>,
    },
}

#[derive(Debug, Clone, Deserialize)]
pub struct CliColumn {
    pub label: String,
    pub path: String,
}

impl CliCatalog {
    pub fn parse() -> Result<Self, String> {
        let catalog: Self = serde_json::from_str(CLI_CATALOG)
            .map_err(|error| format!("parsing curated CLI catalog: {error}"))?;
        if catalog.surface != "cli" {
            return Err(format!(
                "curated CLI catalog declares surface `{}`",
                catalog.surface
            ));
        }
        Ok(catalog)
    }

    pub fn find(&self, command: &[String]) -> Option<&CliAction> {
        self.actions
            .iter()
            .find(|entry| entry.command.as_slice() == command)
    }

    pub fn group_names(&self) -> Vec<String> {
        let mut groups = Vec::new();
        for action in &self.actions {
            if let Some(group) = action.command.first()
                && !groups.contains(group)
            {
                groups.push(group.clone());
            }
        }
        groups
    }

    pub fn help_overview(&self) -> String {
        let mut out = String::from("Curated commands (use `<command> --help` for flags):\n");
        for group in self.group_names() {
            let commands = self
                .actions
                .iter()
                .filter(|entry| entry.command.first() == Some(&group))
                .map(|entry| {
                    if entry.command.len() == 1 {
                        entry.command[0].clone()
                    } else {
                        entry.command[1..].join(" ")
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("  {group:<18} {commands}\n"));
        }
        out
    }
}
