//! Curated TUI catalog parsed from `tui.json`.

use serde::Deserialize;

use crate::api::{Confirm, Field};

use super::TUI_CATALOG;

#[derive(Debug, Clone, Deserialize)]
pub struct TuiCatalog {
    pub surface: String,
    pub screens: Vec<TuiScreen>,
    pub actions: Vec<TuiAction>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TuiScreen {
    pub id: String,
    pub title: String,
    pub load_action: String,
    #[serde(default)]
    pub list_key: Option<String>,
    #[serde(default)]
    pub row_key: Option<String>,
    #[serde(default)]
    pub columns: Vec<TuiColumn>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TuiColumn {
    pub label: String,
    pub path: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TuiAction {
    pub action: String,
    #[serde(default)]
    pub entries: Vec<String>,
    #[serde(default)]
    pub screen: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub danger: String,
    #[serde(default)]
    pub confirm: Option<Confirm>,
    pub fields: Vec<Field>,
}

impl TuiCatalog {
    pub fn parse() -> Result<Self, String> {
        let catalog: Self = serde_json::from_str(TUI_CATALOG)
            .map_err(|error| format!("parsing curated TUI catalog: {error}"))?;
        if catalog.surface != "tui" {
            return Err(format!(
                "curated TUI catalog declares surface `{}`",
                catalog.surface
            ));
        }
        Ok(catalog)
    }

    pub fn action(&self, id: &str) -> Option<&TuiAction> {
        self.actions.iter().find(|entry| entry.action == id)
    }
}
