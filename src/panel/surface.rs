//! Curated surface catalogs and API/CLI/TUI/WebUI parity inventory.
//!
//! The API action catalog remains the backend contract. Each user-facing
//! surface owns a separate, hand-authored catalog of the actions and fields it
//! actually exposes. This module validates those catalogs and computes the gap
//! report consumed by `tests/surface_parity.rs` and `docs/surface-parity.md`.
//!
//! Surface catalogs are deliberately static JSON files, not generated from the
//! API manifest at runtime. Adding an API action or field must be followed by
//! an explicit CLI/TUI/WebUI design change; until then the parity baseline must
//! be updated to acknowledge the gap.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::panel::actions;

pub mod cli;
pub mod tui;

pub const CLI_CATALOG: &str = include_str!("surface/cli.json");
pub const TUI_CATALOG: &str = include_str!("surface/tui.json");
pub const WEB_CATALOG: &str = include_str!("../../web/src/surface.json");

pub const SURFACES: [&str; 3] = ["cli", "tui", "web"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceCatalog {
    pub surface: String,
    pub actions: Vec<SurfaceAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceAction {
    /// API action id covered by this surface entry.
    pub action: String,
    /// Human-readable commands, screens, or pages where the action is exposed.
    pub entries: Vec<String>,
    /// API field names explicitly represented by this surface design.
    #[serde(default)]
    pub fields: Vec<SurfaceFieldRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceFieldRef {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiAction {
    pub id: String,
    pub category: String,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceGaps {
    pub version: u32,
    pub missing_actions: BTreeMap<String, Vec<String>>,
    pub missing_fields: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

#[derive(Debug, Clone, Default)]
pub struct SurfaceCatalogs {
    pub catalogs: BTreeMap<String, SurfaceCatalog>,
}

pub fn api_actions() -> Vec<ApiAction> {
    actions::specs()
        .into_iter()
        .map(|spec| ApiAction {
            id: spec.id,
            category: spec.category,
            fields: spec.fields.into_iter().map(|field| field.name).collect(),
        })
        .collect()
}

pub fn parse_catalog(surface: &str, text: &str) -> Result<SurfaceCatalog, String> {
    let catalog: SurfaceCatalog = serde_json::from_str(text)
        .map_err(|error| format!("{surface} catalog is not valid JSON: {error}"))?;
    if catalog.surface != surface {
        return Err(format!(
            "{surface} catalog declares surface `{}`",
            catalog.surface
        ));
    }
    Ok(catalog)
}

pub fn catalogs() -> Result<SurfaceCatalogs, String> {
    let sources = [
        ("cli", CLI_CATALOG),
        ("tui", TUI_CATALOG),
        ("web", WEB_CATALOG),
    ];
    let mut catalogs = BTreeMap::new();
    for (surface, text) in sources {
        catalogs.insert(surface.to_owned(), parse_catalog(surface, text)?);
    }
    Ok(SurfaceCatalogs { catalogs })
}

pub fn validate_catalogs(api: &[ApiAction], catalogs: &SurfaceCatalogs) -> Result<(), Vec<String>> {
    let api_by_id: BTreeMap<&str, &ApiAction> = api
        .iter()
        .map(|action| (action.id.as_str(), action))
        .collect();
    let mut errors = Vec::new();
    for surface in SURFACES {
        let Some(catalog) = catalogs.catalogs.get(surface) else {
            errors.push(format!("missing `{surface}` catalog"));
            continue;
        };
        let mut seen = BTreeSet::new();
        for entry in &catalog.actions {
            if !seen.insert(entry.action.as_str()) {
                errors.push(format!(
                    "{surface}: duplicate action entry `{}`",
                    entry.action
                ));
            }
            let Some(action) = api_by_id.get(entry.action.as_str()) else {
                errors.push(format!("{surface}: unknown API action `{}`", entry.action));
                continue;
            };
            if entry.entries.is_empty() || entry.entries.iter().any(|value| value.trim().is_empty())
            {
                errors.push(format!(
                    "{surface}: `{}` must name at least one implemented entry",
                    entry.action
                ));
            }
            let api_fields: BTreeSet<&str> = action.fields.iter().map(String::as_str).collect();
            let mut seen_fields = BTreeSet::new();
            for field in &entry.fields {
                let name = field.name.as_str();
                if !api_fields.contains(name) {
                    errors.push(format!(
                        "{surface}: `{}` lists unknown field `{name}`",
                        entry.action
                    ));
                }
                if !seen_fields.insert(name) {
                    errors.push(format!(
                        "{surface}: `{}` lists field `{name}` more than once",
                        entry.action
                    ));
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

pub fn compute_gaps(api: &[ApiAction], catalogs: &SurfaceCatalogs) -> SurfaceGaps {
    let mut gaps = SurfaceGaps {
        version: 1,
        ..SurfaceGaps::default()
    };
    for surface in SURFACES {
        let catalog = catalogs.catalogs.get(surface);
        let entries: BTreeMap<&str, &SurfaceAction> = catalog
            .map(|catalog| {
                catalog
                    .actions
                    .iter()
                    .map(|entry| (entry.action.as_str(), entry))
                    .collect()
            })
            .unwrap_or_default();
        let mut missing_actions = Vec::new();
        let mut missing_fields = BTreeMap::new();
        for action in api {
            let Some(entry) = entries.get(action.id.as_str()) else {
                missing_actions.push(action.id.clone());
                continue;
            };
            let covered: BTreeSet<&str> = entry
                .fields
                .iter()
                .map(|field| field.name.as_str())
                .collect();
            let mut fields: Vec<String> = action
                .fields
                .iter()
                .filter(|field| !covered.contains(field.as_str()))
                .cloned()
                .collect();
            fields.sort();
            if !fields.is_empty() {
                missing_fields.insert(action.id.clone(), fields);
            }
        }
        missing_actions.sort();
        gaps.missing_actions
            .insert(surface.to_owned(), missing_actions);
        gaps.missing_fields
            .insert(surface.to_owned(), missing_fields);
    }
    gaps
}

pub fn baseline_file_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("docs")
        .join("surface-gaps.json")
}

pub fn report_file_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("docs")
        .join("surface-parity.md")
}

pub fn gaps_json(gaps: &SurfaceGaps) -> String {
    serde_json::to_string_pretty(gaps).expect("surface gaps serialize") + "\n"
}

pub fn report_markdown(
    api: &[ApiAction],
    catalogs: &SurfaceCatalogs,
    gaps: &SurfaceGaps,
) -> String {
    let mut out = String::new();
    out.push_str("# Surface parity\n\n");
    out.push_str(
        "Generated from the API action catalog and the curated CLI, TUI, and WebUI surface\n\
         catalogs. Catalogs live in `src/panel/surface/cli.json`,\n\
         `src/panel/surface/tui.json`, and `web/src/surface.json`. Each surface has its own\n\
         hand-authored catalog; API actions are never used to generate UI or navigation at\n\
         runtime. Gaps are tracked in `docs/surface-gaps.json` and enforced by\n\
         `tests/surface_parity.rs`. Remaining gaps are implemented manually, one surface\n\
         family at a time.\n\n",
    );
    out.push_str("Refresh after changing catalogs or baselining new API additions:\n\n");
    out.push_str(
        "```bash\nSHEED_UPDATE_SURFACE_PARITY=1 cargo test --test surface_parity\n```\n\n",
    );
    out.push_str("## Summary\n\n");
    out.push_str(
        "| Surface | Actions covered | Actions missing | Fields covered | Fields missing |\n",
    );
    out.push_str("|---|---:|---:|---:|---:|\n");
    let total_actions = api.len();
    let total_fields: usize = api.iter().map(|action| action.fields.len()).sum();
    for surface in SURFACES {
        let catalog = catalogs.catalogs.get(surface);
        let entries: BTreeMap<&str, &SurfaceAction> = catalog
            .map(|catalog| {
                catalog
                    .actions
                    .iter()
                    .map(|entry| (entry.action.as_str(), entry))
                    .collect()
            })
            .unwrap_or_default();
        let covered_fields: usize = api
            .iter()
            .filter_map(|action| {
                entries.get(action.id.as_str()).map(|entry| {
                    let covered: BTreeSet<&str> = entry
                        .fields
                        .iter()
                        .map(|field| field.name.as_str())
                        .collect();
                    action
                        .fields
                        .iter()
                        .filter(|field| covered.contains(field.as_str()))
                        .count()
                })
            })
            .sum();
        let missing_actions = gaps.missing_actions.get(surface).map(Vec::len).unwrap_or(0);
        out.push_str(&format!(
            "| {} | {} / {} | {} | {} / {} | {} |\n",
            surface.to_uppercase(),
            total_actions.saturating_sub(missing_actions),
            total_actions,
            missing_actions,
            covered_fields,
            total_fields,
            total_fields.saturating_sub(covered_fields),
        ));
    }
    out.push('\n');
    for surface in SURFACES {
        out.push_str(&format!("## {}\n\n", surface.to_uppercase()));
        out.push_str("### Missing actions\n\n");
        let missing = gaps
            .missing_actions
            .get(surface)
            .cloned()
            .unwrap_or_default();
        if missing.is_empty() {
            out.push_str("None.\n\n");
        } else {
            let by_category = group_actions_by_category(api, &missing);
            for (category, actions) in by_category {
                out.push_str(&format!("- **{category}**: "));
                out.push_str(
                    &actions
                        .iter()
                        .map(|action| format!("`{action}`"))
                        .collect::<Vec<_>>()
                        .join(", "),
                );
                out.push('\n');
            }
            out.push('\n');
        }
        out.push_str("### Missing fields on covered actions\n\n");
        let missing_fields = gaps
            .missing_fields
            .get(surface)
            .cloned()
            .unwrap_or_default();
        if missing_fields.is_empty() {
            out.push_str("None.\n\n");
        } else {
            for (action, fields) in missing_fields {
                out.push_str(&format!(
                    "- `{action}`: {}\n",
                    fields
                        .iter()
                        .map(|field| format!("`{field}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            out.push('\n');
        }
    }
    out
}

fn group_actions_by_category(api: &[ApiAction], ids: &[String]) -> BTreeMap<String, Vec<String>> {
    let categories: BTreeMap<&str, &str> = api
        .iter()
        .map(|action| (action.id.as_str(), action.category.as_str()))
        .collect();
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for id in ids {
        let category = categories.get(id.as_str()).copied().unwrap_or("unknown");
        grouped
            .entry(category.to_owned())
            .or_default()
            .push(id.clone());
    }
    grouped
}
