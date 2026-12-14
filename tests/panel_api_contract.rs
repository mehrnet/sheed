//! API contract snapshot and documentation-pin check.
//!
//! The snapshot is content-addressed. Any new, removed, or changed action,
//! scope, or documented endpoint changes the contract and fails this test until
//! the snapshot is regenerated and the human docs pin is reviewed.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sheed::panel::api_contract;

const PIN_PREFIX: &str = "<!-- api-contract: ";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn snapshot_path() -> PathBuf {
    repo_root().join("docs/api-contract.json")
}

fn docs_path() -> PathBuf {
    repo_root().join("docs/api.md")
}

fn pretty_contract() -> String {
    serde_json::to_string_pretty(&api_contract::contract()).expect("contract is JSON")
}

fn read_pin(source: &str) -> Option<String> {
    let start = source.find(PIN_PREFIX)? + PIN_PREFIX.len();
    let end = source[start..].find(" -->")?;
    Some(source[start..start + end].trim().to_owned())
}

fn set_pin(source: &str, pin: &str) -> String {
    let marker = format!("{PIN_PREFIX}{pin} -->");
    if let Some(start) = source.find(PIN_PREFIX) {
        let end = source[start..]
            .find(" -->")
            .map(|offset| start + offset + " -->".len())
            .expect("malformed API contract pin");
        let mut updated = String::with_capacity(source.len() + marker.len());
        updated.push_str(&source[..start]);
        updated.push_str(&marker);
        updated.push_str(&source[end..]);
        return updated;
    }
    if let Some(newline) = source.find('\n') {
        format!("{}\n\n{marker}{}", &source[..newline], &source[newline..])
    } else {
        format!("{source}\n\n{marker}\n")
    }
}

fn keyed_actions(value: &Value) -> BTreeMap<String, &Value> {
    value["actions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|action| Some((action["id"].as_str()?.to_owned(), action)))
        .collect()
}

fn keyed_endpoints(value: &Value) -> BTreeMap<String, &Value> {
    value["endpoints"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|endpoint| {
            Some((
                format!(
                    "{} {}",
                    endpoint["method"].as_str()?,
                    endpoint["path"].as_str()?
                ),
                endpoint,
            ))
        })
        .collect()
}

fn keyed_scopes(value: &Value) -> BTreeMap<String, &Value> {
    value["scopes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|scope| Some((scope["id"].as_str()?.to_owned(), scope)))
        .collect()
}

fn compare<T: std::fmt::Debug>(
    label: &str,
    old: &BTreeMap<String, T>,
    new: &BTreeMap<String, T>,
    lines: &mut Vec<String>,
) {
    for key in old.keys().filter(|key| !new.contains_key(*key)) {
        lines.push(format!("  removed {label}: {key}"));
    }
    for key in new.keys().filter(|key| !old.contains_key(*key)) {
        lines.push(format!("  added {label}: {key}"));
    }
    for (key, old_value) in old {
        if let Some(new_value) = new.get(key)
            && format!("{old_value:?}") != format!("{new_value:?}")
        {
            lines.push(format!("  changed {label}: {key}"));
        }
    }
}

fn contract_diff(previous: &Value, current: &Value) -> String {
    let mut lines = Vec::new();
    compare(
        "action",
        &keyed_actions(previous),
        &keyed_actions(current),
        &mut lines,
    );
    compare(
        "endpoint",
        &keyed_endpoints(previous),
        &keyed_endpoints(current),
        &mut lines,
    );
    compare(
        "scope",
        &keyed_scopes(previous),
        &keyed_scopes(current),
        &mut lines,
    );

    let old_actions = keyed_actions(previous);
    let new_actions = keyed_actions(current);
    for (id, old) in &old_actions {
        let Some(new) = new_actions.get(id) else {
            continue;
        };
        let mut changed = Vec::new();
        for key in [
            "title",
            "description",
            "category",
            "method",
            "path",
            "permissions",
            "fields",
            "confirm",
            "danger",
            "result",
            "safe",
            "previewable",
            "audit_read",
        ] {
            if old.get(key) != new.get(key) {
                changed.push(key);
            }
        }
        if !changed.is_empty() {
            lines.push(format!("  changed action {id}: {}", changed.join(", ")));
        }
    }

    if lines.is_empty() {
        "  contract ordering or formatting changed; regenerate the snapshot".to_owned()
    } else {
        lines.join("\n")
    }
}

#[test]
fn api_contract_snapshot_and_docs_pin_are_current() {
    let current_text = pretty_contract();
    let current: Value = serde_json::from_str(&current_text).expect("generated contract is JSON");
    let snapshot_file = snapshot_path();
    let docs_file = docs_path();
    let update = std::env::var("UPDATE_API_CONTRACT").as_deref() == Ok("1");

    if update {
        fs::write(&snapshot_file, format!("{current_text}\n"))
            .unwrap_or_else(|error| panic!("writing {}: {error}", snapshot_file.display()));
        let docs = fs::read_to_string(&docs_file)
            .unwrap_or_else(|error| panic!("reading {}: {error}", docs_file.display()));
        fs::write(&docs_file, set_pin(&docs, &api_contract::hash()))
            .unwrap_or_else(|error| panic!("writing {}: {error}", docs_file.display()));
        println!(
            "updated {} and the docs/api.md pin",
            snapshot_file.display()
        );
        return;
    }

    let previous_text = fs::read_to_string(&snapshot_file).unwrap_or_else(|error| {
        panic!(
            "missing {}: {error}\nRun UPDATE_API_CONTRACT=1 cargo test --test panel_api_contract",
            snapshot_file.display()
        )
    });
    let previous: Value = serde_json::from_str(&previous_text)
        .unwrap_or_else(|error| panic!("{} is not JSON: {error}", snapshot_file.display()));

    if previous_text.trim() != current_text.trim() {
        panic!(
            "API contract changed. Review docs/api.md, then run:\n\
             UPDATE_API_CONTRACT=1 cargo test --test panel_api_contract\n\n{}",
            contract_diff(&previous, &current)
        );
    }

    let docs = fs::read_to_string(&docs_file)
        .unwrap_or_else(|error| panic!("reading {}: {error}", docs_file.display()));
    let pin = read_pin(&docs)
        .unwrap_or_else(|| panic!("{} is missing `{}... -->`", docs_file.display(), PIN_PREFIX));
    assert_eq!(
        pin,
        api_contract::hash(),
        "docs/api.md was not reviewed for the current API contract; update its pin"
    );
}

fn normalize_route(path: &str) -> String {
    let mut out = String::new();
    let mut chars = path.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '{' {
            out.push(ch);
            continue;
        }
        let mut depth = 1usize;
        for next in chars.by_ref() {
            match next {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
        }
        out.push_str("{}");
    }
    out
}

#[test]
fn router_routes_and_documented_endpoints_match() {
    const STATIC_ASSETS: &[&str] = &[
        "/",
        "/app.js",
        "/style.css",
        "/favicon.svg",
        "/fonts/{name}",
    ];
    let api_source =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/panel/api/mod.rs"))
            .expect("reading panel API module");

    let mut registered = BTreeMap::<String, String>::new();
    for line in api_source.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix(".route(\"") else {
            continue;
        };
        let Some(end) = rest.find('"') else {
            continue;
        };
        let path = &rest[..end];
        if STATIC_ASSETS.contains(&path) {
            continue;
        }
        let tail = &rest[end..];
        for (method, marker) in [
            ("GET", "get("),
            ("POST", "post("),
            ("PUT", "put("),
            ("PATCH", "patch("),
            ("DELETE", "delete("),
        ] {
            if tail.contains(marker) {
                registered.insert(
                    format!("{method} {}", normalize_route(path)),
                    format!("{method} {path}"),
                );
            }
        }
    }

    let documented = sheed::panel::docs::documented_endpoints()
        .iter()
        .map(|(method, path, _, _)| {
            (
                format!("{method} {}", normalize_route(path)),
                format!("{method} {path}"),
            )
        })
        .collect::<BTreeMap<_, _>>();

    let missing = registered
        .iter()
        .filter(|(key, _)| !documented.contains_key(*key))
        .map(|(_, display)| format!("undocumented route: {display}"))
        .collect::<Vec<_>>();
    let stale = documented
        .iter()
        .filter(|(key, _)| !registered.contains_key(*key))
        .map(|(_, display)| format!("documented route is not registered: {display}"))
        .collect::<Vec<_>>();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "{}\n{}",
        missing.join("\n"),
        stale.join("\n")
    );
}
