//! UI/API parity contract.
//!
//! The web client is manifest-driven for action forms, but pages still name
//! actions and categories explicitly. This test keeps those references, the
//! action registry, the documented endpoints, and the field-kind renderer in
//! lockstep.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use sheed::api::Principal;
use sheed::panel::{actions, docs};

const ACTION_PREFIXES: &[&str] = &[
    "access",
    "account",
    "api_keys",
    "alerts",
    "inbounds",
    "jobs",
    "journal",
    "nodes",
    "notifications",
    "outbounds",
    "panel",
    "routing",
    "server",
    "subscription",
    "subscriptions",
    "system",
    "access_groups",
    "provisioning_templates",
    "vouchers",
];

fn web_src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("web/src")
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries = fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("reading {}: {error}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            walk(&path, out);
        } else if matches!(
            path.extension().and_then(|value| value.to_str()),
            Some("ts" | "tsx")
        ) {
            out.push(path);
        }
    }
}

fn sources() -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    walk(&web_src(), &mut files);
    files
        .into_iter()
        .map(|path| {
            let source = fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
            (path, source)
        })
        .collect()
}

fn source_named(name: &str) -> String {
    sources()
        .into_iter()
        .find(|(path, _)| path.file_name().and_then(|value| value.to_str()) == Some(name))
        .map(|(_, source)| source)
        .unwrap_or_else(|| panic!("missing UI source {name}"))
}

fn is_ui_reference_file(path: &Path) -> bool {
    !matches!(
        path.file_name().and_then(|value| value.to_str()),
        Some("i18n.ts" | "hints.ts" | "public-i18n.ts" | "Icon.tsx")
    )
}

fn is_ui_action_file(path: &Path) -> bool {
    is_ui_reference_file(path)
        && path.file_name().and_then(|value| value.to_str()) != Some("ActionForm.tsx")
}

/// Extract simple quoted strings, including template literals. Template
/// expressions stay in the value and are normalized separately for paths.
fn string_literals(source: &str) -> Vec<String> {
    let mut literals = Vec::new();
    let mut chars = source.char_indices().peekable();
    while let Some((_, quote)) = chars.next() {
        if !matches!(quote, '"' | '`') {
            continue;
        }
        let mut value = String::new();
        let mut escaped = false;
        for (_, ch) in chars.by_ref() {
            if escaped {
                value.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                break;
            } else {
                value.push(ch);
            }
        }
        literals.push(value);
    }
    literals
}

fn looks_like_action(value: &str) -> bool {
    let mut parts = value.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    if !ACTION_PREFIXES.contains(&first) {
        return false;
    }
    let rest = parts.collect::<Vec<_>>();
    !rest.is_empty()
        && rest.iter().all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
        })
}

fn api_ids(specs: &[sheed::api::ActionSpec]) -> BTreeSet<String> {
    specs.iter().map(|spec| spec.id.clone()).collect()
}

fn ui_action_literals() -> BTreeSet<String> {
    sources()
        .iter()
        .filter(|(path, _)| is_ui_action_file(path))
        .flat_map(|(_, source)| string_literals(source))
        .filter(|value| looks_like_action(value))
        .collect()
}

fn i18n_literals() -> BTreeSet<String> {
    string_literals(&source_named("i18n.ts"))
        .into_iter()
        .collect()
}

fn scope_ids() -> BTreeSet<String> {
    actions::permission_scopes()
        .into_iter()
        .map(|scope| scope.id.to_owned())
        .collect()
}

fn app_categories() -> BTreeSet<String> {
    source_named("App.tsx")
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            let rest = line.strip_prefix("case \"")?;
            let end = rest.find('"')?;
            Some(rest[..end].to_owned())
        })
        .filter(|category| category != "__not-found")
        .collect()
}

fn field_kinds(specs: &[sheed::api::ActionSpec]) -> BTreeSet<String> {
    let value = serde_json::to_value(specs).unwrap();
    value
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|action| action["fields"].as_array().unwrap())
        .map(|field| field["type"].as_str().unwrap().to_owned())
        .collect()
}

fn ts_field_kinds() -> BTreeSet<String> {
    let source = source_named("types.ts");
    let union = source
        .split_once("export type FieldKind =")
        .expect("FieldKind type missing")
        .1
        .split_once(';')
        .expect("FieldKind union terminator missing")
        .0;
    string_literals(union).into_iter().collect()
}

/// Find `name(...)` calls and return their full balanced argument text.
fn calls(source: &str, name: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut offset = 0;
    while let Some(relative) = source[offset..].find(name) {
        let start = offset + relative;
        let before = source[..start].chars().next_back();
        let after = source[start + name.len()..].chars().next();
        if before.is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
            || after.is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
        {
            offset = start + name.len();
            continue;
        }
        let mut index = start + name.len();
        while source[index..].starts_with(char::is_whitespace) {
            index += source[index..].chars().next().unwrap().len_utf8();
        }
        if source[index..].starts_with('<') {
            let mut depth = 0usize;
            while index < source.len() {
                let ch = source[index..].chars().next().unwrap();
                if ch == '<' {
                    depth += 1;
                } else if ch == '>' {
                    depth -= 1;
                    if depth == 0 {
                        index += 1;
                        break;
                    }
                }
                index += ch.len_utf8();
            }
            while source[index..].starts_with(char::is_whitespace) {
                index += source[index..].chars().next().unwrap().len_utf8();
            }
        }
        if !source[index..].starts_with('(') {
            offset = start + name.len();
            continue;
        }
        let call_start = index;
        let mut depth = 0usize;
        let mut quote = None;
        let mut escaped = false;
        while index < source.len() {
            let ch = source[index..].chars().next().unwrap();
            if let Some(active) = quote {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == active {
                    quote = None;
                }
            } else if matches!(ch, '"' | '\'' | '`') {
                quote = Some(ch);
            } else if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
                if depth == 0 {
                    index += 1;
                    break;
                }
            }
            index += ch.len_utf8();
        }
        found.push(source[call_start..index].to_owned());
        offset = index;
    }
    found
}

fn object_keys(object: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut depth = 0usize;
    let mut quote = None;
    let mut escaped = false;
    let mut index = 0usize;
    while index < object.len() {
        let ch = object[index..].chars().next().unwrap();
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
            index += ch.len_utf8();
            continue;
        }
        match ch {
            '"' | '\'' | '`' => {
                quote = Some(ch);
                index += ch.len_utf8();
                continue;
            }
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        if depth == 1 && (ch.is_ascii_alphabetic() || ch == '_') {
            let previous = object[..index]
                .chars()
                .rev()
                .find(|candidate| !candidate.is_whitespace());
            if !matches!(previous, Some('{' | ',')) {
                index += ch.len_utf8();
                continue;
            }
            let start = index;
            while index < object.len() {
                let next = object[index..].chars().next().unwrap();
                if next.is_ascii_alphanumeric() || next == '_' {
                    index += next.len_utf8();
                } else {
                    break;
                }
            }
            let key = &object[start..index];
            let mut after = index;
            while object[after..].starts_with(char::is_whitespace) {
                after += object[after..].chars().next().unwrap().len_utf8();
            }
            if object[after..].starts_with(':') {
                keys.push(key.to_owned());
            }
            continue;
        }
        if depth == 1 && object[index..].starts_with("...") {
            // Spreads are dynamic; skip to the next top-level comma.
            let mut nested = 0usize;
            while index < object.len() {
                let next = object[index..].chars().next().unwrap();
                if next == '(' || next == '[' || next == '{' {
                    nested += 1;
                } else if next == ')' || next == ']' || next == '}' {
                    if nested == 0 {
                        break;
                    }
                    nested -= 1;
                } else if next == ',' && nested == 0 {
                    break;
                }
                index += next.len_utf8();
            }
            continue;
        }
        index += ch.len_utf8();
    }
    keys
}

fn action_payload_keys(call: &str) -> Option<(String, Vec<String>)> {
    let action = string_literals(call)
        .into_iter()
        .find(|value| looks_like_action(value))?;
    let marker = format!("\"{action}\"");
    let position = call.find(&marker)?;
    let after_action = position + marker.len();
    let comma = call[after_action..].find(',')?;
    let rest = call[after_action + comma + 1..].trim_start();
    if !rest.starts_with('{') {
        return Some((action, Vec::new()));
    }
    Some((action, object_keys(rest)))
}

fn normalize_path(path: &str) -> String {
    let path = path.split('?').next().unwrap_or(path);
    let mut normalized = String::new();
    let mut chars = path.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '$' && chars.peek() == Some(&'{') {
            chars.next();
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
            normalized.push_str("{}");
        } else {
            normalized.push(ch);
        }
    }
    collapse_braces(&normalized)
}

fn collapse_braces(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars().peekable();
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

fn ui_paths() -> BTreeSet<String> {
    sources()
        .iter()
        .flat_map(|(_, source)| string_literals(source))
        .flat_map(|literal| {
            ["/api/", "/sub/", "/healthz", "/readyz", "/docs"]
                .into_iter()
                .filter_map(move |needle| {
                    literal
                        .find(needle)
                        .map(|position| literal[position..].to_owned())
                })
        })
        .filter(|path| !path.contains('<') && !path.contains('>'))
        .map(|path| normalize_path(&path))
        .collect()
}

#[test]
fn ui_action_ids_do_not_drift_from_the_manifest() {
    let specs = actions::specs();
    let api = api_ids(&specs);
    let ui_literals = ui_action_literals();
    let i18n = i18n_literals();
    let scopes = scope_ids();

    let mut unknown = ui_literals
        .iter()
        .filter(|value| !api.contains(*value))
        .filter(|value| !i18n.contains(*value))
        .filter(|value| !scopes.contains(*value))
        .filter(|value| !value.ends_with('_'))
        .cloned()
        .collect::<Vec<_>>();
    unknown.sort();
    assert!(
        unknown.is_empty(),
        "UI references actions that are not in the API manifest: {unknown:?}"
    );
}

#[test]
fn every_api_action_is_reachable_from_the_ui() {
    let specs = actions::specs();
    let ui = ui_action_literals();
    let custom = app_categories();
    let owner = Principal {
        user_id: 1,
        username: "root".into(),
        role: "owner".into(),
        permissions: vec!["*".into()],
        own_permissions: Vec::new(),
    };
    let manifest = actions::manifest(&owner, 0);
    let navigation = manifest
        .navigation
        .iter()
        .map(|item| item.id.clone())
        .collect::<BTreeSet<_>>();

    let mut missing = Vec::new();
    for action in &specs {
        if action.category != "account" {
            assert!(
                navigation.contains(&action.category),
                "action {} has no navigation category",
                action.id
            );
        }
        let explicit = ui.contains(&action.id);
        let generic_category = !custom.contains(&action.category)
            && action.category != "account"
            && (action.category == "panel"
                || (!action.safe
                    && !action.id.starts_with("subscriptions.batch_")
                    && !action.id.starts_with("subscriptions.void_")));
        if !explicit && !generic_category {
            missing.push((action.id.clone(), action.category.clone()));
        }
    }
    assert!(
        missing.is_empty(),
        "API actions have no UI path (add a page/menu reference or a generic category): {missing:?}"
    );

    for category in custom {
        assert!(
            navigation.contains(&category),
            "App.tsx routes category `{category}` that the manifest does not expose"
        );
    }
}

#[test]
fn modal_fields_support_every_manifest_field_kind() {
    let specs = actions::specs();
    let api_kinds = field_kinds(&specs);
    let ts_kinds = ts_field_kinds();
    assert_eq!(
        api_kinds, ts_kinds,
        "FieldKind is out of sync between the API and web types"
    );

    let form = source_named("ActionForm.tsx");
    assert!(
        form.contains("props.action.fields"),
        "ActionForm must render fields from the manifest"
    );
    for kind in &api_kinds {
        assert!(
            form.contains(&format!("\"{kind}\"")),
            "ActionForm does not handle field kind `{kind}`"
        );
    }

    for action in &specs {
        let mut names = BTreeSet::new();
        for field in &action.fields {
            assert!(
                names.insert(field.name.clone()),
                "action {} has duplicate field `{}`",
                action.id,
                field.name
            );
            if matches!(
                field.kind,
                sheed::api::FieldKind::Select | sheed::api::FieldKind::MultiSelect
            ) {
                assert!(
                    !field.choices.is_empty(),
                    "action {} field `{}` has no choices",
                    action.id,
                    field.name
                );
            }
        }
    }
}

#[test]
fn static_ui_payloads_only_use_manifest_fields() {
    let specs = actions::specs();
    let by_id = specs
        .iter()
        .map(|spec| (spec.id.clone(), spec))
        .collect::<BTreeMap<_, _>>();
    let mut failures = Vec::new();

    for (path, source) in sources() {
        if !is_ui_reference_file(&path) {
            continue;
        }
        for name in ["runAction", "previewAction"] {
            for call in calls(&source, name) {
                let Some((action, keys)) = action_payload_keys(&call) else {
                    continue;
                };
                let Some(spec) = by_id.get(&action) else {
                    continue;
                };
                let fields = spec
                    .fields
                    .iter()
                    .map(|field| field.name.as_str())
                    .collect::<BTreeSet<_>>();
                for key in keys {
                    if !fields.contains(key.as_str()) {
                        failures.push(format!(
                            "{}: {} payload field `{key}` is not in action `{action}`",
                            path.display(),
                            name
                        ));
                    }
                }
            }
        }
    }

    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn ui_paths_are_documented_api_endpoints() {
    let documented = docs::documented_endpoints()
        .iter()
        .map(|(_, path, _, _)| normalize_path(path))
        .collect::<BTreeSet<_>>();
    let mut missing = ui_paths()
        .into_iter()
        .filter(|path| !documented.contains(path))
        .collect::<Vec<_>>();
    missing.sort();
    assert!(
        missing.is_empty(),
        "UI calls paths that are missing from /api/v1/docs: {missing:?}"
    );
}

fn translation_keys(source: &str, locale: &str) -> BTreeSet<String> {
    let marker = format!("const {locale}: Record<string, string> = {{");
    let start = source
        .find(&marker)
        .unwrap_or_else(|| panic!("missing {locale} translation map"));
    let end = source[start..]
        .find("\n};")
        .map(|offset| start + offset)
        .expect("unterminated translation map");
    let block = &source[start..end];
    let mut keys = BTreeSet::new();
    let mut chars = block.char_indices();
    while let Some((_, ch)) = chars.next() {
        if ch != '"' {
            continue;
        }
        let mut key = String::new();
        let mut escaped = false;
        for (_, next) in chars.by_ref() {
            if escaped {
                key.push(next);
                escaped = false;
            } else if next == '\\' {
                escaped = true;
            } else if next == '"' {
                break;
            } else {
                key.push(next);
            }
        }
        let rest = &block[chars
            .clone()
            .next()
            .map(|(index, _)| index)
            .unwrap_or(block.len())..];
        let rest = rest.trim_start();
        if rest.starts_with(':') && !keys.insert(key.clone()) {
            panic!("duplicate translation key `{key}` in {locale}");
        }
    }
    keys
}

#[test]
fn every_used_translation_key_exists_in_both_locales() {
    let i18n = source_named("i18n.ts");
    let english = translation_keys(&i18n, "en");
    let persian = translation_keys(&i18n, "fa");
    let missing_persian = english.difference(&persian).cloned().collect::<Vec<_>>();
    assert!(
        missing_persian.is_empty(),
        "English translation keys missing from Persian: {missing_persian:?}"
    );

    let mut used = BTreeSet::new();
    for (path, source) in sources() {
        if matches!(
            path.file_name().and_then(|value| value.to_str()),
            Some("i18n.ts" | "public-i18n.ts")
        ) {
            continue;
        }
        for marker in ["t(\"", "tOr(\""] {
            let mut offset = 0;
            while let Some(relative) = source[offset..].find(marker) {
                let marker_start = offset + relative;
                let previous = source[..marker_start].chars().next_back();
                if previous.is_some_and(|ch| ch.is_alphanumeric() || ch == '_') {
                    offset = marker_start + marker.len();
                    continue;
                }
                let start = marker_start + marker.len();
                let Some(end) = source[start..].find('"') else {
                    break;
                };
                used.insert(source[start..start + end].to_owned());
                offset = start + end + 1;
            }
        }
    }

    let missing_english = used.difference(&english).cloned().collect::<Vec<_>>();
    let missing_persian = used.difference(&persian).cloned().collect::<Vec<_>>();
    assert!(
        missing_english.is_empty(),
        "translation keys used by the UI but missing from English: {missing_english:?}"
    );
    assert!(
        missing_persian.is_empty(),
        "translation keys used by the UI but missing from Persian: {missing_persian:?}"
    );
}
