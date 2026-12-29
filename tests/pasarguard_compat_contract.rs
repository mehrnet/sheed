//! Frozen PasarGuard v5.6.0 compatibility contract snapshot and docs pin.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sheed::panel::pasarguard_contract;

const PIN_PREFIX: &str = "<!-- pasarguard-contract: ";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn snapshot_path() -> PathBuf {
    repo_root().join("docs/pasarguard-compat-contract.json")
}

fn docs_path() -> PathBuf {
    repo_root().join("docs/pasarguard-compat.md")
}

fn pretty_contract() -> String {
    serde_json::to_string_pretty(&pasarguard_contract::contract())
        .expect("PasarGuard contract is JSON")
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
            .expect("malformed PasarGuard contract pin");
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

#[test]
fn pasarguard_compat_contract_snapshot_and_docs_pin_are_current() {
    let current_text = pretty_contract();
    let snapshot_file = snapshot_path();
    let docs_file = docs_path();
    let update = std::env::var("UPDATE_PASARGUARD_CONTRACT").as_deref() == Ok("1");

    if update {
        fs::write(&snapshot_file, format!("{current_text}\n"))
            .unwrap_or_else(|error| panic!("writing {}: {error}", snapshot_file.display()));
        let docs = fs::read_to_string(&docs_file)
            .unwrap_or_else(|error| panic!("reading {}: {error}", docs_file.display()));
        fs::write(&docs_file, set_pin(&docs, &pasarguard_contract::hash()))
            .unwrap_or_else(|error| panic!("writing {}: {error}", docs_file.display()));
        return;
    }

    let previous_text = fs::read_to_string(&snapshot_file).unwrap_or_else(|error| {
        panic!(
            "missing {}: {error}\nRun UPDATE_PASARGUARD_CONTRACT=1 cargo test --test pasarguard_compat_contract",
            snapshot_file.display()
        )
    });
    let previous: Value = serde_json::from_str(&previous_text)
        .unwrap_or_else(|error| panic!("{} is not JSON: {error}", snapshot_file.display()));
    let current: Value = serde_json::from_str(&current_text).expect("generated contract is JSON");
    assert_eq!(
        previous, current,
        "PasarGuard compatibility contract changed. Review docs/pasarguard-compat.md, then run:\n\
         UPDATE_PASARGUARD_CONTRACT=1 cargo test --test pasarguard_compat_contract"
    );
    assert_eq!(
        previous["contract_version"],
        pasarguard_contract::PASARGUARD_CONTRACT_VERSION
    );
    assert_eq!(pasarguard_contract::PASARGUARD_CONTRACT_VERSION, "5.6.0");

    let docs = fs::read_to_string(&docs_file)
        .unwrap_or_else(|error| panic!("reading {}: {error}", docs_file.display()));
    let pin = read_pin(&docs)
        .unwrap_or_else(|| panic!("{} is missing `{PIN_PREFIX}... -->`", docs_file.display()));
    assert_eq!(pin, pasarguard_contract::hash());
}

#[test]
fn pasarguard_contract_endpoints_are_documented() {
    let documented = sheed::panel::docs::documented_endpoints()
        .into_iter()
        .map(|(method, path, _, _)| (method, path))
        .collect::<BTreeSet<_>>();
    for (method, path, _, _) in pasarguard_contract::ENDPOINTS {
        assert!(
            documented.contains(&(*method, *path)),
            "PasarGuard endpoint {method} {path} is missing from documented_endpoints"
        );
    }
}
