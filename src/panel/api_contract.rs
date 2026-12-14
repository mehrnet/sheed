//! Canonical public API contract.
//!
//! The contract is the machine-readable surface the panel promises to clients:
//! actions, fields, permission scopes, and documented HTTP endpoints. It is
//! content-addressed so a docs pin can detect any change without relying on
//! timestamps or commit hashes.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::panel::{actions, docs};

/// Build a deterministic contract. Actions, scopes, and endpoints are sorted
/// by their stable identifiers so unrelated declaration-order changes do not
/// dirty the contract.
pub fn contract() -> Value {
    let mut actions = actions::specs()
        .into_iter()
        .map(|spec| serde_json::to_value(spec).expect("action specs are JSON serializable"))
        .collect::<Vec<_>>();
    actions.sort_by(|left, right| {
        left["id"]
            .as_str()
            .unwrap_or_default()
            .cmp(right["id"].as_str().unwrap_or_default())
    });

    let mut scopes = actions::permission_scopes()
        .into_iter()
        .map(|scope| {
            json!({
                "id": scope.id,
                "label": scope.label,
                "description": scope.description,
                "group": scope.group,
            })
        })
        .collect::<Vec<_>>();
    scopes.sort_by(|left, right| {
        left["id"]
            .as_str()
            .unwrap_or_default()
            .cmp(right["id"].as_str().unwrap_or_default())
    });

    let mut endpoints = docs::documented_endpoints()
        .iter()
        .map(|(method, path, auth, description)| {
            json!({
                "method": method,
                "path": path,
                "auth": auth,
                "description": description,
            })
        })
        .collect::<Vec<_>>();
    endpoints.sort_by(|left, right| {
        let left_key = format!(
            "{} {}",
            left["method"].as_str().unwrap_or_default(),
            left["path"].as_str().unwrap_or_default()
        );
        let right_key = format!(
            "{} {}",
            right["method"].as_str().unwrap_or_default(),
            right["path"].as_str().unwrap_or_default()
        );
        left_key.cmp(&right_key)
    });

    json!({
        "version": 1,
        "actions": actions,
        "scopes": scopes,
        "endpoints": endpoints,
    })
}

pub fn canonical_json() -> String {
    serde_json::to_string(&contract()).expect("API contract is JSON serializable")
}

pub fn hash() -> String {
    let digest = Sha256::digest(canonical_json().as_bytes());
    hex::encode(digest)
}
