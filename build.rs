//! Embed the release version in binaries.
//!
//! Release builds pass the git tag in `SHEED_VERSION`; local development
//! builds fall back to the Cargo package version.

fn main() {
    println!("cargo:rerun-if-env-changed=SHEED_VERSION");
    let package = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into());
    let version = std::env::var("SHEED_VERSION")
        .ok()
        .map(|value| {
            value
                .trim()
                .trim_start_matches("node-v")
                .trim_start_matches('v')
                .to_owned()
        })
        .filter(|value| valid_version(value))
        .unwrap_or(package);
    println!("cargo:rustc-env=SHEED_VERSION={version}");
}

fn valid_version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.chars().next().is_some_and(|ch| ch.is_ascii_digit())
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '+'))
}
