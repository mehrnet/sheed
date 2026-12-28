//! Curated API/CLI/TUI/WebUI surface parity.
//!
//! Each user-facing surface owns a static hand-authored catalog. This test
//! validates the catalogs against the API actions and pins the remaining gap
//! inventory in `docs/surface-gaps.json` and `docs/surface-parity.md`.

use std::fs;

use sheed::panel::surface;

#[test]
fn surface_catalogs_are_valid_and_match_the_gap_baseline() {
    let api = surface::api_actions();
    let catalogs = surface::catalogs().expect("surface catalogs parse");
    if let Err(errors) = surface::validate_catalogs(&api, &catalogs) {
        panic!(
            "surface catalog validation failed:\n{}",
            errors
                .iter()
                .map(|error| format!("- {error}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    let gaps = surface::compute_gaps(&api, &catalogs);
    let baseline_path = surface::baseline_file_path();
    let report_path = surface::report_file_path();
    if std::env::var("SHEED_UPDATE_SURFACE_PARITY").as_deref() == Ok("1") {
        fs::write(&baseline_path, surface::gaps_json(&gaps)).expect("write surface gaps baseline");
        fs::write(
            &report_path,
            surface::report_markdown(&api, &catalogs, &gaps),
        )
        .expect("write surface parity report");
        return;
    }
    let baseline_text = fs::read_to_string(&baseline_path)
        .unwrap_or_else(|error| panic!("reading {}: {error}", baseline_path.display()));
    let baseline: surface::SurfaceGaps =
        serde_json::from_str(&baseline_text).expect("surface gaps baseline is valid JSON");
    assert_eq!(
        gaps, baseline,
        "surface parity gaps changed. Implement missing features in the curating surface or \
         refresh the inventory with:\n\
         SHEED_UPDATE_SURFACE_PARITY=1 cargo test --test surface_parity"
    );
    let expected_report = surface::report_markdown(&api, &catalogs, &gaps);
    let report = fs::read_to_string(&report_path)
        .unwrap_or_else(|error| panic!("reading {}: {error}", report_path.display()));
    assert_eq!(
        report, expected_report,
        "docs/surface-parity.md is stale; run SHEED_UPDATE_SURFACE_PARITY=1 cargo test --test surface_parity"
    );
}
