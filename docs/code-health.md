# Code health rules

The repository enforces three ratchets so the codebase does not drift into
single-file or copy-paste bloat.

## Function limit

- Maximum function length: **300 lines** (`clippy.toml`).
- CI runs `cargo clippy --workspace --all-targets -- -D warnings -D clippy::too_many_lines`.
- Three existing functions explicitly carry `#[allow(clippy::too_many_lines)]`
  and a `TODO(cleanup)` comment. The count is capped at **3** by
  `scripts/check-code-health.sh`; new long functions must be split.

Current exceptions:

- `Projection::with_paths` in `crates/sheed-node/src/data_plane.rs`
- `run_action` in `crates/sheed-master/src/api.rs`
- `subscription_package` in `crates/sheed-master/src/api.rs`

Split one of these before adding another exception.

## File-size ceilings

- Rust source: **2,500 lines**.
- Web TypeScript/TSX: **1,500 lines**.
- Translation catalogs (`i18n.ts`, `public-i18n.ts`) are data and exempt.
- Existing oversized files are recorded in `scripts/code-health-baseline.json`
  with their current line count. They may shrink but **may not grow**; new files
  must stay under the default ceiling.

Run:

```bash
python3 scripts/check-file-lengths.py
```

After deliberately splitting a large file, refresh the ratchet with:

```bash
python3 scripts/check-file-lengths.py --update
```

Current large files are tracked in the baseline. The goal is to shrink them
over time, not to raise the numbers.

## Duplicate code

`jscpd` scans Rust/TS/TSX with a 100-token minimum. The total duplication
budget is **5%** (`.jscpd.json`). CI fails when duplicated code exceeds it.

```bash
npx --yes jscpd@5.4.3 --config .jscpd.json crates
```

Prefer extracting a shared helper over adding another copy of the same pattern.
The largest current duplication cluster is in `sheed-store` query/mapping code;
split or parameterize it when touching those areas.

## Full gate

```bash
scripts/check-code-health.sh
```

This runs the file-size ratchet, verifies the long-function exception count,
and runs the duplicate-code check. `scripts/ci-local.sh` includes it, and the
`health` CI job runs it on every push and pull request.

## Rules of thumb

- Add new functionality in a new module or focused helper, not by extending an
  already-large file.
- Keep test files split by feature; large integration files are baseline-only.
- If a function needs more than 300 lines, look for a data/CLI definition that
  can become a table or a reusable builder first.
- A new `#[allow(clippy::too_many_lines)]` is a review smell: split instead.
