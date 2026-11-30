#!/usr/bin/env python3
"""Enforce file-size ceilings and prevent new oversized source files.

Existing large files are recorded in `scripts/code-health-baseline.json` with
their current line count. They may shrink, but not grow. New files must stay
under the configured limit. Run with `--update` after a deliberate split to
refresh the baseline.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / "scripts" / "code-health-baseline.json"
EXEMPT_SUFFIXES = {"/i18n.ts", "/public-i18n.ts"}
SKIP_PARTS = {"target", "node_modules", "dist", ".git"}


def line_count(path: Path) -> int:
    return path.read_bytes().count(b"\n") + 1


def source_files() -> list[tuple[Path, int]]:
    files = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if any(part in SKIP_PARTS for part in path.relative_to(ROOT).parts):
            continue
        if any(rel.endswith(suffix) for suffix in EXEMPT_SUFFIXES):
            continue
        if path.suffix == ".rs":
            limit = 2500
        elif path.suffix in (".ts", ".tsx") and rel.startswith(
            "crates/sheed-master/web/src/"
        ):
            limit = 1500
        else:
            continue
        files.append((path, limit))
    return files


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--update", action="store_true")
    args = parser.parse_args()

    config = json.loads(BASELINE.read_text())
    baseline = config.get("files", {})
    failures = []
    current_over_limit: dict[str, int] = {}

    for path, default_limit in source_files():
        rel = path.relative_to(ROOT).as_posix()
        lines = line_count(path)
        allowed = baseline.get(rel)
        limit = allowed if allowed is not None else default_limit
        if lines > limit:
            failures.append(
                f"{rel}: {lines} lines exceeds {'baseline' if allowed else 'limit'} {limit}"
            )
        if lines > default_limit:
            current_over_limit[rel] = lines

    for rel in baseline:
        if not (ROOT / rel).is_file():
            failures.append(f"{rel}: baseline entry is stale (file removed)")

    if args.update:
        config["files"] = dict(sorted(current_over_limit.items()))
        BASELINE.write_text(json.dumps(config, indent=2) + "\n")
        print(f"updated {BASELINE.relative_to(ROOT)} with {len(current_over_limit)} entries")
        return 0

    for rel, lines in sorted(current_over_limit.items()):
        print(f"large: {rel}: {lines} lines")
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        print(
            "Split the file or lower `scripts/code-health-baseline.json`; "
            "new files must stay under the configured limit.",
            file=sys.stderr,
        )
        return 1
    print(f"file-size check passed ({len(current_over_limit)} tracked large files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
