#!/usr/bin/env bash
# Code-health gate: file ceilings, long-function debt, and duplicate code.
#
# The function limit is enforced by clippy (`too-many-lines-threshold = 300` in
# clippy.toml). Existing oversized functions carry an explicit allow attribute;
# this script caps that debt at three entries so new ones fail review.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

python3 scripts/check-file-lengths.py

ALLOW_COUNT="$(
  (grep -R --include='*.rs' -F -o '#[allow(clippy::too_many_lines)]' src tests examples || true) \
    | wc -l | tr -d ' '
)"
if [ "$ALLOW_COUNT" -gt 0 ]; then
  echo "FAIL: $ALLOW_COUNT functions allow clippy::too_many_lines; the ceiling is 0" >&2
  echo "Split a long function instead of adding an allow attribute." >&2
  exit 1
fi
echo "long-function allows: $ALLOW_COUNT/0"

command -v npx >/dev/null 2>&1 || {
  echo "missing required tool: npx (install Node.js)" >&2
  exit 2
}
npx --yes jscpd@5.4.3 --config .jscpd.json src tests web/src examples
echo "code-health gate passed"
