#!/usr/bin/env bash
# Enable the repository's optional pre-push gate.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
git config core.hooksPath .githooks
echo "installed git hooks path: .githooks"
echo "disable with: git config --unset core.hooksPath"
