#!/usr/bin/env bash
# Run the same checks as CI locally. Requires Postgres for the workspace tests.
#
# Usage:
#   scripts/ci-local.sh              # fmt, clippy, tests, web build
#   scripts/ci-local.sh --kernel     # also run the privileged kernel harness
#   scripts/ci-local.sh --security   # also run dependency audits
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

KERNEL=0
SECURITY=0
for arg in "$@"; do
  case "$arg" in
    --kernel) KERNEL=1 ;;
    --security) SECURITY=1 ;;
    -h|--help)
      sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

if [ -z "${DATABASE_URL:-}" ]; then
  echo "==> starting disposable Postgres"
  # shellcheck disable=SC1090
  eval "$(scripts/dev-postgres.sh)"
fi
export DATABASE_URL

echo "==> format"
cargo fmt --all --check

echo "==> clippy"
cargo clippy --locked --workspace --all-targets -- -D warnings -D clippy::too_many_lines

echo "==> tests"
cargo test --locked --workspace --all-targets

echo "==> migration immutability"
scripts/check-migration-immutability.sh

echo "==> migration upgrade and restore drill"
scripts/test-migration-upgrade.sh --base-version 38
scripts/test-migration-upgrade.sh --base-version 42
scripts/test-db-restore.sh

echo "==> code health"
scripts/check-code-health.sh

echo "==> web typecheck and build"
(
  cd crates/sheed-master/web
  npm ci
  npm run check
  npm run build
  test -z "$(git status --porcelain -- dist)"
)

if [ "$KERNEL" -eq 1 ]; then
  echo "==> privileged kernel harness"
  cargo build -q -p sheed-node --example kernel_live
  sudo env "PATH=$PATH" "CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/target}" \
    scripts/verify-kernel-live.sh --no-build
fi

if [ "$SECURITY" -eq 1 ]; then
  echo "==> dependency audits"
  if ! command -v cargo-audit >/dev/null 2>&1; then
    cargo install cargo-audit --locked
  fi
  cargo audit
  (
    cd crates/sheed-master/web
    npm audit --omit=dev --audit-level=high
  )
fi

echo "==> local CI passed"
