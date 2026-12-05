#!/usr/bin/env bash
# Fail if an already-applied migration was modified, renamed, or deleted.
# New migration files are allowed.
#
# Usage:
#   BASE_REF=origin/main scripts/check-migration-immutability.sh
#
# CI sets BASE_REF to the PR base branch or HEAD^ for pushes.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BASE_REF="${BASE_REF:-origin/main}"
if ! git rev-parse --verify --quiet "$BASE_REF^{commit}" >/dev/null; then
  if git rev-parse --verify --quiet "HEAD^^{commit}" >/dev/null; then
    echo "warning: $BASE_REF unavailable; comparing against HEAD^" >&2
    BASE_REF="HEAD^"
  else
    echo "warning: no base commit available; skipping migration immutability check" >&2
    exit 0
  fi
fi

CHANGED="$(
  {
    git diff --name-status "$BASE_REF"...HEAD -- crates/sheed-store/migrations
    git diff --name-status HEAD -- crates/sheed-store/migrations
  } | sort -u
)"

if [ -z "$CHANGED" ]; then
  echo "migration immutability passed: no existing migrations changed"
  exit 0
fi

FAIL=0
while IFS=$'\t' read -r status path _rest; do
  [ -z "${status:-}" ] && continue
  case "$status" in
    A)
      echo "ok:   added migration $path"
      ;;
    *)
      echo "FAIL: existing migration changed ($status): $path" >&2
      FAIL=1
      ;;
  esac
done <<< "$CHANGED"

if [ "$FAIL" -ne 0 ]; then
  echo "Applied migrations are immutable. Add a new migration instead." >&2
  exit 1
fi

echo "migration immutability passed"
