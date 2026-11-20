#!/bin/sh
# Remove the debug build profile when it grows large. Release and musl
# artifacts are kept so deployments do not need a rebuild.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TARGET="$ROOT/target"
[ -d "$TARGET" ] || exit 0

# Never touch the target while rustc/cargo is writing to it.
if pgrep -x cargo >/dev/null 2>&1 || pgrep -x rustc >/dev/null 2>&1; then
    echo "cargo/rustc is running; skipping"
    exit 0
fi

THRESHOLD_MB=${SHEED_PRUNE_THRESHOLD_MB:-2048}
FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1

if [ -d "$TARGET/debug" ]; then
    SIZE_MB=$(du -sm "$TARGET/debug" 2>/dev/null | cut -f1 || echo 0)
    if [ "$FORCE" = 1 ] || [ "${SIZE_MB:-0}" -ge "$THRESHOLD_MB" ]; then
        rm -rf "$TARGET/debug"
        echo "removed $TARGET/debug (${SIZE_MB:-0} MB)"
    else
        echo "$TARGET/debug is ${SIZE_MB:-0} MB; below ${THRESHOLD_MB} MB"
    fi
fi
rm -rf "$TARGET/doc" "$TARGET/tmp"
