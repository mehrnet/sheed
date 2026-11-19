#!/bin/sh
# Install the out-of-tree AmneziaWG kernel module.
#
# The node image ships amneziawg-tools but cannot ship the kernel module: it
# must be built against the running kernel. This helper builds it with DKMS
# when available and falls back to a direct modules_install.
#
# The panel still owns the node configuration; this only provides the kernel
# capability the panel's `amneziawg` core kind needs.
set -eu

REV=${AMNEZIAWG_REV:-}
REPO=${AMNEZIAWG_REPO:-https://github.com/amnezia-vpn/amneziawg-linux-kernel-module}
WORKDIR=${AMNEZIAWG_WORKDIR:-/usr/src/amneziawg}
DRY_RUN=no

usage() {
    cat <<'EOF'
Usage: install-amneziawg-module.sh [options]

Options:
  --rev REV        Git revision (commit or tag) to build. Required unless
                   AMNEZIAWG_REV is set; a branch is refused so builds are
                   reproducible.
  --repo URL       Source repository (default: upstream AmneziaWG module).
  --workdir DIR    Checkout directory (default: /usr/src/amneziawg).
  --dry-run        Print the commands without running them.
  -h, --help       Show this help.

Requires: git, make, gcc, and matching kernel headers
(/lib/modules/$(uname -r)/build). DKMS is used when installed.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --rev) REV=$2; shift 2 ;;
        --repo) REPO=$2; shift 2 ;;
        --workdir) WORKDIR=$2; shift 2 ;;
        --dry-run) DRY_RUN=yes; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

run() {
    if [ "$DRY_RUN" = yes ]; then
        echo "+ $*"
    else
        "$@"
    fi
}

fail() {
    echo "error: $*" >&2
    exit 1
}

[ -n "$REV" ] || fail "--rev is required (pin a commit or tag; branches are not reproducible)"
case "$REV" in
    main|master|HEAD|develop) fail "refusing to build branch '$REV'; pass a commit or tag" ;;
esac

KERNEL=$(uname -r)
HEADERS=/lib/modules/"$KERNEL"/build
if [ "$DRY_RUN" = no ] && [ ! -d "$HEADERS" ]; then
    fail "kernel headers missing at $HEADERS (install linux-headers-$KERNEL)"
fi

command -v git >/dev/null 2>&1 || fail "git is required"
command -v make >/dev/null 2>&1 || fail "make is required"

if [ -d "$WORKDIR/.git" ]; then
    run git -C "$WORKDIR" fetch --tags origin
else
    run git clone "$REPO" "$WORKDIR"
fi
run git -C "$WORKDIR" checkout --detach "$REV"

# Upstream keeps the module sources in `src/`.
BUILD_DIR=$WORKDIR
if [ -f "$WORKDIR/src/Makefile" ]; then
    BUILD_DIR=$WORKDIR/src
fi

if command -v dkms >/dev/null 2>&1; then
    echo "Using DKMS"
    if [ "$DRY_RUN" = no ]; then
        # Upstream ships dkms.conf; keep the DKMS name stable across rebuilds.
        NAME=$(sed -n 's/^PACKAGE_NAME="\(.*\)"/\1/p' "$BUILD_DIR/dkms.conf" 2>/dev/null | head -1)
        VERSION=$(sed -n 's/^PACKAGE_VERSION="\(.*\)"/\1/p' "$BUILD_DIR/dkms.conf" 2>/dev/null | head -1)
        [ -n "$NAME" ] || fail "no PACKAGE_NAME in $BUILD_DIR/dkms.conf"
        [ -n "$VERSION" ] || fail "no PACKAGE_VERSION in $BUILD_DIR/dkms.conf"
        dkms remove -m "$NAME" -v "$VERSION" --all >/dev/null 2>&1 || true
        dkms install -m "$NAME" -v "$VERSION" --force
    else
        echo "+ dkms install -m <PACKAGE_NAME> -v <PACKAGE_VERSION> --force"
    fi
else
    echo "DKMS not found; building directly against $KERNEL"
    run make -C "$HEADERS" M="$BUILD_DIR" modules
    run make -C "$HEADERS" M="$BUILD_DIR" modules_install
    run depmod -a "$KERNEL"
fi

run modprobe amneziawg

if [ "$DRY_RUN" = no ]; then
    if [ -d /sys/module/amneziawg ]; then
        echo "amneziawg module loaded"
    else
        fail "module built but /sys/module/amneziawg is missing"
    fi
fi
