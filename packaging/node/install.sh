#!/bin/sh
# Offline installer for a sheed-node bundle. No network access is performed.
set -eu

usage() {
    cat <<'EOF'
Usage: ./install.sh [options]

Options:
  --prefix DIR      Install root (default: /opt/sheed-node)
  --config DIR      Node configuration directory (default: /etc/sheed-node)
  --node-dir DIR    Copy a prepared node directory into the config directory
  --systemd         Install and enable the systemd unit
  --no-systemd      Do not install a systemd unit
  -h, --help        Show this help

The bundle contains all core binaries. The node still connects to its panel;
installation itself never downloads anything.
EOF
}

PREFIX=/opt/sheed-node
CONFIG=/etc/sheed-node
NODE_DIR=
SYSTEMD=ask

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX=$2; shift 2 ;;
        --config) CONFIG=$2; shift 2 ;;
        --node-dir) NODE_DIR=$2; shift 2 ;;
        --systemd) SYSTEMD=yes; shift ;;
        --no-systemd) SYSTEMD=no; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if [ "$(id -u)" -ne 0 ]; then
    case "$PREFIX" in
        /opt/*|/usr/*|/etc/*) echo "run as root for system installation" >&2; exit 1 ;;
    esac
fi

echo "Installing sheed-node bundle to $PREFIX"
mkdir -p "$PREFIX" "$CONFIG"
cp -a "$HERE/." "$PREFIX/"

if [ -n "$NODE_DIR" ]; then
    echo "Copying prepared node directory from $NODE_DIR"
    cp -a "$NODE_DIR/." "$CONFIG/"
elif [ ! -f "$CONFIG/sheed-node.toml" ]; then
    cp "$HERE/etc/sheed-node.toml" "$CONFIG/sheed-node.toml"
    echo "Installed example config at $CONFIG/sheed-node.toml"
    echo "Edit it, or re-run with --node-dir for a prepared node directory."
fi

mkdir -p "$CONFIG/state" "$CONFIG/data" "$CONFIG/logs" "$CONFIG/secrets" "$CONFIG/certs"

if [ "$SYSTEMD" = ask ]; then
    if command -v systemctl >/dev/null 2>&1; then SYSTEMD=yes; else SYSTEMD=no; fi
fi

if [ "$SYSTEMD" = yes ]; then
    if ! command -v systemctl >/dev/null 2>&1; then
        echo "systemctl is not available" >&2
        exit 1
    fi
    UNIT=/etc/systemd/system/sheed-node.service
    sed -e "s|@PREFIX@|$PREFIX|g" -e "s|@CONFIG@|$CONFIG|g" \
        "$HERE/systemd/sheed-node.service.in" > "$UNIT"
    systemctl daemon-reload
    systemctl enable sheed-node.service
    echo "Installed $UNIT"
    echo "Start with: systemctl start sheed-node"
fi

cat <<EOF

Installed.

  binaries: $PREFIX/bin
  config:   $CONFIG
  manifest: $PREFIX/manifest.json

Verify the bundle with:
  cd "$PREFIX" && sha256sum -c "$PREFIX/SHA256SUMS"
EOF
