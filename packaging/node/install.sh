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
  --kind KIND       Kernel profile: wireguard, amneziawg, openvpn, l2tp,
                    ikev2, xray, mtproto, or none
  --skip-kernel-check  Do not check or install kernel modules
  --auto-mirror     On kernel package failure, run scripts/mirror.sh and retry
  --allow-stale     Allow expired apt metadata in the mirror fallback
  --pubkey FILE     Public key used to verify a signed bundle
                    (default: $SHEED_BUNDLE_PUBKEY)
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
KIND=
SKIP_KERNEL_CHECK=no
AUTO_MIRROR=no
ALLOW_STALE=no
SYSTEMD=ask
PUBKEY=${SHEED_BUNDLE_PUBKEY:-}

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX=$2; shift 2 ;;
        --config) CONFIG=$2; shift 2 ;;
        --node-dir) NODE_DIR=$2; shift 2 ;;
        --kind) KIND=$2; shift 2 ;;
        --skip-kernel-check) SKIP_KERNEL_CHECK=yes; shift ;;
        --auto-mirror) AUTO_MIRROR=yes; shift ;;
        --allow-stale) ALLOW_STALE=yes; shift ;;
        --pubkey) PUBKEY=$2; shift 2 ;;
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

verify_bundle() {
    if [ ! -f "$HERE/SHA256SUMS" ]; then
        echo "bundle has no SHA256SUMS" >&2
        exit 1
    fi
    if ! ( cd "$HERE" && sha256sum -c SHA256SUMS --quiet ); then
        echo "bundle checksum verification failed" >&2
        exit 1
    fi
    echo "Bundle checksums verified"
    if [ -f "$HERE/SHA256SUMS.sig" ]; then
        if [ -z "$PUBKEY" ] || [ ! -f "$PUBKEY" ]; then
            echo "bundle is signed; pass --pubkey FILE or set SHEED_BUNDLE_PUBKEY" >&2
            exit 1
        fi
        if ! openssl dgst -sha256 -verify "$PUBKEY" \
            -signature "$HERE/SHA256SUMS.sig" "$HERE/SHA256SUMS" >/dev/null; then
            echo "bundle signature verification failed" >&2
            exit 1
        fi
        echo "Bundle signature verified"
    fi
}

verify_bundle

echo "Installing sheed-node bundle to $PREFIX"
mkdir -p "$PREFIX" "$CONFIG"
cp -a "$HERE/." "$PREFIX/"

if [ -n "$NODE_DIR" ]; then
    echo "Copying prepared node directory from $NODE_DIR"
    cp -a "$NODE_DIR/." "$CONFIG/"
elif [ ! -f "$CONFIG/sheed-node.toml" ]; then
    sed "s|@PREFIX@|$PREFIX|g" "$HERE/etc/sheed-node.toml" > "$CONFIG/sheed-node.toml"
    echo "Installed example config at $CONFIG/sheed-node.toml"
    echo "Edit it, or re-run with --node-dir for a prepared node directory."
fi

mkdir -p "$CONFIG/state" "$CONFIG/data" "$CONFIG/logs" "$CONFIG/secrets" "$CONFIG/certs"

kernel_modules_for_kind() {
    case "$1" in
        wireguard) echo "wireguard" ;;
        amneziawg) echo "amneziawg" ;;
        openvpn) echo "tun" ;;
        l2tp) echo "l2tp_ppp pppol2tp l2tp_netlink l2tp_core pppox ppp_generic xfrm_user esp4 esp6" ;;
        ikev2) echo "xfrm_user esp4 esp6" ;;
        xray|mtproto|none|"") echo "" ;;
        *) echo "" ;;
    esac
}

module_present() {
    module=$1
    if command -v modinfo >/dev/null 2>&1 && modinfo "$module" >/dev/null 2>&1; then
        return 0
    fi
    if [ -d "/sys/module/$module" ]; then
        return 0
    fi
    if [ -d "/lib/modules/$(uname -r)" ] &&        find "/lib/modules/$(uname -r)" -name "$module.ko*" -print -quit 2>/dev/null | grep -q .; then
        return 0
    fi
    return 1
}

missing_modules() {
    missing=
    for module in $1; do
        if ! module_present "$module"; then
            missing="$missing $module"
        fi
    done
    echo "$missing"
}

kernel_package_list() {
    kind=$1
    case "$kind" in
        l2tp) echo "linux-modules-$(uname -r),linux-modules-extra-$(uname -r)" ;;
        wireguard|openvpn|ikev2) echo "linux-modules-$(uname -r),linux-modules-extra-$(uname -r)" ;;
        *) echo "" ;;
    esac
}

apt_install_kernel_packages() {
    sources=$1
    packages=$2
    stale=$3
    opts=
    if [ -n "$sources" ]; then
        opts="-o Dir::Etc::sourcelist=$sources -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0"
    fi
    if [ "$stale" = yes ]; then
        opts="$opts -o Acquire::Check-Valid-Until=false"
    fi
    # shellcheck disable=SC2086
    apt-get $opts update || return 1
    available=
    old_ifs=$IFS
    IFS=,
    for package in $packages; do
        if apt-cache show "$package" >/dev/null 2>&1; then
            available="$available $package"
        fi
    done
    IFS=$old_ifs
    [ -n "$available" ] || return 1
    # shellcheck disable=SC2086
    apt-get $opts install -y $available
}

retry_with_mirror() {
    modules=$1
    kind=$2
    mirror="$HERE/scripts/mirror.sh"
    [ -x "$mirror" ] || { echo "mirror helper missing: $mirror" >&2; return 1; }
    packages=$(kernel_package_list "$kind")
    [ -n "$packages" ] || return 1
    sources=$(mktemp)
    stale=no
    [ "$ALLOW_STALE" = yes ] && stale=yes
    if [ "$stale" = yes ]; then
        "$mirror" --packages "$packages" --write-sources "$sources" --allow-stale
    else
        "$mirror" --packages "$packages" --write-sources "$sources"
    fi || { rm -f "$sources"; return 1; }
    if apt_install_kernel_packages "$sources" "$packages" "$stale"; then
        rm -f "$sources"
        return 0
    fi
    rm -f "$sources"
    return 1
}

check_kernel_modules() {
    kind=$1
    [ "$SKIP_KERNEL_CHECK" = yes ] && return 0
    modules=$(kernel_modules_for_kind "$kind")
    [ -n "$modules" ] || return 0
    missing=$(missing_modules "$modules")
    [ -z "$missing" ] && return 0

    echo "Missing kernel modules:$missing"
    if [ "$kind" = amneziawg ]; then
        cat >&2 <<'EOF'
The AmneziaWG kernel module is out-of-tree and is not in standard
Debian/Ubuntu repositories. Install a DKMS or vendor amneziawg module package,
or use --skip-kernel-check if the module is provided another way.
EOF
        return 1
    fi
    if ! command -v apt-get >/dev/null 2>&1; then
        echo "apt-get is unavailable; install the modules manually." >&2
        return 1
    fi

    echo "Trying to install kernel packages for $(uname -r)..."
    packages=$(kernel_package_list "$kind")
    if apt_install_kernel_packages "" "$packages" no; then
        missing=$(missing_modules "$modules")
        [ -z "$missing" ] && return 0
    fi

    if [ "$AUTO_MIRROR" = yes ]; then
        echo "Retrying with mirror.sh..."
        if retry_with_mirror "$modules" "$kind"; then
            missing=$(missing_modules "$modules")
            [ -z "$missing" ] && return 0
        fi
    elif [ -t 0 ]; then
        printf 'Run mirror.sh and retry? [y/N] '
        read -r answer
        case "$answer" in
            y|Y|yes|YES)
                if retry_with_mirror "$modules" "$kind"; then
                    missing=$(missing_modules "$modules")
                    [ -z "$missing" ] && return 0
                fi
                ;;
        esac
    fi

    echo "Kernel modules still missing:$missing" >&2
    echo "Run: $HERE/scripts/mirror.sh --packages $packages" >&2
    return 1
}

if [ -z "$KIND" ] && [ -f "$CONFIG/sheed-node.toml" ]; then
    KIND=$(sed -n 's/^[[:space:]]*kind[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$CONFIG/sheed-node.toml" | head -1)
fi
if ! check_kernel_modules "$KIND"; then
    echo "Kernel dependency check failed." >&2
    echo "Use --skip-kernel-check to continue anyway." >&2
    exit 1
fi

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
EOF

if [ "$KIND" = amneziawg ]; then
    cat <<EOF

AmneziaWG also needs the out-of-tree kernel module:
  sudo "$PREFIX/scripts/install-amneziawg-module.sh" --rev <commit>
EOF
fi

cat <<EOF

Verify the bundle with:
  cd "$PREFIX" && sha256sum -c "$PREFIX/SHA256SUMS"
EOF
