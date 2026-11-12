#!/bin/sh
# Package-aware mirror selector for Debian/Ubuntu kernel dependencies.
#
# The mirror list is intentionally local. No network access is performed
# outside the checks below. The script does not modify apt sources unless
# --write-sources is supplied.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
DATA_DIR=${SHEED_MIRROR_DATA:-$HERE/../data}
FAMILY=
RELEASE=
CODENAME=
ARCH=
PACKAGES=
PACKAGE_COMPONENTS=main
ALLOW_STALE=no
WRITE_SOURCES=
LIST_ONLY=no
VERBOSE=no
TIMEOUT=60

usage() {
    cat <<'EOF'
Usage: mirror.sh [options]

Options:
  --family debian|ubuntu     Override detected distribution family
  --release VERSION          Override detected release (e.g. 22.04)
  --codename NAME            Override detected codename (e.g. jammy)
  --arch ARCH                Override dpkg architecture
  --packages A,B,C           Packages that must exist on the mirror
  --package-components LIST  Components to check (default: main)
  --allow-stale              Allow expired Valid-Until metadata
  --write-sources FILE       Write an apt sources.list for the best mirror
  --list                     Print all candidates and scores
  --data-dir DIR             Directory containing releases.tsv/mirrors.tsv
  --timeout SECONDS          HTTP timeout (default 20)
  -v, --verbose              Print probe details
  -h, --help                 Show this help

Exit status is 0 when a candidate is found. The best mirror is printed on
stdout as: family|release|codename|base|security_base|release_date|latency_ms
EOF
}

die() {
    echo "mirror.sh: $*" >&2
    exit 1
}

warn() {
    echo "mirror.sh: $*" >&2
}

have() {
    command -v "$1" >/dev/null 2>&1
}

http_get() {
    url=$1
    out=$2
    if have curl; then
        curl -fsSL --max-time "$TIMEOUT" -o "$out" "$url" 2>/dev/null
    elif have wget; then
        wget -q -T "$TIMEOUT" -O "$out" "$url" 2>/dev/null
    else
        die "curl or wget is required for mirror checks"
    fi
}

epoch() {
    date -u -d "$1" +%s 2>/dev/null || echo 0
}

detect_family() {
    [ -r /etc/os-release ] || return 1
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}" in
        debian) echo debian ;;
        ubuntu) echo ubuntu ;;
        *) return 1 ;;
    esac
}

detect_release() {
    [ -r /etc/os-release ] || return 1
    # shellcheck disable=SC1091
    . /etc/os-release
    printf '%s\n' "${VERSION_ID:-}"
}

lookup_codename() {
    family=$1
    release=$2
    awk -F'|' -v f="$family" -v r="$release" '
        $1 == f && $2 == r { print $3; exit }
    ' "$DATA_DIR/releases.tsv"
}

package_in_suite() {
    base=$1
    suite=$2
    component=$3
    package=$4
    arch=$5
    tmp=$6
    for extension in gz xz; do
        url="$base/dists/$suite/$component/binary-$arch/Packages.$extension"
        if ! http_get "$url" "$tmp" 2>/dev/null; then
            continue
        fi
        if [ "$extension" = gz ]; then
            if gzip -dc "$tmp" 2>/dev/null | grep -q "^Package: $package$"; then
                return 0
            fi
        elif have xz; then
            if xz -dc "$tmp" 2>/dev/null | grep -q "^Package: $package$"; then
                return 0
            fi
        fi
    done
    return 1
}

mirror_has_packages() {
    base=$1
    security_base=$2
    codename=$3
    arch=$4
    packages=$5
    tmp=$6
    [ -n "$packages" ] || return 0
    for package in $(printf '%s' "$packages" | tr ',' ' '); do
        found=no
        for component in $PACKAGE_COMPONENTS; do
            if package_in_suite "$base" "$codename" "$component" "$package" "$arch" "$tmp"; then
                found=yes
                break
            fi
            if package_in_suite "$base" "$codename-updates" "$component" "$package" "$arch" "$tmp"; then
                found=yes
                break
            fi
            if [ -n "$security_base" ] && package_in_suite "$security_base" "$codename-security" "$component" "$package" "$arch" "$tmp"; then
                found=yes
                break
            fi
        done
        if [ "$found" != yes ]; then
            return 1
        fi
    done
    return 0
}

check_mirror() {
    base=$1
    security_base=$2
    components=$3
    codename=$4
    arch=$5
    packages=$6
    release_file=$(mktemp)
    packages_file=$(mktemp)

    start=$(date +%s%3N 2>/dev/null || date +%s)
    if ! http_get "$base/dists/$codename/InRelease" "$release_file"; then
        if ! http_get "$base/dists/$codename/Release" "$release_file"; then
            rm -f "$release_file" "$packages_file"
            return 1
        fi
    fi
    release_date=$(sed -n 's/^Date: //p' "$release_file" | head -1)
    [ -n "$release_date" ] || release_date="unknown"
    release_epoch=$(epoch "$release_date")
    if [ "$release_epoch" -eq 0 ]; then
        release_epoch=1
    fi
    valid_until=$(sed -n 's/^Valid-Until: //p' "$release_file" | head -1)
    if [ -n "$valid_until" ] && [ "$ALLOW_STALE" != yes ]; then
        valid_epoch=$(epoch "$valid_until")
        now=$(date -u +%s)
        if [ "$valid_epoch" -gt 0 ] && [ "$valid_epoch" -lt "$now" ]; then
            if [ "$VERBOSE" = yes ]; then
                warn "stale metadata: $base ($valid_until)"
            fi
            rm -f "$release_file" "$packages_file"
            return 1
        fi
    fi

    COMPONENTS=$components
    if ! mirror_has_packages "$base" "$security_base" "$codename" "$arch" "$packages" "$packages_file"; then
        rm -f "$release_file" "$packages_file"
        return 1
    fi
    end=$(date +%s%3N 2>/dev/null || date +%s)
    latency=$((end - start))
    printf '%s|%s|%s|%s|%s|%s|%s\n' \
        "$FAMILY" "$RELEASE" "$codename" "$base" "$security_base" "$release_epoch" "$latency"
    rm -f "$release_file" "$packages_file"
    return 0
}

write_sources() {
    base=$1
    security_base=$2
    codename=$3
    file=$4
    {
        echo "# Generated by sheed mirror.sh"
        echo "deb $base $codename $COMPONENTS"
        echo "deb $base $codename-updates $COMPONENTS"
        if [ -n "$security_base" ]; then
            echo "deb $security_base $codename-security $COMPONENTS"
        fi
    } > "$file"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --family) FAMILY=$2; shift 2 ;;
        --release) RELEASE=$2; shift 2 ;;
        --codename) CODENAME=$2; shift 2 ;;
        --arch) ARCH=$2; shift 2 ;;
        --packages) PACKAGES=$2; shift 2 ;;
        --package-components) PACKAGE_COMPONENTS=$2; shift 2 ;;
        --allow-stale) ALLOW_STALE=yes; shift ;;
        --write-sources) WRITE_SOURCES=$2; shift 2 ;;
        --list) LIST_ONLY=yes; shift ;;
        --data-dir) DATA_DIR=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        -v|--verbose) VERBOSE=yes; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done

[ -r "$DATA_DIR/releases.tsv" ] || die "missing $DATA_DIR/releases.tsv"
[ -r "$DATA_DIR/mirrors.tsv" ] || die "missing $DATA_DIR/mirrors.tsv"
have gzip || die "gzip is required"

if [ -z "$FAMILY" ]; then
    FAMILY=$(detect_family) || die "unsupported distribution; use --family"
fi
if [ -z "$RELEASE" ]; then
    RELEASE=$(detect_release) || die "cannot detect release; use --release"
fi
if [ -z "$CODENAME" ]; then
    CODENAME=$(lookup_codename "$FAMILY" "$RELEASE")
    [ -n "$CODENAME" ] || die "unknown $FAMILY $RELEASE; add it to releases.tsv"
fi
if [ -z "$ARCH" ]; then
    if have dpkg; then
        ARCH=$(dpkg --print-architecture)
    else
        die "cannot detect architecture; use --arch"
    fi
fi

candidates=$(mktemp)
trap 'rm -f "$candidates" "$candidates.sorted"' EXIT HUP INT TERM

while IFS='|' read -r row_family base components security_base; do
    [ "$row_family" = "$FAMILY" ] || continue
    [ -n "$base" ] || continue
    if check_mirror "$base" "$security_base" "$components" "$CODENAME" "$ARCH" "$PACKAGES" >> "$candidates"; then
        if [ "$VERBOSE" = yes ]; then
            warn "ok: $base"
        fi
    elif [ "$VERBOSE" = yes ]; then
        warn "skip: $base"
    fi
done < "$DATA_DIR/mirrors.tsv"

if [ ! -s "$candidates" ]; then
    die "no mirror has all required packages for $FAMILY $RELEASE ($CODENAME/$ARCH)"
fi

sort -t'|' -k6,6nr -k7,7n "$candidates" > "$candidates.sorted"
if [ "$LIST_ONLY" = yes ]; then
    cat "$candidates.sorted"
    exit 0
fi

best=$(head -1 "$candidates.sorted")
echo "$best"
if [ -n "$WRITE_SOURCES" ]; then
    base=$(echo "$best" | cut -d'|' -f4)
    security_base=$(echo "$best" | cut -d'|' -f5)
    write_sources "$base" "$security_base" "$CODENAME" "$WRITE_SOURCES"
    if [ "$ALLOW_STALE" = yes ]; then
        echo "# apt: -o Acquire::Check-Valid-Until=false"
    fi
fi
