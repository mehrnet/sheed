#!/bin/sh
# Run real-engine checks against generated configs.
#
# Usage:
#   scripts/verify-node-engines.sh \
#     --xray /opt/sheed-node/bin/xray \
#     --wg-quick /usr/bin/wg-quick \
#     --awg-quick /opt/sheed-node/bin/awg-quick \
#     --openvpn /opt/sheed-node/bin/openvpn \
#     --halfmt /opt/sheed-node/bin/halfmt \
#     --accel-pppd /opt/sheed-node/sbin/accel-pppd \
#     --accel-cmd /opt/sheed-node/bin/accel-cmd
#
# Any omitted engine is skipped by the corresponding test.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/.." && pwd)
SHEED_TEST_XRAY=${SHEED_TEST_XRAY:-}
SHEED_TEST_WG_QUICK=${SHEED_TEST_WG_QUICK:-}
SHEED_TEST_AWG_QUICK=${SHEED_TEST_AWG_QUICK:-}
SHEED_TEST_OPENVPN=${SHEED_TEST_OPENVPN:-}
SHEED_TEST_HALFMT=${SHEED_TEST_HALFMT:-}
SHEED_TEST_ACCEL_PPPD=${SHEED_TEST_ACCEL_PPPD:-}
SHEED_TEST_ACCEL_CMD=${SHEED_TEST_ACCEL_CMD:-}

while [ $# -gt 0 ]; do
    case "$1" in
        --xray) SHEED_TEST_XRAY=$2; shift 2 ;;
        --wg-quick) SHEED_TEST_WG_QUICK=$2; shift 2 ;;
        --awg-quick) SHEED_TEST_AWG_QUICK=$2; shift 2 ;;
        --openvpn) SHEED_TEST_OPENVPN=$2; shift 2 ;;
        --halfmt) SHEED_TEST_HALFMT=$2; shift 2 ;;
        --accel-pppd) SHEED_TEST_ACCEL_PPPD=$2; shift 2 ;;
        --accel-cmd) SHEED_TEST_ACCEL_CMD=$2; shift 2 ;;
        -h|--help)
            sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

export SHEED_TEST_XRAY SHEED_TEST_WG_QUICK SHEED_TEST_AWG_QUICK
export SHEED_TEST_OPENVPN SHEED_TEST_HALFMT
export SHEED_TEST_ACCEL_PPPD SHEED_TEST_ACCEL_CMD

cd "$ROOT"
exec cargo test -p sheed-node --lib
