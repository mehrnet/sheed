#!/usr/bin/env bash
# Privileged smoke test for kernel routing, accounting, and shaping.
#
# Creates a throwaway network namespace, applies the node's kernel policy to a
# test interface, reads counters, then tears everything down. Requires root and
# working nft/tc kernel support.
set -euo pipefail

BUILD=yes
if [ "${1:-}" = "--no-build" ]; then
  BUILD=no
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root (needs CAP_NET_ADMIN and netfilter/tc modules)" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TARGET="${CARGO_TARGET_DIR:-$ROOT/target}"
BIN="$TARGET/debug/examples/kernel_live"
NS="sheed-live-$$"

for tool in ip nft tc; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "missing required tool: $tool" >&2
    exit 1
  fi
done

if ! nft list ruleset >/dev/null 2>&1; then
  echo "nft cannot reach the netfilter netlink socket on this host" >&2
  exit 1
fi

cleanup() {
  ip netns del "$NS" >/dev/null 2>&1 || true
}
trap cleanup EXIT

ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
if ! ip netns exec "$NS" ip link add sheedtest0 type dummy 2>/dev/null; then
  ip netns exec "$NS" ip link add sheedtest0 type veth peer name sheedtest1
fi
ip netns exec "$NS" ip link set sheedtest0 up

if [ "$BUILD" = yes ]; then
  cargo build -q -p sheed-node --example kernel_live
fi
if [ ! -x "$BIN" ]; then
  echo "missing $BIN; build it with: cargo build -p sheed-node --example kernel_live" >&2
  exit 1
fi
ip netns exec "$NS" "$BIN" sheedtest0 1000000 10.99.0.2
