#!/usr/bin/env bash
# Run `wg-quick strip` from a world-readable temporary copy.
#
# GitHub's runner places test tempdirs under /tmp with restrictive ownership;
# wg-quick's internal sudo/read path can fail there. The config contents are
# generated test data, so a short-lived 0644 copy is safe.
set -euo pipefail
if [ "${1:-}" != "strip" ] || [ "$#" -lt 2 ]; then
  exec /usr/bin/wg-quick "$@"
fi
source_config="$2"
umask 022
if mkdir -p /etc/wireguard 2>/dev/null && [ -w /etc/wireguard ]; then
  work="/etc/wireguard/sheed-wg-quick-$$"
else
  work="$(mktemp -d /tmp/sheed-wg-quick.XXXXXX)"
fi
mkdir -p "$work"
trap 'rm -rf "$work"' EXIT
config="$work/$(basename "$source_config")"
cp "$source_config" "$config"
chmod 0755 "$work"
chmod 0644 "$config"
/usr/bin/wg-quick strip "$config"
