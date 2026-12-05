#!/usr/bin/env bash
# Node snapshot/restore drill: initialize a scratch node, snapshot it, verify
# every manifest hash, restore into a fresh root, and prove the restored tree
# is usable.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${1:-$ROOT/target/debug/sheed-node}"
[ -x "$BIN" ] || { echo "missing sheed-node binary: $BIN" >&2; exit 2; }
for tool in python3 sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing $tool" >&2; exit 2; }
done

TMP="$(mktemp -d "${TMPDIR:-/tmp}/sheed-node-snapshot-XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
NODE="$TMP/node"
RESTORED="$TMP/restored"
SNAPSHOTS="$TMP/snapshots"

NODE_ID="01M0000000000000000000000A"
"$BIN" -C "$NODE" init --id "$NODE_ID" --name snapshot-drill >/dev/null

cat >"$NODE/state/desired-state.json" <<'JSON'
{"node_id":"01M0000000000000000000000A","generation":7,"assignments":[],"inbounds":[]}
JSON
cat >"$NODE/state/session-state.json" <<'JSON'
{"version":1,"node_id":"01M0000000000000000000000A","saved_at":1,"subscriptions":[]}
JSON
echo "not-a-real-pid" >"$NODE/state/sheed-node.pid"
printf 'PrivateKey = drill-secret\n' >"$NODE/state/wireguard.conf"
mkdir -p "$NODE/certs"
printf 'private-key-material\n' >"$NODE/certs/node.key"
mkdir -p "$NODE/logs/spool"
cat >"$NODE/logs/spool/meta.json" <<'JSON'
{"boot_id":"drill-boot","next_seq":3,"acked_seq":1}
JSON
printf '%s\n' \
  '{"seq":1,"level":"info","message":"one","context":null}' \
  '{"seq":2,"level":"info","message":"two","context":null}' \
  >"$NODE/logs/spool/00000000000000000001.jsonl"

CREATE="$("$BIN" -C "$NODE" snapshot create --output "$SNAPSHOTS" --label drill --json)"
SNAPSHOT="$(printf '%s' "$CREATE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["path"])')"
[ -d "$SNAPSHOT" ] || { echo "snapshot missing: $SNAPSHOT" >&2; exit 1; }

"$BIN" -C "$NODE" snapshot verify "$SNAPSHOT" >/dev/null
[ -f "$SNAPSHOT/manifest.json" ]
[ -f "$SNAPSHOT/state/desired-state.json" ]
[ -f "$SNAPSHOT/logs/spool-index.json" ]
[ ! -e "$SNAPSHOT/state/sheed-node.pid" ]
TOKEN="$(cat "$NODE/secrets/node.token")"
if [ -d "$SNAPSHOT/secrets" ] || [ -d "$SNAPSHOT/certs" ] \
  || grep -rqF "$TOKEN" "$SNAPSHOT" \
  || grep -rq "drill-secret\|private-key-material" "$SNAPSHOT"; then
  echo "default snapshot leaked secrets" >&2
  exit 1
fi

"$BIN" -C "$NODE" snapshot restore "$SNAPSHOT" --into "$RESTORED" --force >/dev/null
[ -f "$RESTORED/sheed-node.toml" ]
[ -f "$RESTORED/state/desired-state.json" ]
[ -f "$RESTORED/state/session-state.json" ]
[ -f "$RESTORED/logs/spool-index.json" ]
[ ! -e "$RESTORED/state/sheed-node.pid" ]

if command -v gpg >/dev/null 2>&1; then
  PASSPHRASE="$TMP/passphrase"
  printf 'drill-passphrase\n' >"$PASSPHRASE"
  ENCRYPTED="$("$BIN" -C "$NODE" snapshot create --output "$SNAPSHOTS" \
    --include-certs --include-secrets --encrypt --passphrase-file "$PASSPHRASE" --json)"
  ENCRYPTED_PATH="$(printf '%s' "$ENCRYPTED" | python3 -c 'import json,sys; print(json.load(sys.stdin)["path"])')"
  "$BIN" -C "$NODE" snapshot verify "$ENCRYPTED_PATH" >/dev/null
  if grep -rqF "$TOKEN" "$ENCRYPTED_PATH"; then
    echo "encrypted snapshot contains plaintext token" >&2
    exit 1
  fi
  ENC_RESTORED="$TMP/restored-encrypted"
  "$BIN" -C "$NODE" snapshot restore "$ENCRYPTED_PATH" --into "$ENC_RESTORED" \
    --passphrase-file "$PASSPHRASE" --force >/dev/null
  cmp "$NODE/secrets/node.token" "$ENC_RESTORED/secrets/node.token"
  cmp "$NODE/certs/node.key" "$ENC_RESTORED/certs/node.key"
  cmp "$NODE/state/wireguard.conf" "$ENC_RESTORED/state/wireguard.conf"
fi

# Tampering must be detected before a restore can trust the snapshot.
echo '{}' >"$SNAPSHOT/state/desired-state.json"
if "$BIN" -C "$NODE" snapshot verify "$SNAPSHOT" >/dev/null 2>&1; then
  echo "tampered snapshot passed verification" >&2
  exit 1
fi

echo "node snapshot drill passed: $SNAPSHOT -> $RESTORED"
