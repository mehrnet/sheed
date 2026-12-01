#!/usr/bin/env bash
# Upload the finished backup over SFTP to a restricted backup account.
#
# Required environment:
#   SHEED_BACKUP_FILE   path to the encrypted dump (set by the panel)
#   SHEED_BACKUP_REMOTE user@host (or a host alias from ~/.ssh/config)
set -euo pipefail

FILE="${SHEED_BACKUP_FILE:?SHEED_BACKUP_FILE is required}"
REMOTE="${SHEED_BACKUP_REMOTE:?SHEED_BACKUP_REMOTE is required}"
KEY="${SHEED_BACKUP_SSH_KEY:-/srv/sheed/panel/secrets/backup-ssh}"
KNOWN="${SHEED_BACKUP_KNOWN_HOSTS:-/srv/sheed/panel/secrets/backup-known-hosts}"

[ -f "$FILE" ] || {
  echo "backup file not found: $FILE" >&2
  exit 2
}
[ -r "$KEY" ] || {
  echo "backup SSH key not readable: $KEY" >&2
  exit 2
}

sftp -q \
  -i "$KEY" \
  -o BatchMode=yes \
  -o IdentitiesOnly=yes \
  -o StrictHostKeyChecking=accept-new \
  -o UserKnownHostsFile="$KNOWN" \
  "$REMOTE" <<EOF
put "$FILE"
EOF
