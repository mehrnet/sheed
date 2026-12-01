# Point-in-time recovery

PostgreSQL archives every WAL segment to `<instance>/wal-archive`. A weekly
`pg_basebackup` lands in `<instance>/pg-basebackups`. A dump from
`sheed backup` is still the portable logical backup; PITR covers accidental
deletes and corruption between dumps.

## Schedule

- `sheed-pg-basebackup.timer` runs Sunday at 02:30 UTC and keeps four base
  backups.
- The panel writes transactionally consistent logical dumps through
  `sheed-backup.timer`; keep both kinds.
- Ship `wal-archive/` and `pg-basebackups/` to the same off-host storage as the
  encrypted dumps. Without off-host copies, a disk loss loses both.

## Restore to a point in time

1. Stop the panel and PostgreSQL.
2. Move the broken data directory aside; do not delete it until the restore is
   verified.
3. Extract the newest base backup into a fresh data directory as the `postgres`
   user.
4. Write `postgresql.auto.conf` in that directory:

   ```conf
   restore_command = 'cp /srv/sheed/panel/wal-archive/%f %p'
   recovery_target_time = '2026-12-01 08:00:00+00'
   recovery_target_action = 'promote'
   ```

5. Start PostgreSQL. It replays WAL up to the target and promotes.
6. Start the panel, check `/readyz`, run `scripts/health-check.sh`, and verify
   login, subscription rendering, and node heartbeats.
7. Keep the old directory until the next successful backup and a restore drill.

Test this procedure on a copy before relying on it. A base backup without the
WAL archive can only restore to the backup start, not to an arbitrary minute.
