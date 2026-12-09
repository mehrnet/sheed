# Point-in-time recovery

PostgreSQL archives every WAL segment to `<instance>/wal-archive`. A weekly
`pg_basebackup` lands in `<instance>/pg-basebackups`. A dump from
`sheed backup` is still the portable logical backup; PITR covers accidental
deletes and corruption between dumps.

## Schedule

- PostgreSQL uses `archive_timeout = 1h`, so an idle server still closes a WAL
  segment hourly. This keeps local archive growth near 384 MB/day instead of
  23 GB/day at a one-minute timeout.
- `sheed-prune-wal.timer` runs hourly and deletes archived segments older than
  21 days. Keep the WAL window longer than the oldest base backup.
- For high-write or small disks, set `SHEED_WAL_MAX_BYTES` and
  `SHEED_MIN_FREE_BYTES`. The timer then deletes the oldest segments until both
  limits are met, keeping at least `SHEED_WAL_KEEP_SEGMENTS` (default 2). A size
  cap can make PITR from older base backups impossible, so make it large enough
  for the base-backup retention you actually need.
- `sheed-pg-basebackup.timer` runs Sunday at 02:30 UTC and keeps two base
  backups.
- The panel writes transactionally consistent logical dumps through
  `sheed-backup.timer`; keep both kinds.
- Ship `wal-archive/` and `pg-basebackups/` to the same off-host storage as the
  encrypted dumps. Without off-host copies, a disk loss loses both.
- A one-hour archive timeout gives a one-hour recovery point objective. Shorten
  it only after adding enough disk and offsite WAL retention for the higher
  churn.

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
