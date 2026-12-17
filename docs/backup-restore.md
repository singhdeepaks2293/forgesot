# Backup / restore drill (M5)

Backup uses SQLite `VACUUM INTO` (consistent snapshot, safe while serving
is stopped or via CLI against the file). Restore = place the backup file
at the DB path, run `check`, serve it. Tokens and password hashes live in
the DB, so existing API tokens and admin login keep working after restore.

Automated drill: `scripts/backup-restore-drill.sh`
(init → seed known object via API → backup → restore to new file →
`check` → serve restored → verify known object, pre-backup token, admin
password login, health; also `export-audit` JSONL).

## Evidence, 2026-12-17 (v0.2.0)

```
backup written to target/drill-XXXXXX/backup.db
check OK: schema matches registry (113 entities), no FK or polymorphic dangling references
exported 1 audit entries to .../audit.jsonl
token + known object OK on restored DB
admin login OK on restored DB
{"status":"ok"}
BACKUP/RESTORE DRILL PASS
```

Manual equivalent:

```sh
forgesot backup --db forgesot.db --out backup.db
cp backup.db restored.db
forgesot check --db restored.db
forgesot serve --with-gui --bind 127.0.0.1:8080 --db restored.db
forgesot export-audit --db restored.db --out audit.jsonl   # changelog JSONL
```

Notes: keep backups off-host and test restores; a backup contains
password/token hashes — protect it like a credential file. WAL sidecar
files (`-wal`/`-shm`) are not needed with a `VACUUM INTO` backup.
