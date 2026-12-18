# Database backups

Database backups dump the SQLite database with `VACUUM INTO` into private
staging on `/state/control/staging`, verify and hash the dump, upload it to
S3, then replace the backup manifest. Configure with `VH_S3_*` plus:

```text
VH_BACKUP_ENABLED=true
VH_BACKUP_INTERVAL=21600
VH_BACKUP_KEEP=3
VH_BACKUP_RESTORE=false
# VH_BACKUP_ADOPT=true   # one boot only
```

## How a dump is taken

1. Refuse an empty database (no dump when there are no tables).
2. Open the live database read-only and run `VACUUM INTO` a fresh 0600
   staging file. SQLite's busy timeout and cancellation checks bound the
   operation.
3. Reject a zero-byte/non-regular dump, hash it (max 4 GiB), and plan the
   generation tick against local lineage/last-hash sidecars and the remote
   manifest.
4. Upload the object (multipart above 8 MiB with per-part retries and abort
   cleanup), persist planned lineage and last-hash sidecars, then replace
   `P/backup/manifest` with a conditional PUT against its last-read ETag. A
   concurrent change refuses the tick and restores the previous sidecars.
   After the manifest commits, delete evicted objects.
5. If the process crashes after the remote manifest advances but before the
   local sidecars are saved, the next tick recovers lineage when local state
   matches the newest remote entry rather than refusing forever.

An unchanged database is verified against the newest manifest entry (local
last hash equals the dump hash, remote entry hash matches, and HEAD size
matches) and skipped as `Unchanged`; conditional manifest writes reject a
concurrent writer overwriting the manifest, but the bucket is still trusted
single-writer storage and full content/hash verification happens on restore.

## Bucket layout

```text
P/backup/manifest
vh-backup-v1
<generation> <backup-id> <size> <sha256>
```

Dump objects live at `P/backup/objects/<backup-id>`. Generations are strictly
ascending positive integers; the newest backup is the highest generation.
Backup IDs are unique per dump even across a same-second process restart.

## Retention

`VH_BACKUP_KEEP` (default 3, max 1000) retains the newest entries. Evicted
dump objects are deleted only after the new manifest is written.

## Restore

`VH_BACKUP_RESTORE=true` restores the newest usable dump into an empty
database at boot:

- restore runs only when `/data/db.sqlite3` is missing or proven empty;
- candidates are tried newest first;
- size and SHA-256 are verified during download;
- the staged database must be non-empty and pass `PRAGMA integrity_check`;
- only a proven corrupt/invalid candidate falls through to an older one;
- a local I/O failure, open failure, or cancellation refuses rather than
  silently restoring older data;
- WAL/SHM/journal siblings are removed before publication, and the live
  database is published with a no-replace operation.

`VH_BACKUP_ADOPT=true` is a one-boot remedy for adopting the bucket's newest
generation when moving a volume or switching to an existing new-format
bucket. Remove it after that boot. Backup manifest writes require an S3
endpoint that returns ETags and supports conditional PUT. If a conflict
follows an ambiguous retry and the remote manifest already contains the
planned payload, the write counts as committed; a genuine concurrent change
is reported as refused and the next tick retries.

## Lineage guard

The local lineage sidecar refuses a dump when local lineage is unknown or
older than the bucket's newest generation (for example after restoring a
stale volume). On refusal the supervisor logs the remedy:
`VH_BACKUP_ADOPT=true` for one boot. The guard prevents a stale volume from
starting a new branch that silently replaces newer backups.

## Shutdown

A graceful stop runs a final backup tick and state push within the persist
budget. If a background task is still running after the reactor's 2 s stop
window, final persistence waits for the task to release the shared persistence
gate inside that budget and skips with a log entry only if the budget expires.
The two operations use separate bounded budgets so one slow operation does not
starve the other. Failures are reported in logs and never reported as success.

## Rollback compatibility

The new backup manifest, dump object names, and sidecars are not compatible
with the legacy supervisor. Use a fresh bucket or prefix for the clean-slate
layout.
