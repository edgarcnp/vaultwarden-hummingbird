# State sync

State sync copies the durable set between `/data` + `/state` and an
S3-compatible bucket. It has two scopes:

- **critical**: `node/state`, `node/certs/**`, `vault/config.json`,
  `vault/rsa_key.pem`, `vault/rsa_key.pub.pem`;
- **bulk**: `vault/attachments/**`, `vault/sends/**`.

Everything else under `/data` is ignored. Enable it by configuring the
`VH_S3_*` keys (see [configuration](configuration.md)).

## Bucket layout (prefix `P`)

```text
P/manifest                   vh-sync-v1, last pushed sync set
P/tombstones                 vh-tomb-v1, deletable-path tombstones
P/objects/<sha256>           immutable content-addressed objects
P/backup/manifest            vh-backup-v1, retained SQLite dumps
P/backup/objects/<backup-id> SQLite dump object
```

Manifest (`vh-sync-v1`):

```text
<sha256> <size> <logical path>
```

Tombstones (`vh-tomb-v1`):

```text
<deleted_at_unix> <sha256> <size> <logical path>
```

## Restore

Restore requires a readable `P/manifest`; a listing is never used as the
restore authority. If the manifest does not exist, this is a fresh node.

- **Critical restore** runs at boot before tailscaled starts. A failed or
  incomplete critical restore on an existing manifest aborts boot, so
  Vaultwarden never starts over missing config/keys and cannot overwrite the
  remote state later.
- **Bulk restore** runs once in the background after boot, and is fill-only:
  paths already present locally are skipped.
- Each object is downloaded into staging beside its destination, verified
  for size and SHA-256, and published with a no-replace operation after
  refusing symlinks anywhere in the destination path. Restore works when
  `/data` and `/state` are separate filesystems.
- Paths that fail to download are recorded in the identity-scoped
  `incomplete-<id>.set` sidecar. Markers are flushed even when a restore is
  aborted, and are reconciled against live files/manifest entries.

## Push

A push scans the local allowlist (refusing symlinks, special files, entries
over 1 GiB, and files that change during hashing), reads the remote manifest,
tombstones, and object listing, and plans the change:

- Objects are uploaded before the manifest or tombstones are replaced.
- An upload happens when the local file changed or its hash is missing from
  `remote_objects`; deleted remote objects are repaired on the next push.
- `repair-<id>.set` forces re-upload of listed paths.
- Paths marked incomplete are neither uploaded nor tombstoned; critical
  incomplete paths make the push fail closed.
- `missing-<id>.json` records when a deletable path was first absent. It is
  tombstoned only after a 24-hour grace period.
- Tombstones are refused if they would remove all entries, more than 32
  entries, or more than a quarter of a manifest larger than four entries.
  Identity, certificates, signing keys, and `config.json` can never be
  tombstoned.
- Tombstones expire after 30 days or immediately when the path reappears.
  Unreferenced objects are garbage-collected only after a 24-hour object
  grace.

## Limits and test-mode stores

- The S3 adapter uses one PUT per object (no multipart uploads), sequential
  deletes, bounded list pages/objects/bytes, and bounded transient retries
  within the operation deadline.
- A memory object store is used by tests; the S3 adapter enforces the same
  key validation and verifies uploaded bytes.
- The single-writer assumption: one supervisor owns a bucket/prefix. There is
  no conditional-write/CAS fencing, so two live supervisors sharing a bucket
  and prefix can overwrite each other's manifests and delete live objects.
  Use one prefix per running instance.

## Bucket safety

The bucket and its credentials are part of your security boundary. Anyone
who can write to the bucket can replace manifests or objects; keep
credentials scoped to one prefix, do not share the bucket with untrusted
writers, and prefer HTTPS endpoints. Restoring from a tampered bucket can
only produce files that pass size and SHA-256 checks against the manifest
object it names, but the manifest itself is trusted bucket content.
