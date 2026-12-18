# Migrating from V1 to V2

This guide covers moving an existing **V1** deployment (the legacy `1.x`
supervisor with `SUPERVISOR_*` keys and `/state/tailscale*`) to **V2** (the
clean-slate supervisor with `VH_*` keys, `/state/node`, and the new bucket
format).

V2 is a one-way cutover. It does not read legacy config keys, local paths,
manifests, sidecars, or backup objects. Keep the old image, volumes, and a
bucket snapshot until the new deployment is verified. See
[docs/clean-slate.md](docs/clean-slate.md) for the full V2 formats and
[docs/configuration.md](docs/configuration.md) for every key.

## 1. Choose a migration option

| Option | Use when | Old bucket | V2 data source |
| --- | --- | --- | --- |
| **A. Copy local volumes to a fresh bucket/prefix** (recommended when you have V1 volumes) | You have the V1 `/data` and `/state` volumes and can create a fresh S3 prefix or bucket. | Left untouched. Useful for rollback and comparison. | Copy V1 volumes into fresh V2 volumes, then let V2's first push and backup create the new format. |
| **B. Convert the V1 bucket into a fresh bucket/prefix** | The host is ephemeral/PaaS (for example Render) and you rely on S3, or you want the old prefix kept intact. | Left untouched. | Convert a bucket snapshot into the new format under a new prefix/bucket, then start V2 with fresh volumes. |
| **C. Convert the V1 bucket in place** | You must reuse the same bucket and prefix (the R2-style migration used here). | Rewritten to the V2 format; one-way. Snapshot it first. | Same conversion as B, written over/replacing the legacy prefix, then start V2 with fresh volumes. |
| **D. Local volumes only, no S3** | You keep persistent `/data` and `/state` volumes and do not need S3 yet. | Not used. | Copy local volumes as in A; configure S3 later on a fresh prefix/bucket. |

You can combine options. For example, use B to deploy on Render, then later
add a local persistent volume without changing the bucket format.

If only the V1 bucket survives (no old volumes and no local copy), use **B**
or **C**. Option A needs local V1 data; it cannot seed a new bucket from the
old bucket alone.

### Hard rules

- Stop V1 cleanly and wait for its final persistence before copying volumes or
  taking a bucket snapshot: `podman stop --time 180 vaultwarden` or
  `docker stop -t 180 vaultwarden`.
- Never point V2 at a legacy bucket/prefix that still has an old `manifest`
  or `tombstones` object without converting it. V2 expects `vh-sync-v1` /
  `vh-tomb-v1` headers and fails the critical restore on the legacy headers.
- Run only one supervisor against a bucket/prefix at a time. V2 still assumes
  a single writer.
- V2 writes new-format manifests and sidecars that V1 cannot read. Once V2
  has written, rolling back requires the old V1 volumes and the old bucket
  snapshot, not just the old image.
- A bucket snapshot and volume copy contain secrets and vault data. Keep them
  private (`0700` directories, `0600` files) and delete them only after the
  new deployment is verified.

## 2. What changes

| Area | V1 | V2 |
| --- | --- | --- |
| Config | `SUPERVISOR_*`, `TAILSCALE_*`, `VAULTWARDEN_*`; `/state/.env`; dotenv quotes and `$VAR` expansion. | `VH_*` and `VAULTWARDEN_*` only; fixed `/state/control/env`; strict `KEY=VALUE`, no quoting/expansion/inline comments. |
| Local layout | Vaultwarden data in `/data`; env at `/state/.env`; Tailscale state under `/state/tailscale` and `/state/tailscale-state`. | `/data` stays the vault data root; Tailscale state is `/state/node/tailscaled.state` and `/state/node/certs/**`; supervisor state is under `/state/control/**`. |
| Runtime | Multi-uid with capabilities, or `SUPERVISOR_SINGLE_UID=true`; optional TUN mode. | Always single-uid `65532`, no capabilities, userspace Tailscale only, Landlock per-child sandbox. |
| S3 sync | `v1` manifest; `objects/<path>/<sha256>` or legacy `P/<path>`; old `tombstones`. | `P/manifest` (`vh-sync-v1`); `P/objects/<sha256>`; `P/tombstones` (`vh-tomb-v1`). |
| S3 backups | `P/db/manifest` (`v1`/`v2`); `P/db/sqlite-*.sqlite3`. | `P/backup/manifest` (`vh-backup-v1`); `P/backup/objects/<backup-id>`. |
| Local sidecars | Old sidecars under `/state`. | Identity-scoped sidecars under `/state/control/sidecars`; old sidecars are not read. |

## 3. Capture and verify V1 data

Stop the old container first, then snapshot both volumes if they exist:

| V1 path | What it contains | Copy to V2? |
| --- | --- | --- |
| `/data/` | `db.sqlite3`, config, signing keys, `attachments/`, `sends/`, optional WAL/SHM files. | Yes, into `/data/`. |
| `/state/.env` | V1 configuration (including secrets). | No; transform it into `/state/control/env`. |
| `/state/tailscale/tailscaled.state` or a custom `TAILSCALE_STATE_FILE` file | Tailscale node identity. | Yes, as `/state/node/tailscaled.state` (or start a fresh identity). |
| `/state/tailscale/certs/**` | Tailscale certificate cache. | Yes if preserving the node identity, as `/state/node/certs/**`. |
| `/state/tailscale/tailscaled.sock` | Runtime socket only. | No. |
| Old `/state` sidecars, hash caches, `/state/db-backups/**`, `.vw-part` files | V1 bookkeeping or incomplete transfers. | No; V2 uses fresh sidecars and staging. |

Verification before cutover:

```sh
sqlite3 /path/to/old-data/db.sqlite3 'PRAGMA integrity_check;'
```

If you are using option B or C, also download/snapshot every object under the
old bucket prefix, including `manifest`, `tombstones`, `db/manifest`, the
`db/sqlite-*` dump objects, and the legacy sync objects. Preserve key names
and exact bytes. Verify the snapshot before converting it.

Note whether V1 used a custom `TAILSCALE_STATE_FILE` filename or `mem:`, and
whether it used `SUPERVISOR_S3_REMOTE=label:bucket[/prefix]`. Those influence
the steps below.

## 4. Move local data to the V2 layout

Create fresh V2 volumes and copy into them. Reusing the old volumes in place
is possible after a snapshot, but gives up easy rollback and still requires
moving the files and normalizing ownership, so a fresh volume copy is safer.

| Source (V1) | Destination (V2) | Notes |
| --- | --- | --- |
| `/data/**` | `/data/**` | Keep exact filenames for `db.sqlite3`, `config.json`, `rsa_key*`, `attachments/**`, and `sends/**`. Exclude incomplete `.vw-part` files and any symlinks in synced trees. |
| `/state/tailscale/tailscaled.state` (or custom state file) | `/state/node/tailscaled.state` | V2 has one fixed identity filename. Rename a custom file to `tailscaled.state`, or choose a fresh identity below. |
| `/state/tailscale/certs/**` | `/state/node/certs/**` | Copy only when keeping the old Tailscale identity. Follow real files, not the old `/state/tailscale-state` symlink. |
| Transformed `/state/.env` | `/state/control/env` | Regular file, never a symlink; readable by uid `65532`. |
| Old sidecars, caches, staging files, socket | — | Do not copy. V2 creates `/state/control/sidecars` and `/state/control/staging` itself. |

V2 runs the supervisor and both children as uid `65532`. After copying,
normalize ownership and keep restrictive modes. For rootful Podman/Docker run
as root; for rootless Podman run the host-side ownership command through
`podman unshare`:

```sh
# Example rootful commands; substitute your volume mountpoints/names.
chown -R 65532:65532 "$NEW_DATA" "$NEW_STATE"
chmod 0770 "$NEW_DATA"
chmod 0710 "$NEW_STATE"
chmod 0700 "$NEW_STATE/node" "$NEW_STATE/control"
chmod 0600 "$NEW_STATE/control/env"   # or 0640 with a matching group
```

For rootless Podman, use `podman unshare chown -R 65532:65532 ...` and
`podman unshare chmod ...`. On SELinux hosts add `:Z` to bind mounts. An env
file with other-user permission bits such as host-owned `0644` is accepted
with a warning, but `0600` or `0640` is preferred. Do not place symlinks in
`/data/attachments`, `/data/sends`, or `/state/node`; V2 scans and restores
refuse them.

### Tailscale identity choice

- **Keep the old identity:** copy `tailscaled.state` to
  `/state/node/tailscaled.state` and `certs/**` to `/state/node/certs/**`.
  The node keeps its Tailscale identity; normally no new login is needed.
- **Start a fresh identity:** omit the old state and certs, set
  `VH_TAILSCALE_AUTHKEY` (or a valid OAuth key), and leave
  `VH_TAILSCALE_STATE=file` (or use `memory` for ephemeral hosts). The vault
  data and signing keys in `/data` are unaffected. Remove the old machine in
  the Tailscale admin console once the new node is verified.
- **Memory mode:** old `TAILSCALE_STATE_FILE=mem:` becomes
  `VH_TAILSCALE_STATE=memory`. `VH_TAILSCALE_AUTHKEY` is required and S3
  cannot carry the node identity across restarts. If converting a bucket for
  memory mode, omit the legacy `tailscaled.state` entry instead of mapping it
  to `node/state`.

## 5. Convert the configuration

Move the env file to `/state/control/env` and rewrite it. On PaaS platforms
(such as Render) put the same `VH_*` / `VAULTWARDEN_*` values directly in the
service environment instead. Only `VH_*` and `VAULTWARDEN_*` process
variables are read; platform variables such as `PORT` are ignored.

The V2 env file is strict:

- only `KEY=VALUE` lines and full-line `#` comments;
- no quotes, no `$VAR` expansion, no inline comments;
- no duplicate keys or control characters;
- unknown `VH_*` keys, legacy `SUPERVISOR_*` / `TAILSCALE_*` keys, and bare
  upstream names refuse boot.

### Key mapping

| V1 key | V2 key | Notes |
| --- | --- | --- |
| `SUPERVISOR_ENV_FILE` | removed | The path is fixed at `/state/control/env`. |
| `SUPERVISOR_SINGLE_UID` | removed | V2 is always single-uid. |
| `SUPERVISOR_EPHEMERAL` | removed | No equivalent; explicitly configure S3/backup restore when volumes are ephemeral. |
| `SUPERVISOR_S3_REMOTE` | `VH_S3_BUCKET` + optional `VH_S3_PREFIX` | Split `label:bucket[/prefix]`. The label is dropped; the V2 prefix has no leading/trailing slash or dot components. Do not use a legacy prefix for V2 without converting it. |
| `SUPERVISOR_S3_ENDPOINT` | `VH_S3_ENDPOINT` | Must be an origin with a scheme, for example `https://host`; no path, query, fragment, or userinfo. |
| `SUPERVISOR_S3_ACCESS_KEY_ID` | `VH_S3_ACCESS_KEY` | Secret; keep it out of logs and git. |
| `SUPERVISOR_S3_SECRET_ACCESS_KEY` | `VH_S3_SECRET_KEY` | Secret; keep it out of logs and git. |
| `SUPERVISOR_S3_SYNC_INTERVAL` | `VH_S3_SYNC_INTERVAL` | Seconds; `0` disables periodic pushes. |
| `SUPERVISOR_S3_URL_STYLE` | `VH_S3_PATH_STYLE` | `path` → `true`; `virtual` → `false`. Default is `true`. |
| `SUPERVISOR_S3_REGION` | `VH_S3_REGION` | Default `auto`; set only when the provider requires it. |
| `SUPERVISOR_S3_CA_FILE` | `VH_S3_CA_FILE` | Copy the CA bundle under `/state/control` (regular file, not symlink, max 1 MiB, full chain) and use that path. |
| `SUPERVISOR_S3_ALLOW_HTTP` | `VH_S3_ALLOW_HTTP` | Default `false`; loopback HTTP is always allowed. |
| `SUPERVISOR_DB_BACKUP` | `VH_BACKUP_ENABLED` | Requires S3 configuration. |
| `SUPERVISOR_DB_BACKUP_INTERVAL` | `VH_BACKUP_INTERVAL` | Seconds, 1–604800; default `21600`. |
| `SUPERVISOR_DB_BACKUP_KEEP` | `VH_BACKUP_KEEP` | Dumps retained, 1–1000; default `3`. |
| `SUPERVISOR_DB_BACKUP_RESTORE` | `VH_BACKUP_RESTORE` | Restores newest usable backup only into an empty database at boot. |
| `SUPERVISOR_DB_BACKUP_ADOPT` | `VH_BACKUP_ADOPT` | One-boot adoption for a non-empty database against an existing V2-format backup manifest. Remove after that boot. |
| `TAILSCALE_AUTHKEY` | `VH_TAILSCALE_AUTHKEY` | Required if there is no local identity or S3-restorable identity. |
| `TAILSCALE_HOSTNAME` | `VH_TAILSCALE_HOSTNAME` | Default `vaultwarden-hummingbird`. |
| `TAILSCALE_SERVE` | `VH_TAILSCALE_SERVE` | Default `true`. |
| `TAILSCALE_SERVICE` | `VH_TAILSCALE_SERVICE` | V2 requires `svc:<name>`; add the `svc:` prefix to a bare V1 service name. |
| `TAILSCALE_USERSPACE` | removed | V2 always uses userspace networking. TUN mode is not supported; `false` cannot be carried over. |
| `TAILSCALE_SOCKET` | removed | Fixed at `/state/node/tailscaled.sock`. |
| `TAILSCALE_STATE_FILE` | `VH_TAILSCALE_STATE` | `mem:` → `memory`; file mode is fixed at `/state/node/tailscaled.state`. Custom filenames are not supported: rename the file or start a fresh identity. |
| `VAULTWARDEN_PORT` | `VH_GATE_PORT` | Remove the old key. The loopback vault port is `VH_VAULT_PORT`, defaulting to `VH_GATE_PORT + 1`. |
| `VAULTWARDEN_ROCKET_PORT`, `ROCKET_PORT` | `VH_GATE_PORT` / `VH_VAULT_PORT` | Remove old keys; V2 pins Rocket's address and port. |
| `VAULTWARDEN_DATABASE_URL` | removed | Reserved by the supervisor; V2 pins `/data/db.sqlite3`. |
| `VAULTWARDEN_WEB_VAULT_ENABLED`, `VAULTWARDEN_WEB_VAULT_FOLDER` | removed | Reserved; the web vault is baked in at build time (`VAULTWARDEN_WEB_VAULT` build arg). |
| `VAULTWARDEN_DATA_FOLDER`, `VAULTWARDEN_PATH`, `VAULTWARDEN_ROCKET_ADDRESS`, `VAULTWARDEN_LD_*` | removed | Pinned or reserved by the supervisor. |
| `VAULTWARDEN_I_REALLY_WANT_VOLATILE_STORAGE` | removed | No V2 supervisor equivalent; rely on explicit S3/backup configuration. |
| Other `VAULTWARDEN_*` | `VAULTWARDEN_*` | Carry over after removing quotes, expansions, and inline comments. Unquote values that contained `#`; resolve `$VAR` references by hand. |

Add new V2 settings as applicable:

```text
VH_GATE_PORT=8080
# VH_VAULT_PORT=8081             # default is VH_GATE_PORT + 1
# VH_LANDLOCK_ABI8_FALLBACK=false
# VH_S3_BUCKET=...
# VH_S3_PREFIX=...
# VH_S3_ENDPOINT=https://...
# VH_S3_ACCESS_KEY=...
# VH_S3_SECRET_KEY=...
# VH_BACKUP_ENABLED=true
# VH_BACKUP_RESTORE=false
# VH_TAILSCALE_STATE=file
```

Finish with `VAULTWARDEN_SIGNUPS_ALLOWED=false` once your accounts exist. This
is especially important while verifying a migration from backup: an empty
database starts with Vaultwarden's default open signups, so keep signups
closed or keep the service unexposed until the database restore is confirmed.

For a runtime that exposes only Landlock ABI 8 (for example some PaaS
kernels), set `VH_LANDLOCK_ABI8_FALLBACK=true` if your V2 image includes the
ABI 8 fallback. ABI 7 and older still fail closed. If the image rejects this
key as unknown, it predates the fallback and needs ABI 9 or newer.

## 6. Migrate the S3 bucket

V2 uses this layout under prefix `P`:

```text
P/manifest                     vh-sync-v1, last pushed sync set
P/tombstones                   vh-tomb-v1, deletable tombstone list
P/objects/<sha256>             immutable content-addressed objects
P/backup/manifest              vh-backup-v1, retained SQLite dumps
P/backup/objects/<backup-id>   SQLite dump object
```

Manifests are LF-only text with a trailing newline and no blank lines:

```text
# P/manifest
vh-sync-v1
<sha256> <size> <logical path>
```

```text
# P/tombstones
vh-tomb-v1
<deleted_at_unix> <sha256> <size> <logical path>
```

```text
# P/backup/manifest
vh-backup-v1
<generation> <backup-id> <size> <sha256>
```

Sync paths must use the V2 names (`node/state`, `node/certs/**`,
`vault/config.json`, `vault/rsa_key.pem`, `vault/rsa_key.pub.pem`,
`vault/attachments/**`, `vault/sends/**`) with no whitespace or control
characters. Backup IDs must start with a lowercase letter or digit and contain
only lowercase letters, digits, `.`, `_`, or `-` (max 128 characters; no
`..`). Generations must be positive and strictly ascending.

### Option A / D: fresh bucket or prefix

Do not convert anything if you have local volumes. Point `VH_S3_*` at a
fresh prefix or bucket, start V2 from the copied local volumes, and let the
first push and backup create the new format:

- the first push writes `P/manifest` with `vh-sync-v1`;
- the first backup writes `P/backup/manifest` and one dump under
  `P/backup/objects/`;
- old objects in the old prefix are ignored and can stay there as an archive.

Verify the new prefix before deleting the old bucket or snapshot. If you
configured `VH_BACKUP_RESTORE=true` against an empty new bucket, there are no
backups yet; use a local database copy instead or enable backups after the
first boot.

### Option B / C: convert a V1 bucket

Use this when the V1 bucket is your only source of data, or when you want to
preserve old state in a V2-format bucket. Work from a downloaded snapshot
where possible; never convert while V1 is running.

The legacy V1 layout is:

```text
P/manifest                     v1
P/tombstones                   v1
P/objects/<path>/<sha256>      immutable objects
P/<path>                       older legacy path keys
P/db/manifest                  v1 or v2
P/db/sqlite-*.sqlite3          SQLite dumps
```

Steps:

1. **Snapshot the old prefix** and verify the files. If an old `manifest`
   exists, use it as the authority for the sync set; its rows are
   `<sha256> <size> <old-path>`. If it is missing, use the listing of
   `objects/<path>/<sha256>` and legacy `P/<path>` keys, skipping paths listed
   in the old tombstone file. If multiple versions of a path exist and you
   cannot tell which is newest, restore from the old local volumes instead.
2. **Map and copy sync files.** For each source file:

   | V1 logical path | V2 logical path |
   | --- | --- |
   | `tailscaled.state` or custom state filename | `node/state` |
   | `certs/<rest>` | `node/certs/<rest>` |
   | `config.json` | `vault/config.json` |
   | `rsa_key.pem` | `vault/rsa_key.pem` |
   | `rsa_key.pub.pem` | `vault/rsa_key.pub.pem` |
   | `attachments/<rest>` | `vault/attachments/<rest>` |
   | `sends/<rest>` | `vault/sends/<rest>` |

   Download each entry from `P/objects/<old-path>/<sha256>`; if that object is
   missing, fall back to the legacy `P/<old-path>` key and verify its size
   (and its hash when it matches the manifest). Verify the recorded size and
   SHA-256 where available, compute SHA-256 and size from the actual bytes,
   and write/copy them to `P/objects/<sha256>` (identical content can share
   one object). Do not copy files outside the V2 allowlist. For a `memory`
   Tailscale deployment, omit the identity row (`node/state`).
3. **Write the new sync manifest.** Sort by V2 logical path and write the
   exact header and rows (LF, trailing newline, no blank lines):

   ```text
   vh-sync-v1
   <sha256> <size> <v2-logical-path>
   ...
   ```

4. **Replace or remove legacy tombstones.** Old `P/tombstones` starts with
   `v1` and has `<deleted_at> <old-path>` rows. V2 cannot read that format.
   Because the new manifest simply omits deleted paths, the simplest safe
   action is to delete the old `tombstones` object or overwrite it with an
   empty valid list:

   ```text
   vh-tomb-v1
   ```

   If old `P/tombstones` remains at the same prefix while the new manifest is
   present, V2's restore fails on the wrong header. For deleted paths you do
   not want resurrected, ensure they are absent from the new manifest.
5. **Migrate database backups.** V2 does not read `P/db/manifest` or
   `P/db/sqlite-*`. For each dump you want to keep:

   - verify size and SHA-256 (old `v1` or `-` entries may lack a hash; compute
     it from the downloaded bytes);
   - check the SQLite dump with `PRAGMA integrity_check` if you intend to
     restore from it;
   - assign a lowercase V2 backup ID (for example `db-<unix>-<hash8>`; old
     names containing uppercase `T`/`Z` are not valid V2 backup IDs);
   - copy the bytes to `P/backup/objects/<backup-id>`;
   - write `P/backup/manifest` with `vh-backup-v1` and rows
     `<generation> <backup-id> <size> <sha256>` in strictly ascending
     generation order. Preserve the old order when possible; if there was no
     manifest, number the dumps oldest-to-newest starting at 1.

   You may migrate only the newest dump(s) and let the first V2 backup create
   a fresh dump. If you do not migrate any backup and start with a fresh
   volume, restore the database manually from a V1 dump into
   `/data/db.sqlite3` (remove `db.sqlite3-wal` and `db.sqlite3-shm` first) or
   do not start Vaultwarden with an empty database.
6. **Finish the target prefix.**
   - For **B**, upload/write the converted files under the new prefix or
     bucket. Leave the old prefix untouched.
   - For **C**, overwrite `P/manifest` and `P/tombstones`, add the new
     `P/objects/<sha256>` and `P/backup/**` objects, and verify before deleting
     any legacy keys. Once verified, delete the legacy `P/db/**`,
     `P/objects/<path>/**`, and legacy `P/<path>` keys if desired; do not
     delete `P/objects/<sha256>` entries referenced by the new manifest.
   - Never leave an old `manifest` or `tombstones` object at a prefix that V2
     will read.

7. **Verify the converted prefix.** Before pointing the production service at
   it, compare the new manifest entries against your verified snapshot:
   every referenced `P/objects/<sha256>` must exist, have the recorded size,
   and hash to its filename. Every backup row must reference an existing
   `P/backup/objects/<backup-id>` with matching size and SHA-256, and the
   manifest generations must be strictly ascending.

## 7. Cut over and verify

1. Stop V1 and confirm no other process is writing the target bucket/prefix.
2. Start V2 with the new env and either copied volumes or fresh volumes:
   - **Copied local volumes:** no restore flags are needed. If you converted
     an existing V2-format backup manifest and the database is non-empty, set
     `VH_BACKUP_ADOPT=true` for the first boot only, then remove it.
   - **Fresh volumes from S3:** set `VH_BACKUP_RESTORE=true` so V2 restores
     the newest usable database dump into the empty database. Do not also set
     `VH_BACKUP_ADOPT`; restore records the adopted lineage itself.
   - **Fresh volumes with a manually copied database:** copy
     `db.sqlite3` (and any WAL/SHM files) into `/data/`, and use
     `VH_BACKUP_ADOPT=true` once only if the bucket already has a converted
     V2 backup manifest.
3. Watch the boot logs and check:
   - no `configuration could not be resolved` or unknown-key error;
   - `critical state restore: restored ...` for S3 state restore;
   - `database restore: restored generation <N>` if `VH_BACKUP_RESTORE=true`;
   - `tailscale up: connected` and no `tailscale up failed`;
   - `GET /alive` returns `200` and `/entrypoint --healthcheck` exits `0`;
   - an initial state push and backup succeed (no lineage, manifest, or
     permission refusal).
4. Functionally verify an existing account login, an attachment, a Send, and
   a small vault change. Restart once and confirm state restore and backup
   behavior remain healthy.
5. Remove one-boot flags (`VH_BACKUP_ADOPT=true`, or
   `VH_BACKUP_RESTORE=true` if no longer desired), keep
   `VAULTWARDEN_SIGNUPS_ALLOWED=false`, and delete the temporary snapshot
   only after you are satisfied.

## 8. Rollback

- **Before V2 writes anything:** stop V2, restore the V1 container image and
  its old `/data` + `/state` volumes, and point it at the untouched old
  bucket/prefix.
- **After V2 writes new-format state or backups:** V1 cannot read V2
  manifests, backup objects, sidecars, or the new local layout. Roll back by
  restoring the pre-migration V1 volumes and the bucket snapshot/prefix.
  Do not point V1 and V2 at the same prefix concurrently.
- Keep the old image digest and a verified copy of the old bucket/volumes
  until the V2 deployment has completed at least one successful push and
  backup and a test restore.

## 9. Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `unknown VH_* key` or legacy key refused | A V1 `SUPERVISOR_*` / `TAILSCALE_*` key or old key name remains in `/state/control/env`. Use the mapping table and only `VH_*` / `VAULTWARDEN_*`. |
| `configuration could not be resolved` | Strict env-file syntax failed (quotes, inline comment, duplicate key, missing required S3 value, invalid port, or a reserved `VAULTWARDEN_*` key). Remove the offending key/value form. |
| Critical restore failed / invalid manifest | You are pointing V2 at a legacy prefix or left an old `P/manifest` / `P/tombstones`. Convert the prefix or use a fresh one; V2 aborts rather than starting over existing remote state. |
| `cannot enforce filesystem allowlist: Landlock ABI 8 is too old` | The host exposes only ABI 8. Use a V2 image with `VH_LANDLOCK_ABI8_FALLBACK=true` and set that key, or use an ABI 9+ host. ABI 7 and older are unsupported. |
| `tailscale up failed` or no Tailscale identity | Copy `tailscaled.state` to `/state/node/tailscaled.state`, restore it from converted S3 state, or set `VH_TAILSCALE_AUTHKEY` for a fresh identity. In `memory` mode an auth key is mandatory. |
| `database restore: no backups found` or empty vault | V2 ignores `P/db/**`. Convert the V1 backup into `P/backup/**` or restore a V1 dump manually into `/data/db.sqlite3`. Keep signups disabled until verified. |
| `VH_BACKUP_ADOPT` removed but backup refused with lineage error | Set `VH_BACKUP_ADOPT=true` for one boot only when a non-empty database is being moved onto an existing V2 backup manifest, then remove it. |
| `permission denied` / symlink refused under `/data` or `/state` | Normalize ownership to uid `65532` (rootless: `podman unshare chown`), keep restrictive modes, and replace symlinks in synced paths with real files. The env file must be a regular file. |
| S3 returns 403/405 or conditional-write errors | V2 needs GET, PUT, HEAD, DELETE, ListObjectsV2, and AbortMultipartUpload permissions, ETag responses, and conditional PUT support. Check `VH_S3_ENDPOINT` is an origin with the correct scheme and `VH_S3_PATH_STYLE` matches the provider. |

## 10. Platform notes

- **Podman/Docker:** remove V1's capability flags and `SUPERVISOR_ENV_FILE` /
  `SUPERVISOR_SINGLE_UID` environment flags; mount the transformed env file at
  `/state/control/env:ro,z`, keep `--cap-drop=ALL`, `no-new-privileges`,
  read-only rootfs, and stop grace of at least 180 s. V2 needs no capabilities.
- **Render and other PaaS:** V2's single-uid model needs no capability grants.
  Put secrets in the service environment or a mounted env file, set
  `VH_GATE_PORT` to the exposed port (platform `PORT` is ignored), and set
  `VH_TAILSCALE_SERVE`/hostname as needed. On ephemeral storage configure
  S3 sync and backups and enable `VH_BACKUP_RESTORE=true` for fresh volumes.
  If the host exposes only Landlock ABI 8, set
  `VH_LANDLOCK_ABI8_FALLBACK=true` on an image that supports it; ABI 8 mode
  gives tailscaled/tailscale weaker pathname-UNIX-socket isolation than ABI 9.
- **S3 providers:** the bucket must already exist, use one prefix per live
  instance, and support ETags and conditional PUT. Configure a lifecycle rule
  to abort incomplete multipart uploads. Keep bucket versioning or snapshots
  enabled where available; the bucket is part of the security boundary.
