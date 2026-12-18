# Clean-slate supervisor and migration

The root Cargo workspace (`vh-domain`, `vh-platform`, `vh-app`,
`vh-supervisor`) is the supervisor implementation. It has `VH_*`
configuration, a fixed layout, and new bucket/local sidecar formats. Legacy
keys, bucket layouts, and sidecars are not read. The legacy `supervisor/`
tree was removed; packaging, CI, and docs build this workspace. Plan a cutover
to a fresh bucket prefix or bucket.

## Fixed layout

Nothing in the layout is configurable. Container paths are fixed:

| Path | Created mode | Contents |
| --- | --- | --- |
| `/data` | `0770` | Vaultwarden data root. |
| `/data/db.sqlite3` | owned by vault | SQLite database. |
| `/data/config.json` | owned by vault | Vaultwarden config. |
| `/data/rsa_key.pem`, `/data/rsa_key.pub.pem` | owned by vault | Signing keys. |
| `/data/attachments/**`, `/data/sends/**` | owned by vault | User content. |
| `/state` | `0710` | Supervisor-owned state root. |
| `/state/node` | `0700` | Tailscale state: `tailscaled.state`, `tailscaled.sock`, `certs/**`. |
| `/state/control` | `0700` | Supervisor-only control directory. |
| `/state/control/env` | operator file | Fixed env file path. |
| `/state/control/sidecars` | `0700` | Identity-scoped local sidecars. |
| `/state/control/staging` | `0700` | Dump/restore staging files. |

The durable sync allowlist is exact: `node/state`, `node/certs/**`,
`vault/config.json`, `vault/rsa_key.pem`, `vault/rsa_key.pub.pem`,
`vault/attachments/**`, and `vault/sends/**`. Other files under `/data`
are not synced. Only `vault/attachments/**` and `vault/sends/**` are
deletable and may become tombstones. The scan refuses symlinks, special
files, entries over 1 GiB, and files that change while being hashed.

## Configuration

Sources are the fixed env file `/state/control/env` (optional) and the
process environment; process environment wins. Only `VH_*` and
`VAULTWARDEN_*` process variables are considered by the supervisor loader.

The env file is strict:

- `KEY=VALUE` lines, full-line `#` comments only, no variable expansion,
  no quoting semantics, and no inline comments;
- duplicate keys, control characters, invalid identifiers, unknown
  namespaces, and unknown `VH_*` keys refuse boot.

Empty `VH_*` values count as unset, so the file/default applies. Empty
`VAULTWARDEN_*` values remove the variable from the inherited file value
when overridden by the process environment.

### Supervisor and Tailscale keys

| Key | Default | Notes |
| --- | --- | --- |
| `VH_GATE_PORT` | `8080` | Public health-gate port, 1-65535. |
| `VH_VAULT_PORT` | gate port + 1 | Loopback vault port; must differ from gate port. |
| `VH_LANDLOCK_ABI8_FALLBACK` | `false` | Explicit ABI 8 opt-in; applies the Vaultwarden seccomp socket restriction; ABI 7 and older still fail closed. |
| `VH_TAILSCALE_AUTHKEY` | none | Secret auth key for first join. |
| `VH_TAILSCALE_HOSTNAME` | `vaultwarden-hummingbird` | DNS label. |
| `VH_TAILSCALE_SERVE` | `true` | Publish the vault through `tailscale serve`. |
| `VH_TAILSCALE_SERVICE` | none | Optional `svc:<name>`; otherwise `serve --bg`. |
| `VH_TAILSCALE_STATE` | `file` | `file` or `memory`. `memory` passes `mem:` to tailscaled. |

Tailscale always runs with `--tun=userspace-networking`; there is no
multi-uid or TUN mode.

Boot requires an identity source: a readable local identity file with a
non-empty `_machinekey` when state mode is `file`, a
`VH_TAILSCALE_AUTHKEY`, or S3 state sync in `file` mode. In `memory`
mode S3 sync cannot carry identity across restarts, so an auth key is
required. In `file` mode, an existing state path that is a symlink or not a
regular file fails validation.

### S3 keys

Any non-empty `VH_S3_*` key activates S3 configuration and therefore
requires `VH_S3_ENDPOINT`, `VH_S3_BUCKET`, `VH_S3_ACCESS_KEY`, and
`VH_S3_SECRET_KEY`.

| Key | Default | Notes |
| --- | --- | --- |
| `VH_S3_ENDPOINT` | required | Origin only: `https://host[:port]` (or `http://` only for loopback or with `VH_S3_ALLOW_HTTP=true`). No path, query, fragment, or userinfo. |
| `VH_S3_BUCKET` | required | 3-63 char S3 bucket name; bucket must already exist. |
| `VH_S3_PREFIX` | empty | Optional slash-separated key prefix; no leading/trailing slash, no dot components. |
| `VH_S3_ACCESS_KEY` | required | Secret; redacted from Debug output. |
| `VH_S3_SECRET_KEY` | required | Secret; redacted from Debug output. |
| `VH_S3_REGION` | `auto` | SigV4 region token. |
| `VH_S3_PATH_STYLE` | `true` | `true` = `host/bucket/key`, `false` = virtual-host `bucket.host/key` (DNS hosts only). |
| `VH_S3_ALLOW_HTTP` | `false` | Permits plaintext HTTP to a non-loopback endpoint. |
| `VH_S3_CA_FILE` | none | Absolute path inside `/state/control`, regular file, PEM certificate bundle (max 1 MiB). Replaces the built-in root store; include the full chain the endpoint presents. |
| `VH_S3_SYNC_INTERVAL` | `3600` | Seconds between periodic state pushes; `0` disables periodic pushes. |

TLS verification is never disabled. A custom CA bundle replaces, rather than
adds to, the built-in roots. The client uses rustls with the `aws-lc-rs`
provider, offering hybrid post-quantum key exchange (X25519MLKEM768). The S3
operations require object GET, PUT, HEAD, DELETE, ListObjectsV2, and
AbortMultipartUpload; the endpoint must return ETags and support conditional
PUT for manifest updates, and the supervisor does not create or configure
the bucket.

### Backup keys

`VH_BACKUP_ENABLED`, `VH_BACKUP_RESTORE`, and `VH_BACKUP_ADOPT` require
S3 configuration.

| Key | Default | Notes |
| --- | --- | --- |
| `VH_BACKUP_ENABLED` | `false` | Enable periodic SQLite dumps to S3. |
| `VH_BACKUP_INTERVAL` | `21600` | Seconds between dumps, 1-604800. |
| `VH_BACKUP_KEEP` | `3` | Dumps retained, 1-1000. |
| `VH_BACKUP_RESTORE` | `false` | Restore newest usable dump into an empty database at boot. |
| `VH_BACKUP_ADOPT` | `false` | Adopt the bucket's newest generation for a non-empty database (one-boot remedy for moving/rebuilding a volume). |

### Vaultwarden variables

`VAULTWARDEN_*` variables are accepted in the env file and process
environment, with the prefix stripped: `VAULTWARDEN_SIGNUPS_ALLOWED`
becomes `SIGNUPS_ALLOWED`. Names must be uppercase letters/digits/underscore
starting with a letter. The supervisor pins or reserves `DATA_FOLDER`,
`DATABASE_URL`, `PATH`, `ROCKET_ADDRESS`, `ROCKET_PORT`,
`WEB_VAULT_ENABLED`, `WEB_VAULT_FOLDER`, and `LD_*`; attempting to set
those through `VAULTWARDEN_*` refuses boot. At spawn it pins
`ROCKET_ADDRESS=127.0.0.1`, `ROCKET_PORT=<VH_VAULT_PORT>`,
`DATA_FOLDER=/data`, and `WEB_VAULT_FOLDER=/web-vault`; it sets
`WEB_VAULT_ENABLED=false` when `/web-vault/index.html` is absent. Child
baseline environment is limited to proxy variables, `SSL_CERT_FILE`,
`SSL_CERT_DIR`, and `TZ`; Vaultwarden also gets its image defaults
(`ORG_ATTACHMENT_LIMIT=0`, `ORG_CREATION_USERS=all`,
`SIGNUPS_ALLOWED=true`, `TZ=UTC`, `ENABLE_DB_WAL=true`,
`USER_ATTACHMENT_LIMIT=0`) only when a baseline or `VAULTWARDEN_*` value
does not already set them. `VAULTWARDEN_*` overrides both.

## Bucket layout (prefix `P`)

```text
P/manifest                       vh-sync-v1, last pushed sync set
P/tombstones                     vh-tomb-v1, deletable path tombstones
P/objects/<sha256>               immutable content-addressed objects
P/backup/manifest                vh-backup-v1, retained SQLite dumps
P/backup/objects/<backup-id>     SQLite dump object
```

Objects are addressed only by content hash; the legacy
`P/objects/<path>/<sha256>` and `P/<path>` fallback layouts are not read
or written. Sync restore requires a readable manifest and never uses a
listing as the restore authority.

### Sync formats

Sync manifest:

```text
vh-sync-v1
<sha256> <size> <logical path>
```

Tombstones:

```text
vh-tomb-v1
<deleted_at_unix> <sha256> <size> <logical path>
```

Tombstones are limited to deletable paths. A missing deletable path gets a
24-hour missing grace before tombstoning; tombstones expire after 30 days,
reappearing local files clear them immediately, and unreferenced objects are
garbage-collected only after the 24-hour object grace. A push refuses when a
non-deletable manifest path is missing or when tombstoning would remove all
entries, more than 32 entries, or more than a quarter of a manifest larger
than four entries.

### Backup formats

```text
vh-backup-v1
<generation> <backup-id> <size> <sha256>
```

Generations are strictly ascending positive integers; newest is the highest
generation. Dump IDs are generated as `db-<unix>-<hash8>` from the clock,
process, sequence, and boot nonce so same-second restarts do not collide.
Dumps use SQLite `VACUUM INTO` from the live database into private staging,
with progress-handler interruption for cancellation/timeouts, are hashed
before upload, and empty databases are never backed up. A dump is
skipped only when the previous sidecar hash and the newest remote manifest
hash match and the remote object's HEAD size still matches. Evicted dump
objects are deleted only after the manifest write. Restore only runs into a
database proven empty; candidates are tried newest first, expected size and
SHA-256 are verified, and only a corrupt/invalid candidate falls through to
an older one. A local restore failure refuses rather than trying older data,
and zero-byte or corrupt staged databases are `Invalid` while open/syscall
failures are local. WAL/SHM/journal siblings are removed before publication
and a sibling-removal failure aborts publication.

## Local sidecars

An identity string is the first 16 hex characters of
`sha256(endpoint + "\n" + bucket + "\n" + prefix)`. Sidecars live in
`/state/control/sidecars`:

| File | Format |
| --- | --- |
| `incomplete-<id>.set` | `vh-incomplete-v1`, one logical path per line. |
| `repair-<id>.set` | `vh-repair-v1`, one logical path per line. |
| `missing-<id>.json` | JSON object mapping logical path to first-missing Unix seconds. |
| `backup-lineage-<id>.txt` | `vh-lineage-v1` then one generation line. |
| `backup-last-<id>.txt` | `vh-backup-last-v1` then one SHA-256 line. |

The identity excludes credentials but includes endpoint, bucket, and prefix.
Changing any of those makes a fresh sidecar identity; old sidecars are left
unused. An incomplete path is neither uploaded nor tombstoned, and a
critical incomplete path makes pushes fail closed against non-deletable
manifest entries. A repair entry forces re-upload on the next push. There is
no local hash cache: every push hashes the allowlisted local files.
Line codecs require LF with a trailing newline; the missing sidecar must be
canonical JSON and only allowlisted paths are accepted in sidecars.

The backup lineage guard refuses pushes when local lineage is unknown or
older than the bucket's latest generation. Use `VH_BACKUP_ADOPT=true` for
one boot after moving a volume or switching to a bucket/prefix that already
contains new-format backups.

## Boot, restore, gate, and shutdown

- Boot prepares the layout, binds the gate, runs boot persistence (optional
  backup adopt on a non-empty DB, optional empty-DB restore), restores
  critical sync state before spawning tailscaled, waits for the node socket,
  runs `tailscale up`, performs the post-up state push, optionally configures
  `tailscale serve` and verifies its status, then spawns Vaultwarden.
- The background reactor performs an immediate bulk sync restore (retrying
  failed or incomplete downloads), then periodic sync pushes and backups at
  their configured intervals. Final shutdown runs a backup tick and a state
  push within the persist budget. Background tasks and final persistence share
  a persistence gate, so final persistence waits for any in-flight task to
  finish inside that budget; the reactor stop remains bounded at 2 s, and
  final persistence is skipped and logged only if the persist budget expires.
- Sync restore is fill-only: existing local paths are skipped. Downloads are
  verified into staging and hard-linked into place; failures are recorded in
  the incomplete sidecar.
- The gate binds the public port and answers only `GET /alive`: `200`
  when the loopback vault probe succeeds, `503` when it fails, and `403`
  for other methods/paths, with no response body. It caps handlers, request
  head size/time, and caches liveness briefly. `/entrypoint --healthcheck`
  probes the gate on loopback within 6 seconds and exits 0/1. Unknown or
  extra arguments exit 2 before any boot side effect.
- SIGTERM, SIGINT, SIGHUP, and SIGQUIT are blocked in the supervisor thread
  mask and read through signalfd before worker threads start; children unblock
  their mask in pre_exec. A stop request terminates children with SIGTERM,
  escalates to SIGKILL after the grace period, and runs final persistence
  after the background reactor stops or, if it is still running after the 2 s
  stop window, once its in-flight task releases the persistence gate within
  the persist budget. A repeated stop shortens the final persist budget.
  Vaultwarden's exit code is
  propagated (signaled/timed-out/failed becomes 1); tailscaled exit tears
  down the vault with exit 1.

## Removed legacy behavior and migration

No legacy compatibility is provided:

- Old `SUPERVISOR_*` and `TAILSCALE_*` keys, `SUPERVISOR_ENV_FILE`, the
  `/state/.env` path, dotenv quoting/`$VAR` expansion, and the old
  `SUPERVISOR_S3_REMOTE` remote syntax are gone. Use `VH_*` keys and
  `/state/control/env`. `SUPERVISOR_DB_BACKUP*` maps to
  `VH_BACKUP_*`; `SUPERVISOR_S3_*` maps to `VH_S3_*`;
  `TAILSCALE_*` generally maps to `VH_TAILSCALE_*`, except
  `TAILSCALE_STATE_FILE=mem:` becomes `VH_TAILSCALE_STATE=memory`, the
  file path is fixed, and `TAILSCALE_SOCKET` is removed.
- Old sync `v1` manifests, old tombstones, `objects/<path>/<sha256>`,
  legacy `P/<path>` objects, old `P/db/manifest` (`v1`/`v2`), old
  `P/db/sqlite-*` dumps, old `db-backups-*` sidecars, local hash caches,
  and `.vw-part` download names are not read. Old manifests fail the new
  header check. Use a fresh prefix or bucket; the new implementation ignores
  old objects only because they are not referenced by new manifests.
- Old directories `/state/tailscale` and `/state/tailscale-state` are
  replaced by `/state/node`. Copy the Tailscale identity to
  `/state/node/tailscaled.state` and the certificate cache to
  `/state/node/certs` (no symlinks inside synced paths). Copy Vaultwarden
  data into `/data`, preserving exact filenames.
- The new binary has no probe subcommands; only boot and `--healthcheck` are
  accepted.

Suggested cutover: stop the old container; copy local data into the new fixed
layout; adapt the env file; point `VH_S3_*` at a fresh prefix; start with
`VH_BACKUP_ENABLED=true` and watch the first dump/push; if backing up an
already populated bucket of new-format backups, use `VH_BACKUP_ADOPT=true`
once; run `/entrypoint --healthcheck` (for example
`podman exec vaultwarden /entrypoint --healthcheck`) and verify logs.

## Production assumptions and known gaps

- The supervisor is single-uid by design: supervisor and both children run
  as the container uid (65532 in the image) with `/data` `0770`, `/state`
  `0710`, and `/state/node` and `/state/control` `0700`. Same-uid file
  permissions do not isolate processes, so each child gets an explicit
  filesystem allowlist and signal/abstract-UNIX-socket scopes enforced by
  Landlock in `pre_exec`, with pathname UNIX sockets mediated by ABI 9 or
  newer; spawn fails closed when Landlock is unavailable or older than ABI 9.
  `VH_LANDLOCK_ABI8_FALLBACK=true` explicitly permits ABI 8 and adds a
  Vaultwarden seccomp filter denying `socket(AF_UNIX, ...)`, non-stream
  `AF_UNIX` socketpairs, and `io_uring_setup` (only Tokio's internal
  stream socketpair is allowed); the filter stays active on ABI 9+ hosts when
  the flag is set. Tailscaled/tailscale keep `AF_UNIX` for the
  `/state/node` socket and therefore have weaker pathname-socket isolation
  than on ABI 9; ABI 7 and older still fail closed. Both children get the
  shared runtime paths
  read-only plus `/dev` read-write and their exact program file.
  Vaultwarden additionally sees only `/data` (read-write) and `/web-vault`
  (read-only); tailscaled sees only `/state/node` (read-write), and
  `tailscale up` additionally sees only its exact staged authkey file. Neither
  child can see `/state/control` or the other's writable paths. Devices
  are an exact allowlist of `/dev/{null,zero,random,urandom,tty}` rather
  than the whole `/dev` tree. `/proc` is not allowed as a directory;
  children may read only their own `/proc/self`.
- The bucket/prefix has a single writer and is trusted storage. Manifest,
  tombstones, and backup manifest updates use conditional PUT
  (`If-Match`/`If-None-Match`) against the last-read ETag and fail closed on a
  concurrent change before sidecars or garbage collection are updated. A
  conflict after an ambiguous retry is reconciled by reading the remote
  object with the intended size cap and treating matching bytes as committed;
  genuinely different remote bytes still fail closed.
  There is no lease or multi-writer merge: two live supervisors sharing a
  bucket and prefix still race on immutable object uploads and deletes. S3
  uploads above 8 MiB use multipart uploads with single-attempt initiation,
  per-part transient retries, and best-effort abort cleanup; smaller uploads
  remain a single streaming
  PUT, and delete-many is sequential. Network calls are bounded by
  connect/body/per-call/global timeouts derived from the operation deadline;
  cancellation is checked around requests and while streaming, not
  mid-syscall. TLS uses rustls with the `aws-lc-rs` provider and hybrid
  post-quantum key exchange (X25519MLKEM768).
- Boot sweeps stale files in `/state/control/staging` without following
  symlinks; an unexpected directory there fails boot closed. The reactor stop
  is bounded and logs/detaches if a task is stuck; final persistence waits for
  that task through the persistence gate inside the persist budget.
- SQLite restore verifies integrity, rejects zero-byte/corrupt databases as
  invalid, removes WAL/SHM/journal siblings before publication, and publishes
  with a no-replace hard link; it does not use the legacy `/proc/self/fd`
  pinning. Backups are taken from a read-only connection with `VACUUM INTO`
  and a progress handler that interrupts cancelled/timed-out work.
- Automated tests cover domain planning/codecs, platform adapters, engines,
  config, gate, fake-host supervisor boot, shutdown persistence coordination,
  and CLI healthcheck/argument behavior. S3 integration tests verify loopback
  TLS custom-CA acceptance and certificate refusal, SigV4 signatures, and
  conditional-write reconciliation. A full container boot with real
  tailscaled/Vaultwarden, live provider S3 interoperability, and a real
  cross-mount container test are not verified by tests in this environment.
