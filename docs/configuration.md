# Configuration

The clean-slate supervisor reads exactly two sources:

1. the fixed env file `/state/control/env` (optional), and
2. the process environment.

Only `VH_*` and `VAULTWARDEN_*` process variables are considered. Process
values win over the file; empty values count as unset.

## Key namespaces

| Prefix | Owner | Notes |
| --- | --- | --- |
| `VH_` | supervisor | Fixed schema; unknown `VH_*` keys refuse boot. |
| `VAULTWARDEN_` | Vaultwarden | Prefix stripped before passing to the child; one namespace, one rule. |

In the env file, legacy `SUPERVISOR_*`, `TAILSCALE_*`, and bare upstream
names are refused. Process environment is filtered to `VH_*` and
`VAULTWARDEN_*`, so other names are ignored. Supervisor and child plumbing
(pinned names) cannot be set through `VAULTWARDEN_*`: `DATA_FOLDER`,
`DATABASE_URL`, `PATH`, `ROCKET_ADDRESS`, `ROCKET_PORT`, `WEB_VAULT_ENABLED`,
`WEB_VAULT_FOLDER`, and `LD_*`.

## The env file

The file is mounted at `/state/control/env`. It must be a regular file under
`/state/control`, readable by container uid 65532, and never a symlink.
Modes `0600` (owned by 65532) and `0640` are preferred; other-user
permission bits (such as a host-owned `0644` file) log a warning. Syntax is
strict:

- `KEY=VALUE` lines, full-line `#` comments only;
- no quoting semantics, no inline comments, no `$VAR` expansion;
- duplicate keys, control characters, invalid identifiers, unknown
  namespaces, and unknown `VH_*` keys refuse boot;
- whitespace around keys and values is trimmed.

Prefer mounting the file over `podman run --env-file`, which leaves secrets in
the container environment visible to `podman inspect`. Empty `VH_*` values
allow the default to apply; empty `VAULTWARDEN_*` values remove the variable.

## Tailscale and supervisor keys

| Key | Default | Notes |
| --- | --- | --- |
| `VH_GATE_PORT` | `8080` | Public gate port, 1-65535. |
| `VH_VAULT_PORT` | gate port + 1 | Loopback Vaultwarden port; must differ from gate port. |
| `VH_LANDLOCK_ABI8_FALLBACK` | `false` | Accept Landlock ABI 8 and apply the Vaultwarden seccomp socket restriction; ABI 7 and older still fail closed. |
| `VH_TAILSCALE_AUTHKEY` | none | Secret auth key for first join. |
| `VH_TAILSCALE_HOSTNAME` | `vaultwarden-hummingbird` | DNS label. |
| `VH_TAILSCALE_SERVE` | `true` | Publish the vault through `tailscale serve`. |
| `VH_TAILSCALE_SERVICE` | none | Optional `svc:<name>`; otherwise `serve --bg`. |
| `VH_TAILSCALE_STATE` | `file` | `file` or `memory`. `memory` requires an auth key. |

Boot requires an identity source: an existing readable
`/state/node/tailscaled.state` with a non-empty `_machinekey` (file mode), a
`VH_TAILSCALE_AUTHKEY`, or S3 state sync (file mode only). A state path that
is a symlink or not a regular file fails validation.

Tailscale always runs with `--tun=userspace-networking`. There is no TUN or
multi-uid mode.

### Landlock ABI 8 fallback

The default requires Landlock ABI 9 or newer for full pathname UNIX-socket
isolation. `VH_LANDLOCK_ABI8_FALLBACK=true` permits ABI 8 on hosts that
expose only ABI 8 (for example some PaaS kernels), and keeps the Vaultwarden
seccomp filter active even when the host already exposes ABI 9 or newer. The
Vaultwarden child runs under a seccomp filter that denies
`socket(AF_UNIX, ...)`, non-stream `AF_UNIX` `socketpair` calls, and
`io_uring_setup`, while allowing the internal `AF_UNIX` `SOCK_STREAM`
socketpair Tokio uses for signal handling. The `tailscaled` and short-lived
`tailscale` children keep `AF_UNIX` for `/state/node/tailscaled.sock`; on
ABI 8 their protection against pathname UNIX sockets outside the allowed paths
is weaker than on ABI 9. Enable this only on a trusted single-service host and
prefer ABI 9+ where available. ABI 7 and older always fail closed.

## S3 state sync

Any non-empty `VH_S3_*` key activates S3 and requires `VH_S3_ENDPOINT`,
`VH_S3_BUCKET`, `VH_S3_ACCESS_KEY`, and `VH_S3_SECRET_KEY`.

| Key | Default | Notes |
| --- | --- | --- |
| `VH_S3_ENDPOINT` | required | Origin only: `https://host[:port]` (or loopback `http://` / with `VH_S3_ALLOW_HTTP=true`). No path, query, fragment, or userinfo. |
| `VH_S3_BUCKET` | required | 3-63 char bucket name; the bucket must already exist. |
| `VH_S3_PREFIX` | empty | Optional slash-separated key prefix; no leading/trailing slash or dot components. |
| `VH_S3_ACCESS_KEY` | required | Secret; redacted in Debug output. |
| `VH_S3_SECRET_KEY` | required | Secret; redacted in Debug output. |
| `VH_S3_REGION` | `auto` | SigV4 region token. |
| `VH_S3_PATH_STYLE` | `true` | `true`: `host/bucket/key`; `false`: virtual-host `bucket.host/key` (DNS hosts only). |
| `VH_S3_ALLOW_HTTP` | `false` | Allows plaintext HTTP to non-loopback endpoints. |
| `VH_S3_CA_FILE` | none | Absolute path inside `/state/control`, regular file, PEM bundle max 1 MiB. Replaces the built-in roots; include the full chain. |
| `VH_S3_SYNC_INTERVAL` | `3600` | Seconds between periodic pushes; `0` disables periodic pushes. |

TLS verification is never disabled. The client uses rustls with the
`aws-lc-rs` provider, offering hybrid post-quantum key exchange
(X25519MLKEM768). Redirects are not followed. An S3 account needs GET, PUT,
HEAD, DELETE, ListObjectsV2, and AbortMultipartUpload permission on the
bucket/prefix; the endpoint must return ETags and support conditional PUT
for manifest updates, and the supervisor does not create the bucket. Configure
a bucket lifecycle rule to abort incomplete multipart uploads: initiation is
not blindly retried, but an ambiguous create response can leave an in-progress
upload that lifecycle cleanup must remove.

## Database backups

`VH_BACKUP_ENABLED`, `VH_BACKUP_RESTORE`, and `VH_BACKUP_ADOPT` require S3.

| Key | Default | Notes |
| --- | --- | --- |
| `VH_BACKUP_ENABLED` | `false` | Enable periodic SQLite dumps to S3. |
| `VH_BACKUP_INTERVAL` | `21600` | Seconds between dumps, 1-604800. |
| `VH_BACKUP_KEEP` | `3` | Dumps retained, 1-1000. |
| `VH_BACKUP_RESTORE` | `false` | Restore newest usable dump into an empty DB at boot. |
| `VH_BACKUP_ADOPT` | `false` | One-boot adoption of the bucket's newest generation for a non-empty DB. |

## Vaultwarden variables

`VAULTWARDEN_*` variables become the stripped uppercase name in the child:
`VAULTWARDEN_SIGNUPS_ALLOWED=false` becomes `SIGNUPS_ALLOWED=false`. The
supervisor pins `ROCKET_ADDRESS=127.0.0.1`, `ROCKET_PORT=<VH_VAULT_PORT>`,
`DATA_FOLDER=/data`, `WEB_VAULT_FOLDER=/web-vault`, and sets
`WEB_VAULT_ENABLED=false` when `/web-vault/index.html` is absent. The web
vault itself is baked in at build time with the Containerfile
`VAULTWARDEN_WEB_VAULT` build arg; it is not a runtime key.

Vaultwarden also receives the child baseline environment (proxy variables,
`SSL_CERT_FILE`, `SSL_CERT_DIR`, `TZ`). Image defaults fill only unset
values: `ORG_ATTACHMENT_LIMIT=0`, `ORG_CREATION_USERS=all`,
`SIGNUPS_ALLOWED=true`, `TZ=UTC`, `ENABLE_DB_WAL=true`,
`USER_ATTACHMENT_LIMIT=0`; explicit `VAULTWARDEN_*` values override both.
Set `VAULTWARDEN_SIGNUPS_ALLOWED=false` after creating your accounts. A
failed or incomplete critical state restore aborts boot before Vaultwarden
starts, so an empty vault is never exposed with the default open signups.

## Migrating from the legacy supervisor

Old keys and files are not read. Map:

- `SUPERVISOR_S3_*` → `VH_S3_*` (with `SUPERVISOR_S3_REMOTE` split into
  `VH_S3_BUCKET` and `VH_S3_PREFIX`; `SUPERVISOR_S3_ENDPOINT` becomes
  `VH_S3_ENDPOINT`);
- `SUPERVISOR_DB_BACKUP*` → `VH_BACKUP_*`;
- `TAILSCALE_*` → `VH_TAILSCALE_*` (the state path is fixed; `mem:` becomes
  `VH_TAILSCALE_STATE=memory`);
- move the env file to `/state/control/env`, remove quotes and expansion,
  and prefix every Vaultwarden key with `VAULTWARDEN_`.

Use a fresh S3 bucket or prefix for the new formats, or convert an existing
bucket offline; old manifests, objects, sidecars, and download names are not
read. See [MIGRATION.md](../MIGRATION.md) for all cutover options and
[clean-slate.md](clean-slate.md) for the bucket and local formats.
