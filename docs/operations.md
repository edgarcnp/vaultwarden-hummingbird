# Operations

## Deploying

Use the repository `compose.yaml`, or adapt this run command. No capabilities
are required; the image runs as uid 65532 and isolates children with Landlock.

```sh
cp .env.example .env
# edit .env: set VH_TAILSCALE_AUTHKEY and VAULTWARDEN_DOMAIN
# Rootful Podman/Docker: make the file readable only by container uid 65532:
chown 65532:65532 .env && chmod 0600 .env
# Rootless Podman instead:
# podman unshare chown 65532:65532 .env && podman unshare chmod 0600 .env
podman run -d --name vaultwarden \
  --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  --cap-drop=ALL \
  --security-opt no-new-privileges \
  --read-only --tmpfs /tmp:size=64m \
  --stop-timeout 180 \
  -v "$PWD/.env:/state/control/env:ro,z" \
  -v vw-data:/data -v vw-state:/state \
  ghcr.io/edgarcnp/vaultwarden-hummingbird:latest
```

Prefer mode `0600` owned by container uid 65532 or `0640` with a matching
group. A host-owned `0644` file is accepted for bind mounts where ownership
cannot be changed, but logs a warning because it exposes secrets to other
local users. It must be a regular file, never a symlink.

## Volumes and permissions

Keep `/data` and `/state` together: `/state/node` holds the Tailscale
identity that belongs to the vault in `/data`. They may be separate mounts or
filesystems; restore stages beside the destination before publishing.

The supervisor creates and enforces the fixed layout:

| Path | Mode |
| --- | --- |
| `/data` | `0770` |
| `/state` | `0710` |
| `/state/node` | `0700` |
| `/state/control` | `0700` |
| `/state/control/sidecars`, `/state/control/staging` | `0700` |

Do not place symlinks inside synced trees (`/data/attachments`,
`/data/sends`, `/state/node`); scans and restores refuse them.

## Capabilities and runtimes

The image is single-uid by design and needs **no capabilities**. It is not a
legacy capability or multi-uid image: `SUPERVISOR_SINGLE_UID`,
`SUPERVISOR_ENV_FILE`, and `TAILSCALE_USERSPACE` are not read (the env file
refuses them; process environment ignores them). A runtime that cannot grant
capabilities (such as most PaaS products) works as long as the kernel
exposes Landlock ABI 9 or newer and the container can write `/data` and
`/state`. Hosts exposing only ABI 8 can opt in with
`VH_LANDLOCK_ABI8_FALLBACK=true`; this adds a Vaultwarden seccomp filter
denying `socket(AF_UNIX, ...)`, non-stream `AF_UNIX` socketpairs, and
`io_uring_setup`, and necessarily leaves
tailscaled/tailscale with weaker pathname-UNIX-socket isolation than ABI 9.

If Landlock is unavailable or older than the configured minimum (ABI 9 by
default, ABI 8 with the fallback flag), child spawn fails closed with an error
and boot exits 1.

## Upgrading

1. Pull the new image tag.
2. Stop the container cleanly (`podman stop --time 180`); the supervisor runs
   final persistence within its shutdown budget, waiting first for any
   in-flight background task to release the persistence gate.
3. Recreate the container with the same volumes and env file.
4. Verify `podman exec vaultwarden /entrypoint --healthcheck` / `GET /alive`
   and inspect the first boot log lines.

The clean-slate supervisor is a **new bucket format**. A legacy supervisor
image and the clean-slate image do not share env keys, layout paths, manifests,
sidecars, or dump names. Plan a one-way cutover to a fresh or converted
bucket/prefix as described in [MIGRATION.md](../MIGRATION.md).

## Rolling back

Keep a copy of the previous image digest and its old volumes/bucket until the
new instance has produced and restored a verified state push and database
backup. Rolling back after the new supervisor has written new-format buckets
requires the old volumes, not only the old image.

## Health and shutdown

- `GET http://127.0.0.1:8080/alive` returns `200` only when the loopback
  Vaultwarden probe succeeds, `503` when it fails, and `403` for other
  paths/methods. The image healthcheck runs `/entrypoint --healthcheck`.
- SIGTERM/SIGINT/SIGHUP/SIGQUIT trigger child SIGTERM, a grace period,
  escalation to SIGKILL, and final persistence bounded by `persist`
  budgets. The reactor stop window remains 2 s; if a background task is still
  running, final persistence waits for it to release the shared persistence
  gate inside the persist budget and skips with a log entry only if the budget
  expires. A repeated stop shortens the final budget.
- Vaultwarden's exit code is propagated; a tailscaled exit tears down the
  vault with exit 1.

Set container stop grace to at least 180 s to allow the bounded shutdown.

## Troubleshooting

- **Boot exits 1 with `configuration could not be resolved`.** The message
  names the key or line: unknown `VH_*` key, legacy `SUPERVISOR_*` key in the
  env file, quoted value in the strict env file, missing identity source, or
  S3 keys missing an endpoint/bucket/credentials. Process environment values
  outside `VH_*` and `VAULTWARDEN_*` are ignored.
- **Boot exits 1 with a critical restore failure.** A remote manifest exists
  in the configured bucket/prefix but critical files could not be restored.
  Fix S3 connectivity/credentials or point at the correct bucket/prefix;
  the supervisor deliberately refuses to start a fresh vault over existing
  remote state.
- **Boot exits 1 with `tailscale up failed`.** Check the auth key, control
  server reachability, and `VH_TAILSCALE_HOSTNAME`.
- **`tailscale serve status` verification fails.** Check that
  `VH_VAULT_PORT` is free and `tailscale serve` can map HTTPS 443. For a
  service-based setup set `VH_TAILSCALE_SERVICE=svc:<name>`.
- **Backups refused.** The log names the lineage guard or a concurrent
  manifest change. For the lineage guard, set `VH_BACKUP_ADOPT=true` for one
  boot only when intentionally adopting the bucket's newest generation, then
  remove it. For a concurrent manifest conflict, stop any second instance
  sharing the prefix and let the next tick retry. Check bucket/prefix identity.
- **S3 listing/config errors.** Verify the bucket exists, credentials allow
  GET/PUT/HEAD/DELETE/ListObjectsV2/AbortMultipartUpload, the endpoint returns
  ETags and supports conditional PUT, `VH_S3_PATH_STYLE` matches the provider,
  and the endpoint is an origin without path/query.

## Ephemeral hosts

Ephemeral or redeployed hosts need S3 state sync to restore the Tailscale
identity and vault files, plus `VH_BACKUP_ENABLED=true` for database dumps.
Set `VH_BACKUP_RESTORE=true` to restore an empty database at boot. Use a
unique bucket/prefix per live instance; conditional metadata writes reject
stale manifest replacements, but there is no multi-writer merge or lease.
