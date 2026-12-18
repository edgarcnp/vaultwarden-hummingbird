# vaultwarden-hummingbird

A Bitwarden-compatible password vault that only your devices can reach.

This image runs [Vaultwarden](https://github.com/dani-garcia/vaultwarden) and
[Tailscale](https://tailscale.com) in one hardened container on Red Hat's
[Hummingbird](https://images.redhat.com/) base. The vault listens on loopback,
Tailscale is the only way in (userspace networking), and the container runs
without root, a shell, or a package manager.

- Works with the Bitwarden apps, browser extensions, and web vault.
- Your vault is never published to the internet; only tailnet devices can open it.
- `/data` holds the vault. `/state` holds the node identity and sync state.
- Optional state sync and SQLite backups to any S3-compatible bucket.
- `amd64` and `arm64` images.

## Requirements

- A [Tailscale](https://tailscale.com) account with MagicDNS and HTTPS
  certificates enabled. Both are switches in the Tailscale admin console.
- Podman or Docker, and a Linux kernel with Landlock ABI 9 or newer (or ABI 8
  with the explicit `VH_LANDLOCK_ABI8_FALLBACK=true` opt-in; see
  [configuration](docs/configuration.md#landlock-abi-8-fallback)).
- Persistent storage for `/data` and `/state`, or an S3-compatible bucket for
  [state sync](docs/state-sync.md) and database backups when the host wipes
  them. The run command creates two named volumes.

The container is single-uid (65532): no capabilities are needed, and each
child process gets a Landlock filesystem allowlist and IPC scopes so
Vaultwarden and tailscaled cannot read `/state/control`, connect to UNIX
sockets outside their allowlisted paths, or signal sibling processes outside
their domain.

## Quick start

1. Pull the image.

   ```sh
   podman pull ghcr.io/edgarcnp/vaultwarden-hummingbird:latest
   ```

2. Create the configuration file and fill in two values.

   ```sh
   cp .env.example .env
   ```

   - `VH_TAILSCALE_AUTHKEY`: an auth key from the Tailscale admin console.
   - `VAULTWARDEN_DOMAIN`: the address Tailscale will serve, for example
     `https://vaultwarden-hummingbird.your-tailnet.ts.net`.

3. Start the container. The `.env` file is mounted at the fixed path
   `/state/control/env`, not passed as container environment, so its secrets
   stay out of `podman inspect`. Make it readable only by container uid
   65532, for example `chown 65532:65532 .env && chmod 0600 .env` (rootless
   Podman: `podman unshare chown 65532:65532 .env` and
   `podman unshare chmod 0600 .env`). Other-user permission bits such as
   host-owned `0644` log a warning and are accepted.

   ```sh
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

4. From a device on your tailnet, open `VAULTWARDEN_DOMAIN` and create your
   account.

5. Once your accounts exist, set `VAULTWARDEN_SIGNUPS_ALLOWED=false` in `.env`
   and restart:

   ```sh
   podman restart vaultwarden
   ```

The env file format is strict `KEY=VALUE`: only `VH_*` and `VAULTWARDEN_*`
keys, full-line `#` comments, no quoting or `$VAR` expansion. See
[configuration](docs/configuration.md#the-env-file).

The published port answers only `/alive`: `200` when the vault is up, `503`
when it is down, and `403` for everything else.

```sh
curl -i http://127.0.0.1:8080/alive
```

The included `compose.yaml` has the same layout and builds the image locally.
See [operations](docs/operations.md) for compose and bind-mount setups.

## Common settings

| Key | Effect |
| --- | --- |
| `VAULTWARDEN_SIGNUPS_ALLOWED` | Set `false` after you create your accounts. |
| `VAULTWARDEN_ADMIN_TOKEN` | Enables the `/admin` panel; use a long random value. |
| `VAULTWARDEN_USER_ATTACHMENT_LIMIT` | `0` disables attachments; raise it to allow them. |
| `VAULTWARDEN_PUSH_ENABLED` | Mobile push; needs Bitwarden host credentials. |
| `VH_TAILSCALE_HOSTNAME` | The node name; default `vaultwarden-hummingbird`. |

The web vault is baked into the image at build time: rebuild with the
`VAULTWARDEN_WEB_VAULT=false` build arg for an API-only image. Runtime
`VAULTWARDEN_WEB_VAULT_ENABLED` and `VAULTWARDEN_WEB_VAULT_FOLDER` are
reserved and refused.

Every key, default, and rule is in [`.env.example`](.env.example) and the
[configuration guide](docs/configuration.md).

## Keeping data

If `/data` and `/state` are real volumes, you are done. Keep them together:
`/state` holds the node identity that `/data`'s vault belongs to.

If your platform wipes them, configure an S3-compatible bucket. State sync
keeps the node identity, the vault's signing key, `config.json`, attachments,
and Sends; scheduled backups keep the SQLite database. See
[state sync](docs/state-sync.md) and [backups](docs/backup.md).

## Updating

Pull the new image and recreate the container with the same volumes. Pin a
version tag for stability; the registry keeps the three newest releases plus
`:latest`. See [operations](docs/operations.md#upgrading) for the exact steps,
and rollback rules.

## If something is wrong

- **The container exits immediately.** Check the config log line. Common
  causes: missing identity source (`VH_TAILSCALE_AUTHKEY`, a valid existing
  `/state/node/tailscaled.state`, or S3 state sync with file state), unknown
  `VH_*` key, or an env file that is not a regular file under
  `/state/control`.
- **A critical restore aborts boot.** A remote sync manifest exists but its
  critical files could not be restored. Fix S3 connectivity or restore the
  bucket/volumes; the supervisor refuses to start a fresh vault over an
  existing remote state.
- **`/alive` returns `503`.** The vault is not answering; its error is in the
  container log.
- **A backup was skipped.** Nothing was lost; the next cycle retries. The log
  names the outcome (empty database, unchanged, refused, aborted, or failed
  with the error).

More cases: [troubleshooting](docs/operations.md#troubleshooting).

## Documentation

| Guide | Contents |
| --- | --- |
| [Configuration](docs/configuration.md) | Keys, precedence, env-file rules, paths |
| [Architecture](docs/architecture.md) | Processes, single-uid Landlock model, volumes, boot, shutdown |
| [State sync](docs/state-sync.md) | S3 layout, restore, tombstones, garbage collection |
| [Backups](docs/backup.md) | SQLite dumps, manifests, restore, retention |
| [Operations](docs/operations.md) | Deploy, upgrade, rollback, troubleshooting |
| [Migration from V1](MIGRATION.md) | V1 to V2 cutover options, bucket conversion, verification, rollback |
| [Development](docs/development.md) | Build, test, source map, house rules |
| [Releasing](docs/releasing.md) | Tags, workflows, release notes, image retention |
| [Clean-slate supervisor](docs/clean-slate.md) | Full migration details and known gaps |
| [Security policy](SECURITY.md) | Reporting and scope |

## Security and license

Report vulnerabilities through GitHub's private reporting, as described in
[SECURITY.md](SECURITY.md). The S3 bucket is part of your security boundary:
anyone who can write to it can plant a file that looks like a backup.

Licensed under the [GNU Affero General Public License v3.0 or later](LICENSE).
Vaultwarden and Tailscale keep their own licenses.
