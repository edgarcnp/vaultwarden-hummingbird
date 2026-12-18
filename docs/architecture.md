# Architecture

The image is one container per Vaultwarden instance. PID 1 is
`vh-supervisor` (`/entrypoint`), a synchronous Rust program in the root
workspace under `crates/`. It boots three long-lived roles: its own health
gate, Tailscale (userspace networking), and Vaultwarden on loopback.

## Processes and identities

| Process | Role | Writable paths (Landlock) |
| --- | --- | --- |
| `vh-supervisor` | PID 1, config, gate, restore/push/backup, child supervision | `/state`, `/data` |
| `tailscaled` | Tailnet node, userspace networking (`--tun=userspace-networking`) | `/state/node` |
| `tailscale` (short-lived) | `up`, `serve`, `serve status` | `/state/node`; `up` also reads its exact staged auth-key file |
| `vaultwarden` | Password vault | `/data` |

Everything in the container runs as uid/gid **65532** with **no
capabilities**. Same-uid file modes cannot isolate processes, so the
supervisor applies a Landlock filesystem allowlist and IPC scopes to every
child in `pre_exec`, and fails closed if Landlock ABI 9 or newer is
unavailable. These scopes stop children from signaling processes outside
their own domain or connecting to abstract UNIX sockets, while ABI 9 resolves
pathname UNIX sockets through the filesystem allowlist. With the explicit
`VH_LANDLOCK_ABI8_FALLBACK=true`, ABI 8 is accepted and Vaultwarden runs
under a seccomp filter that denies `socket(AF_UNIX, ...)`, non-stream
`AF_UNIX` socketpairs, and `io_uring_setup` (only Tokio's internal
`SOCK_STREAM` socketpair is allowed); the filter stays active on ABI 9+
hosts when the flag is set. Tailscaled/tailscale retain `AF_UNIX` for their
`/state/node` LocalAPI socket, so their pathname-socket isolation is weaker
than on ABI 9. ABI 7 and older still fail closed. Each child also gets:

- read-only access to `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/etc`, its
  own program binary, `/proc/self`, and the device nodes it needs (`/dev/null`,
  `/dev/zero`, `/dev/random`, `/dev/urandom`, `/dev/tty` where present);
- read-write access to its own volume subtree above;
- Vaultwarden additionally reads `/web-vault` if present.

Neither child can traverse `/state/control` or the supervisor/other child's
writable paths. The legacy multi-uid, capability, and TUN modes were removed;
there is no `single-uid` or `userspace` configuration knob.

## Volumes and modes

| Path | Mode | Contents |
| --- | --- | --- |
| `/data` | `0770` | Vaultwarden data: `db.sqlite3`, `config.json`, `rsa_key*.pem`, `attachments/**`, `sends/**` |
| `/state` | `0710` | Supervisor state root |
| `/state/node` | `0700` | Tailscale identity, socket, and `certs/**` |
| `/state/control` | `0700` | Supervisor-only env file, sidecars, staging |
| `/state/control/env` | operator file | Fixed strict env file (regular file, never a symlink) |
| `/state/control/sidecars` | `0700` | Identity-scoped sidecars |
| `/state/control/staging` | `0700` | Dump/restore staging files |

Both `/data` and `/state` are declared volumes. Restores stage data on the
destination filesystem before publishing, so `/data` and `/state` may live on
different filesystems.

## Network path

The gate binds `VH_GATE_PORT` (default 8080) and answers only `GET /alive`:
`200` when the loopback Vaultwarden probe succeeds, `503` when it fails, and
`403` for other methods or paths, with no response body. Vaultwarden binds
`127.0.0.1:<VH_VAULT_PORT>` (default gate port + 1). Tailscale is the only
ingress; `tailscale serve` publishes Vaultwarden
(`http://127.0.0.1:<VH_VAULT_PORT>`) over tailnet HTTPS by default.

## Boot sequence

1. Load config from `/state/control/env` plus the process environment
   (`VH_*` / `VAULTWARDEN_*` only), validate schema and runtime resources
   (identity source, CA bundle).
2. Prepare the fixed layout and sweep stale staging files.
3. Bind the gate listener and start the gate thread.
4. Run optional boot persistence: backup adopt on a non-empty DB; restore the
   newest usable dump into an empty DB.
5. Restore critical sync state from S3 when configured. A remote manifest
   with missing/failed critical files aborts boot; an absent manifest is a
   fresh node. Vaultwarden is never started over a failed critical restore.
6. Spawn `tailscaled`, wait for its socket (aborting if it exits), stage the
   auth key to a temporary file, run `tailscale up` under a deadline.
7. Push state after `tailscale up` succeeds. Configure and verify
   `tailscale serve` when enabled.
8. Spawn Vaultwarden under its Landlock allowlist.

The background reactor runs one bulk restore (retrying failed or incomplete
downloads), then periodic state pushes and database backups. Sync/push/backup
failures are logged with typed outcomes and do not terminate a healthy vault.

## Shutdown

Stop signals (SIGTERM/SIGINT/SIGHUP/SIGQUIT) are read through signalfd by the
supervisor. On stop, the supervisor cancels background work, sends SIGTERM to
children without waiting on a blocked network call, waits the term grace
period (10 s default), escalates to SIGKILL (5 s grace), then runs final
persistence (database dump if enabled, then state push) within a bounded
budget (120 s normal, 15 s after a repeated stop). Background tasks and final
persistence share a persistence gate: if the reactor does not stop within its
2 s stop window, final persistence waits for the in-flight task to release the
gate inside the persist budget and skips with a log entry only if the budget
expires. Vaultwarden's exit code is propagated; a tailscaled exit tears down
the vault with exit 1.

## Security model

- No shell, package manager, or legacy probe binary in the runtime image;
  root is not used at runtime and the container needs no capabilities.
- The env file fixes its path and requires a regular file; unknown keys,
  control characters, duplicate keys, quoting/expansion forms, reserved
  Vaultwarden keys, and legacy namespaces are refused.
- S3 uses HTTPS-only origins by default (plain HTTP only for loopback or
  `VH_S3_ALLOW_HTTP=true`), verifies TLS, never follows redirects, and never
  disables certificate verification. A custom CA bundle replaces the built-in
  roots.
- Restore traversal is descriptor-anchored and refuses symlinks anywhere in
  a destination path; published files are never overwritten.
- Secrets (S3 keys, Tailscale auth key, Vaultwarden passthrough values) are
  redacted from Debug output and never logged.
