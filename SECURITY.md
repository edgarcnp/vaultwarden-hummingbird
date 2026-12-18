# Security policy

## Supported versions

Security fixes land on the latest release and on `main`. Older image tags are
not maintained; upgrade to the newest release.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting:

<https://github.com/edgarcnp/vaultwarden-hummingbird/security/advisories/new>

Do not open a public issue for a vulnerability. If the Security tab does not
offer private reporting, open a minimal issue asking for a private contact and
leave out exploit details.

Include:

- the image tag or commit;
- architecture, platform, and Podman or Docker version;
- reproduction steps and relevant logs, with secrets and bucket names removed;
- the impact you observed and any suggested fix.

Reports are reviewed on a best-effort basis; this is a volunteer project, so
there is no response-time guarantee. Please allow time for a fix before public
disclosure.

## Scope

In scope: the supervisor (`crates/vh-supervisor/` and workspace crates), the
image and its build, the compose/run layout, and the documented defaults.

Out of scope: vulnerabilities in Vaultwarden, Tailscale, the base images, or
your S3 provider; report those upstream. A misconfigured bucket, a leaked auth
key, or a host that already gives an attacker root is not a container escape.

## Trust boundaries

- Tailscale is the only ingress. The vault binds loopback; the public port
  answers only `/alive`.
- The supervisor is PID 1, runs as uid 65532 with no capabilities and
  `no_new_privs`, and isolates each child with a per-child Landlock
  filesystem allowlist and signal/abstract-UNIX-socket scopes (ABI 9+).
  `VH_LANDLOCK_ABI8_FALLBACK=true` explicitly permits ABI 8 and applies a
  Vaultwarden seccomp filter that blocks `socket(AF_UNIX, ...)`,
  non-stream `AF_UNIX` socketpairs, and `io_uring_setup` (only Tokio's
  internal stream socketpair remains); the filter stays active on ABI 9+
  hosts when the flag is set. Tailscaled and the short-lived `tailscale` CLI
  still retain `AF_UNIX` for the `/state/node` LocalAPI socket, so ABI 8
  mode has weaker pathname-socket isolation for them than ABI 9. ABI 7 and
  older always fail closed.
- The S3 bucket holds the node identity, signing keys, and vault files. Treat
  write access to it as equivalent to access to the vault.
- An env file with other-user permission bits (for example a host-owned
  `0644` file) is logged as a warning, not refused. Prefer `0600` owned by
  `65532`, or `0640` with group `65532`.

Architecture and failure rules: [docs/architecture.md](docs/architecture.md).
