# Development

The runtime is a Rust workspace at the repository root:
`vh-domain` (pure policy/codecs), `vh-platform` (filesystem, Landlock,
process, SQLite, S3 adapters), `vh-app` (engines, gate, services, supervisor
orchestration), and `vh-supervisor` (the `/entrypoint` binary). The legacy
`supervisor/` tree was removed; this workspace is the only implementation.

## What you need

- Rust 1.100.1 (workspace MSRV 1.100 in root `Cargo.toml`), rustfmt, clippy.
- Podman for building/testing the container image.
- A Linux host with Landlock ABI 9 or newer for full live integration checks
  of child spawn. ABI 8 hosts can run the explicit
  `VH_LANDLOCK_ABI8_FALLBACK=true` path; the workspace tests exercise the
  seccomp probe on any host exposing ABI 8 or newer.

## Workspace checks

Run from the repository root:

```sh
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --locked
```

## Build the image

```sh
podman build --format docker \
  --build-arg GIT_SHA="$(git rev-parse HEAD)" \
  --build-arg IMAGE_VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)" \
  -t vaultwarden-hummingbird:local .
scripts/smoke-image.sh vaultwarden-hummingbird:local
```

`--format docker` is required because OCI format drops `HEALTHCHECK` on
podman 5.8.

## Repository layout

```text
Cargo.toml, Cargo.lock    workspace manifest/lockfile
crates/vh-domain/         pure config, paths, sync/backup plans, codecs
crates/vh-platform/       I/O adapters: fs, hash, process, Landlock, SQLite, S3
crates/vh-app/            config plan, services, sync/backup engines, gate, supervisor
crates/vh-supervisor/     entrypoint binary (boot and --healthcheck)
Containerfile             multi-stage image build
compose.yaml              local container runner
scripts/                  smoke, release notes, pin verification, lint, image pruning
docs/                     operator and developer documentation
```

## Testing the image

`scripts/smoke-image.sh` runs the real image without network: it checks the
single-uid image shape, absence of the removed shell/openssl/legacy probe,
fixed directory modes, unknown/legacy config refusals, strict env syntax, S3
partial-config refusal, healthcheck exit behavior, and the fail-closed
Tailscale boot path.

## Version pins

Upstream versions/digests live in `Containerfile` ARGs; `scripts/update-pins.sh`
recomputes them and `scripts/verify-pins.sh` fails on drift. Renovate tracks
the version ARGs and base digests. `scripts/lint-extra.sh` runs actionlint,
shellcheck, and hadolint with pinned downloads.

## Pull requests

Keep changes minimal and behavior-focused; add a regression test for every
behavior change; keep `cargo fmt`, `clippy -D warnings`, tests, and rustdoc
green; update docs that describe changed behavior. Keep each source file
under 500 lines where practical.
