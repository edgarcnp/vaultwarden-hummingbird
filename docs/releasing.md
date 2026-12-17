# Releasing

Releases are tag-driven. The workspace version in root `Cargo.toml` is the
release version; the publish workflow verifies that a pushed tag `vX.Y.Z`
matches it.

## Preparing a release

1. Update `[workspace.package] version` in `Cargo.toml` (for example
   `2.0.0`).
2. Refresh `Cargo.lock` so the four workspace package entries carry the same
   version (running `cargo check --workspace` updates them), then confirm
   `cargo test --workspace --locked` succeeds.
3. Commit `Cargo.toml` and `Cargo.lock` together, then tag the commit
   `vX.Y.Z` with the same version and push the tag.

## Workflows

- **Supervisor** (`.github/workflows/supervisor.yml`): for workspace changes,
  runs MSRV-pinned fmt, clippy (`-D warnings`), rustdoc (`-D warnings`), tests
  and build on the root workspace.
- **Image** (`.github/workflows/image.yml`): builds and smoke-tests the
  Containerfile on `amd64` and native `arm64` for build-context changes.
- **Publish** (`.github/workflows/publish.yml`): on `v*` tags builds both
  arches, smoke-tests each, pushes per-arch tags, publishes a multi-arch
  manifest under the version tag and `sha-<12>` alias, moves `:latest` for
  stable tags, attests provenance and SBOMs, and prunes old package versions.
- **Lint (extra)** and **Pins**: verify supply-chain pins, run
  actionlint/shellcheck/hadolint, `cargo audit --deny warnings`, and
  recompute Containerfile digests.

## Retention

The publish/release prune keeps the three newest releases' tags and
attestations; `scripts/prune-image-versions.sh` refuses to touch versions it
cannot attribute to an older release. Manual retention runs use the Prune
workflow (dry run by default); a manual Publish dispatch also defaults its
prune to a dry run unless `prune_dry_run=false` is chosen.

## Verify a release

```sh
podman pull ghcr.io/edgarcnp/vaultwarden-hummingbird:<version>
podman image inspect ghcr.io/edgarcnp/vaultwarden-hummingbird:<version> \
  --format '{{.User}} {{json .HealthCheck.Test}}'
scripts/smoke-image.sh ghcr.io/edgarcnp/vaultwarden-hummingbird:<version>
# or verify provenance/SBOM attestations per the publish workflow:
gh attestation verify oci://ghcr.io/edgarcnp/vaultwarden-hummingbird:<version> \
  -R edgarcnp/vaultwarden-hummingbird
```

## Rolling back

Pin the previous version tag or digest. Within the clean-slate series, image
rollback keeps the volumes and bucket compatible. Rolling back to a legacy
supervisor image requires its old volumes and bucket; the two designs do
not share config keys, layout paths, manifests, or sidecars.
