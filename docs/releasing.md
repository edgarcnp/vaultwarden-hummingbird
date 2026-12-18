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
3. Optionally add `docs/releases/vX.Y.Z.md` with curated highlights,
   breaking changes, migration steps, or security notes. The release workflow
   inserts it under `## Highlights` when present.
4. Commit `Cargo.toml`, `Cargo.lock`, and the optional highlights file
   together, then tag the commit `vX.Y.Z` with the same version and push the
   tag.

## Release notes

The Publish workflow creates a GitHub Release for every `v*` tag after the
image build, manifest push, provenance attestation, and SBOM attestations
succeed. `scripts/generate-release-notes.sh` builds the body:

- `## Highlights` comes from `docs/releases/<tag>.md` when that file is
  present and non-empty.
- `## What Changed` lists the commits from the previous reachable release
  tag to this tag (or all commits reachable from the tag when it is the first
  release).
- A `Full Changelog` compare link is appended when `GITHUB_REPOSITORY` is
  set (as it is in GitHub Actions).

Tags containing `-` (for example `v2.0.0-rc.1`) are created as prereleases.
To preview notes locally before tagging, create the tag locally and run:

```sh
scripts/generate-release-notes.sh vX.Y.Z /tmp/release-notes.md
```

The script needs full history and tags (in Actions, checkout uses
`fetch-depth: 0`). Existing tags are not backfilled automatically.

## Workflows

- **Supervisor** (`.github/workflows/supervisor.yml`): for workspace changes,
  runs MSRV-pinned fmt, clippy (`-D warnings`), rustdoc (`-D warnings`), tests
  and build on the root workspace.
- **Image** (`.github/workflows/image.yml`): builds and smoke-tests the
  Containerfile on `amd64` and native `arm64` for build-context changes.
- **Publish** (`.github/workflows/publish.yml`): on `v*` tags builds both
  arches, smoke-tests each, pushes per-arch tags, publishes a multi-arch
  manifest under the version tag and `sha-<12>` alias, moves `:latest` for
  stable tags, attests provenance and SBOMs, creates the GitHub Release with
  generated notes after those jobs succeed, and prunes old package versions.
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
# confirm the release page and its generated notes:
gh release view "v<version>" -R edgarcnp/vaultwarden-hummingbird
```

The release page should show the expected `## Highlights` (if a highlights
file was committed) and `## What Changed` sections.

## Rolling back

Pin the previous version tag or digest. Within the clean-slate series, image
rollback keeps the volumes and bucket compatible. Rolling back to a legacy
supervisor image requires its old volumes and bucket; the two designs do
not share config keys, layout paths, manifests, or sidecars.
