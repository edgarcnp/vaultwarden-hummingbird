# Clean-slate supervisor remediation plan

Audit baseline: commit `2016e94` (single-uid + Landlock clean-slate rewrite).
Verdict at baseline: **not deployment-ready**. The Rust workspace builds and
passes its current tests, but deployment files still target the legacy
supervisor, and four P0 data-safety defects remain in restore/backup/shutdown.

This file is the execution plan for the fix. Each wave is committed as one or
more logical changes; every behavior change gets a failing test first.

## Verification gates

Run from the repository root after every change and before every commit:

```sh
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --locked
```

Deployment files are verified by inspection plus `bash -n` on scripts and YAML
parsing where available. A real container boot with tailscaled/Vaultwarden and
live S3 is not available in this environment and stays explicitly unverified.

## P0 — Deployment, security, and data safety (must land first)

### W1. Packaging, CI, scripts, and docs cutover

- **`compose.yaml`** still mounts `/state/.env`, sets `SUPERVISOR_ENV_FILE`,
  grants `SETUID/SETGID/KILL/DAC_READ_SEARCH`, and documents multi-uid
  `/state/tailscale`. Update to `/state/control/env`, no capabilities, single
  uid 65532, `/state` `0710`, `/state/control` and `/state/node` `0700`,
  `/data` `0770`, current env keys, and healthcheck/stop settings that match
  the supervisor contract.
- **`.env.example` and `README.md`** still document `SUPERVISOR_*`,
  `TAILSCALE_*`, quoting/expansion, and `/state/.env`. Rewrite for `VH_*`,
  `VAULTWARDEN_*`, `/state/control/env`, strict syntax, single-uid Landlock
  model, and fixed volumes.
- **`scripts/smoke-image.sh`** still probes legacy paths, errors, capabilities,
  and multi-uid layout. Rewrite to verify the clean-slate contract:
  `/entrypoint`, `/state/node`, `/state/control`, fixed modes, absence of
  legacy paths/tools/probe, new `VH_*` validation errors, no caps, and
  `--healthcheck`/argument exit codes. Keep it machine-readable and audit
  base image contents where feasible.
- **`.github/workflows/{supervisor,image,publish,lint-extra}.yml`** still build
  `supervisor/`, watch `supervisor/**`, and read `supervisor/Cargo.toml`.
  Point them at the root workspace: triggers on `crates/**`, `Cargo.toml`,
  `Cargo.lock`, `Containerfile`, scripts, workflows; version from root
  `Cargo.toml`; run fmt/clippy/doc/test/build; smoke the root image. Keep pin
  and prune workflows valid.
- **`docs/{architecture,configuration,backup,state-sync,operations,development,releasing}.md`**
  describe the legacy implementation. Rewrite them against the clean-slate
  binary, keys, layout, formats, and test/CI commands. Remove the stale
  `docs/clean-slate.md` note claiming packaging has not switched over.
- Add `.dockerignore` (or align `.containerignore`) so build contexts are
  bounded and deterministic.

### W2. Restore/backup/shutdown correctness

- **Cross-mount restore (`sync_engine.rs:303-336`)**: staging under
  `/state/control/staging` then `hard_link` into `/data` returns `EXDEV` when
  `/data` and `/state` are separate mounts. Stage/publish in the destination
  filesystem, verify before publication, and preserve fill-only/no-overwrite.
  Add tests that reproduce cross-mount-like destinations and symlinked
  parents.
- **Symlink-parent restore escape (`sync_engine.rs:280,298`,
  `fs.rs:102-106`)**: `ensure_dir`/`create_dir_all`/`hard_link` follow
  intermediate symlinks, letting a compromised Vaultwarden create files in
  `/state/control` or `/state/node`. Add descriptor-anchored traversal
  (`openat2` with `RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH`, or `openat` +
  `O_NOFOLLOW|O_DIRECTORY` + `mkdirat` + `linkat`/no-replace rename),
  reject symlinks anywhere in the destination hierarchy, and create parents
  without clobbering existing modes.
- **Fail-closed critical restore (`supervise.rs:293-315`)**: `Failed` and
  `Restored{incomplete>0}` are only logged; `SyncEngine::new` errors are
  ignored. Distinguish "remote manifest absent" (first boot allowed) from
  read/parse/download failure or incomplete critical restore (fatal before
  Vaultwarden), and log/fail engine construction errors. Test both fresh boot
  and existing-manifest failure.
- **Configurable signup default risk (`services.rs:36`)**: revisit the
  image default `SIGNUPS_ALLOWED=true` with tests/docs so a failed restore
  cannot silently boot an open-signup empty vault; at minimum make the
  fail-closed boot path explicit and tested.
- **Backup lineage crash recovery (`backup_engine.rs:249-265,327-334`,
  `backup/plan.rs:76-83`)**: remote manifest advances before local lineage /
  last-hash sidecars and keeps refusing forever after a crash or sidecar
  failure. Make local lineage recoverable when local state proves ownership
  (or persist lineage before exposing the manifest), log a clear remedy on
  refusal, and test post-manifest sidecar failure/restart.
- **Missing-object repair (`sync.rs:325-326`)**: upload when local hash is
  absent from `remote_objects` regardless of `changed`; populate/reconcile
  `repair` sidecars; test deleted remote object recovery.
- **Shutdown/network bounds (`supervise.rs:431`, `maintenance.rs:58-65`,
  `s3/mod.rs:73-81`)**: signal children independently of reactor drain,
  bound reactor join, set ureq `timeout_send_request`,
  `timeout_recv_response`, and global/per-call timeouts derived from
  `ctx.remaining()`, give final backup and push separate remaining budgets,
  report failures, and bound `run_bounded`/kill wait.

### W3. Security and robustness

- **Landlock (`landlock.rs:28-30,50-73`, `services.rs:73-81`)**: add
  `LANDLOCK_ACCESS_FS_IOCTL_DEV` (bit 15) when ABI >= 5, replace broad rw
  `/dev` directory with exact required device allowlist, add tests.
- **SQLite restore (`sqlite.rs:151-153,183-192,246-260`)**: reject zero-byte
  staged DB; classify open corruption as `Invalid`; fail closed on sibling
  removal errors; remove WAL/shm before publication; consider
  progress/interrupt handling for cancellation.
- **Scan TOCTOU (`scan.rs:110-179`)**: descriptor-anchored no-follow
  traversal and hashing through opened fd; verify inode/device stability;
  test symlink swap resistance.
- **Restore sidecars (`sync_engine.rs:289-335`, `sync_sidecars.rs:44-46`)**:
  flush markers with an uncancelled context on every early/abort return; log
  save failures. Reconcile/prune stale `incomplete` markers against live
  local/manifest paths.
- **Restore modes (`backup_engine.rs:298-300`, `sync_engine.rs:298-302`)**:
  preserve existing directory modes and `/data` `0770`; test.
- **`is_deletable_relative` (`paths.rs:280-285`)**: require at least one
  path component; validate `is_allowed` in tombstone decode; tests.
- **Settings/ConfigPlan Debug (`config/model.rs:237-246`)**: redact raw
  `vault_env` values; add a Debug redaction test.
- **Config plan (`config_plan.rs:121-149`)**: memory state + S3 requires an
  authkey; update tests.
- **Child baseline env (`services.rs:201-223`)**: merge baseline proxy/SSL/TZ
  variables into Vaultwarden env instead of replacing them; test.
- **S3 (`s3/mod.rs`, `s3/xml.rs`, `memory_store.rs`)**: `.max_redirects(0)`
  and HTTPS-only enforcement; bounded transient retry policy aligned with
  `ports.rs`; reject truncated listing without non-empty token; cap total
  pages/objects/bytes and reject repeated tokens; single-open/hash/stream for
  `put_file`; validate keys consistently; align `last_modified` if needed;
  tests.
- **Process/gate lifecycle**: kill and reap children on watcher-thread spawn
  failure (`supervise.rs:382-403`, `process.rs:54-72`); avoid PID-reuse
  signaling race; make `run_bounded` kill on `WaitOutcome::Failed` and bound
  kill wait (`supervise_support.rs:118-134`); liveness probe panic drop guard
  (`gate/liveness.rs:43-59`); `wait_socket` abort on early tailscaled exit
  (`supervise.rs:177-189`); prevent backup ID collisions across same-second
  restarts (`backup_engine.rs:123-131`); verify newest remote content or
  document skip invariant; sweep stale staging files at boot; tests.
- **Maintenance/domain**: do not swallow `Reactor::spawn` failure; replace
  Debug-string outcome dispatch with typed enums; `Ctx::timeout` checked
  addition (`ctx.rs:62-72`); `reactor` graceful bounds; tests.

### W4. Modularity, idiomatic Rust, tests, and cleanup

- Deduplicate scan allowlist vs `paths.rs` (remove unused `_layout`),
  endpoint parsing vs `s3/request.rs`, and SHA-256 hex formatting.
- Enforce a strict codec newline policy; validate strict missing-sidecar JSON
  and allowlist membership; validate `PushInput`.
- Document the single-writer bucket assumption and the remaining operational
  limits (sequential delete, bulk restore retry limits).
- Use `ureq` timeout/redirect configuration fully; trim unused `nix` features
  (`user`, `dir`, `poll` if unused); remove unused `fs::parent_dir`.
- Fix the three baseline clippy lints (`resolve.rs:197`, `paths.rs:268`,
  `sync.rs:336`) and keep `-D warnings` clean.
- Add focused regression tests for every fix in this plan; keep all files
  under 500 lines and never exceed 1000.

## Residual risks and explicitly unverified items

- No live S3/bucket test, no real container boot with tailscaled and
  Vaultwarden, and no real cross-mount container test in this environment.
- Landlock allowlists for the real tailscaled/Vaultwarden binaries are
  unverified beyond unit tests.
- Multi-writer buckets remain unsupported and must be documented. Follow-up
  hardening adds ETag/If-Match conditional manifest, tombstone, and backup
  manifest writes that fail closed on concurrent changes.
- S3 uploads above 8 MiB use multipart uploads with per-part retries and abort
  cleanup; conditional writes require an endpoint that returns ETags and
  supports conditional PUT.

## Completion record

- `4d27d8b` — Harden restore, backup, sync, and supervisor lifecycle:
  W2/W3/W4 code, platform/domain/app tests, signed sidecar/codec checks,
  SQLite/S3/process/Landlock/SQLite-hook fixes, and size splits keeping all
  source files under 500 lines.
- `bebf820` — Cut deployment, CI, and docs over to the clean-slate
  supervisor: compose, env example, README, smoke script, workflows,
  .dockerignore/.containerignore, and all operator/developer docs.
- Verification run on the final tree before this record: `cargo fmt --all
  -- --check`, `cargo test --workspace --locked`, `cargo clippy --workspace
  --all-targets --locked -- -D warnings`, and `RUSTDOCFLAGS="-D warnings"
  cargo doc --workspace --no-deps --document-private-items --locked` all
  passed; `git diff --check` and `bash -n` on the scripts passed.
- Remaining unverified in this environment: live container build/smoke with
  real tailscaled/Vaultwarden, live S3/bucket behavior, real cross-mount
  container restart, and Landlock allowlists against the actual release
  binaries. Workflow YAML was inspected but no YAML parser was installed in
  the environment to parse it here; the image workflow executes the real
  container smoke suite in CI. Single-writer bucket assumption and remaining
  operational limits are documented in `docs/clean-slate.md` and
  `docs/state-sync.md`.
