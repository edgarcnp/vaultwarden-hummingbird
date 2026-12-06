//! PID 1 supervisor: tailscaled (userspace) + tailscale up/serve +
//! loopback-only vaultwarden. Tailscale is the sole inbound path, so it
//! is required: a missing TAILSCALE_AUTHKEY or any boot-time Tailscale
//! failure refuses to start (exit 1), and a mid-run tailscaled death
//! tears the vault down. Optional dotenv layer (SUPERVISOR_ENV_FILE), S3
//! state sync (SUPERVISOR_S3_*), and DB backup/restore (SUPERVISOR_DB_
//! BACKUP*). The authkey is staged to a file (never argv) and removed
//! after `up`.
//!
//! Boot runs through the explicit phase machine (`boot`); the shutdown
//! model is documented at `runtime::process::watch`: children run in their
//! own process groups; a stop request
//! (SIGTERM/SIGINT/SIGHUP/SIGQUIT) is observed by the main thread, which
//! drives TERM -> KILL escalation. The `supervisor` binary accepts only
//! boot and `--healthcheck`; the capability/isolation probes live in the
//! separate `supervisor-probe` binary and are not reachable through the
//! entrypoint.

mod boot;
mod config;
mod entry;
mod probe;
mod runtime;
mod s3;
mod util;

pub use entry::run;
pub use probe::run_probe;
