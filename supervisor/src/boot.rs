//! The boot sequence as an explicit phase machine. Every phase's policy
//! for a stop request and for failure lives in this one table, auditable
//! at a glance.
//!
//! | Phase        | Stop request                       | Failure                     |
//! |--------------|------------------------------------|-----------------------------|
//! | AdoptLineage | non-fatal (skips)                  | logged only                 |
//! | RestoreDb    | exit 0 (clean boot abort)          | exit 1: never start the     |
//! |              |                                    | vault on partial state      |
//! | RestoreState | non-fatal (skips)                  | logged; continue, but the   |
//! |              |                                    | incomplete marker blocks    |
//! |              |                                    | replacing critical entries  |
//! | Tailscaled   | exit 0 (observed before spawn)     | exit 1: no Tailscale, no    |
//! |              |                                    | reachable vault             |
//! | DaemonWait   | exit 0 (clean boot abort)          | exit 1                      |
//! | TailscaleUp  | exit 0 (observed first)            | exit 1                      |
//! | Serve        | exit 0 (observed first)            | exit 1                      |
//! | Vault        | the watch loop owns the container  | exits with the vault's code |
//! |              | from here (see `process::watch`)   |                             |
//!
//! Any boot-phase exit tears down what exists (`tsd` once spawned) via
//! the ordered shutdown, WITHOUT a final state push: nothing durable has
//! changed before the vault runs (the post-`up` push already persisted
//! identity, and vault-phase exits — inside `start_vw` — push with
//! `cfg.sync` as before).

use crate::config::{AUTH_TIMEOUT, Config, DAEMON_WAIT, EarlyConfig, SERVE_TIMEOUT};
use crate::runtime::{
    Handle, RestoreOutcome, adopt_lineage, install_signal_handlers, join_tailscale_group,
    migrate_layout, restore_if_empty, restore_state, shutdown, spawn_tailscaled, start_vw,
    stopping, sync_state, tailscale_serve, tailscale_up, take_stop,
};
use crate::util::{log, net};

/// What one boot phase decided: continue, or tear down and exit.
enum Outcome {
    /// Run the next phase.
    Next,
    /// Tear down what exists and exit with this code.
    Exit(i32),
}

/// Boot phases, in execution order. `Vault` is not here: it is the
/// loop's tail and never returns.
#[derive(Clone, Copy)]
enum Phase {
    /// Adopt the bucket's newest generation when the DB is non-empty
    /// and `SUPERVISOR_DB_BACKUP_ADOPT` explicitly asks for it.
    AdoptLineage,
    /// Restore the DB when it is empty.
    RestoreDb,
    /// Fill missing local state files from the bucket.
    RestoreState,
    /// Spawn tailscaled.
    Tailscaled,
    /// Wait for the tailscaled LocalAPI socket.
    DaemonWait,
    /// Authenticate the node, then push state.
    TailscaleUp,
    /// Advertise the vault through `tailscale serve`.
    Serve,
}

/// Boot phases in execution order. Adoption precedes restore: a restore records
/// the generation it imported, adoption stamps the bucket's newest, and each
/// acts only on a non-empty/empty DB, so at most one does anything per boot.
const PHASES: [Phase; 7] = [
    Phase::AdoptLineage,
    Phase::RestoreDb,
    Phase::RestoreState,
    Phase::Tailscaled,
    Phase::DaemonWait,
    Phase::TailscaleUp,
    Phase::Serve,
];

/// The boot context: resolved configuration plus the tailscaled handle
/// once the daemon phase has produced it.
struct Boot {
    /// Resolved configuration.
    cfg: Config,
    /// The tailscaled handle, set by the `Tailscaled` phase.
    tsd: Option<Handle>,
}

impl Boot {
    /// Tear down what exists and exit. No final state push: nothing
    /// durable has changed during boot (see the module table).
    fn exit(&self, code: i32) -> ! {
        shutdown(self.tsd.clone(), None, code, None)
    }

    /// Apply `phase`'s stop/failure policy from the module table.
    fn run(&mut self, phase: Phase) -> Outcome {
        match phase {
            Phase::RestoreDb => {
                // Only an empty DB is touched, and vaultwarden must not
                // start on top of a half-done import — a failed restore
                // refuses to boot so the orchestrator retries with the DB
                // still empty. A stop that interrupted the attempt is a
                // clean boot abort, like every other phase.
                if let Some(backup) = &self.cfg.backup {
                    match restore_if_empty(backup, stopping) {
                        RestoreOutcome::Ready => {}
                        RestoreOutcome::Failed => return Outcome::Exit(1),
                        RestoreOutcome::Aborted => return Outcome::Exit(0),
                    }
                }
                Outcome::Next
            }
            Phase::AdoptLineage => {
                // ADOPT=true declares the bucket authoritative, which lets
                // an upgraded (non-empty, unproven) DB continue pushing
                // instead of being refused at the first tick. RESTORE does
                // not imply this: that flag only fills an empty DB.
                if let Some(backup) = &self.cfg.backup {
                    adopt_lineage(backup, stopping);
                }
                Outcome::Next
            }
            Phase::RestoreState => {
                // Only identity, keys, config, and certs: a large attachment
                // tree must not delay tailscaled or the gate. The result is
                // still important: a failed critical pull records the paths,
                // and the push side refuses to replace their bucket copies.
                if let Some(sync) = &self.cfg.sync
                    && !restore_state(sync, stopping)
                {
                    log::err(
                        "state restore: the critical subset is incomplete; the vault may \
                         start, but pushes will not replace the affected bucket entries \
                         until a later boot restores them",
                    );
                }
                Outcome::Next
            }
            Phase::Tailscaled => {
                // A stop that landed during an earlier phase is a clean
                // boot abort: never spawn children for a container that is
                // already going down.
                if take_stop() {
                    return Outcome::Exit(0);
                }
                match spawn_tailscaled(
                    &self.cfg.state,
                    &self.cfg.socket,
                    self.cfg.userspace,
                    self.cfg.single_uid,
                ) {
                    Some(tsd) => {
                        self.tsd = Some(tsd);
                        log::info(if self.cfg.userspace {
                            "tailscaled started (userspace networking)"
                        } else {
                            "tailscaled started (TUN mode)"
                        });
                        Outcome::Next
                    }
                    None => {
                        log::err(
                            "tailscaled failed to start; refusing to run the vault without Tailscale",
                        );
                        Outcome::Exit(1)
                    }
                }
            }
            Phase::DaemonWait => {
                if net::wait_daemon(&self.cfg.socket, DAEMON_WAIT, stopping) {
                    Outcome::Next
                } else if take_stop() {
                    Outcome::Exit(0)
                } else {
                    log::err(
                        "tailscaled socket never appeared; refusing to run the vault without Tailscale",
                    );
                    Outcome::Exit(1)
                }
            }
            Phase::TailscaleUp => {
                log::info("authenticating tailscale node...");
                if !tailscale_up(
                    self.cfg.authkey.as_deref(),
                    &self.cfg.hostname,
                    &self.cfg.socket,
                    AUTH_TIMEOUT,
                    self.cfg.single_uid,
                    stopping,
                ) {
                    if take_stop() {
                        return Outcome::Exit(0);
                    }
                    log::err(
                        "tailscale up failed or timed out - check TAILSCALE_AUTHKEY; \
                         refusing to run the vault without Tailscale",
                    );
                    return Outcome::Exit(1);
                }
                log::info("tailscale up: connected");
                if let Some(sync) = &self.cfg.sync {
                    sync_state(sync, stopping);
                }
                Outcome::Next
            }
            Phase::Serve => {
                if !self.cfg.serve {
                    return Outcome::Next;
                }
                let Some(vault_port) = self.cfg.vault_port else {
                    log::err("no room for the internal vault port; refusing to start");
                    return Outcome::Exit(1);
                };
                // Tailscale is the sole inbound path: serve failure means
                // a vault nobody can reach (typically MagicDNS/HTTPS
                // certs disabled). Same fail-closed contract as `up` — but
                // a stop observed during the bounded serve run is a clean
                // boot abort, not a failure (mirrors DaemonWait/Up).
                if !tailscale_serve(
                    vault_port,
                    self.cfg.service.as_deref(),
                    &self.cfg.socket,
                    SERVE_TIMEOUT,
                    self.cfg.single_uid,
                    &stopping,
                ) {
                    if take_stop() {
                        return Outcome::Exit(0);
                    }
                    return Outcome::Exit(1);
                }
                let msg = match &self.cfg.service {
                    Some(svc) => {
                        format!(
                            "tailscale serve: advertised {} (needs console definition + approval)",
                            log::sanitize(svc)
                        )
                    }
                    None => {
                        "tailscale serve: configured -> https://<hostname>.<tailnet>.ts.net".into()
                    }
                };
                log::info(&msg);
                Outcome::Next
            }
        }
    }
}

/// Single-uid mode runs every child as PID 1, so a root PID 1 would make the
/// vault root too. The image runs as 65532; this guard catches a `--user 0`
/// override.
fn single_uid_is_allowed(single_uid: bool, euid: u32) -> bool {
    !single_uid || euid != 0
}

/// Boot: arm signals, load config (Tailscale required — fail closed),
/// then run the phase table and hand the container to the vault watch
/// loop for the lifetime of the process.
pub fn run() -> ! {
    if !install_signal_handlers() {
        log::err("cannot register stop signals; refusing to run without graceful shutdown");
        std::process::exit(1);
    }
    // Join the tailscale group before the layout migration (it sets the
    // group on /state/tailscale) and before config resolution. Without the
    // group the supervisor cannot restore the identity or reach the
    // LocalAPI socket; a failure is a failed boot. Single-uid mode has no
    // CAP_SETGID, so it runs every child as PID 1 instead and skips the
    // join; the vault can then read /state, which boot logs loudly.
    let early = EarlyConfig::from_env();
    if !single_uid_is_allowed(early.single_uid, nix::unistd::geteuid().as_raw()) {
        log::err(
            "single-uid mode must not run as root: every child inherits PID 1's \
             identity; start the image as uid 65532 or drop SUPERVISOR_SINGLE_UID; \
             refusing to start",
        );
        std::process::exit(1);
    }
    if !early.single_uid
        && let Err(e) = join_tailscale_group()
    {
        log::err(&format!(
            "cannot join the tailscale group ({e}); refusing to run without \
             identity/socket access"
        ));
        std::process::exit(1);
    }
    if early.single_uid {
        log::err(
            "single-uid mode: children run as the supervisor uid; the vault can read \
             /state, the dotenv file, and the LocalAPI socket — use only when the \
             platform is the security boundary",
        );
    }
    // Before config resolution: the identity gate reads the state file,
    // and the vault must never start while old-layout secrets still sit on
    // its volume.
    if !migrate_layout(early.single_uid) {
        std::process::exit(1);
    }
    let Some(cfg) = Config::from_env_with(early) else {
        std::process::exit(1);
    };

    let mut boot = Boot { cfg, tsd: None };
    for phase in PHASES {
        match boot.run(phase) {
            Outcome::Next => {}
            Outcome::Exit(code) => boot.exit(code),
        }
    }

    // The Tailscale phase always ran: the daemon phase produced the
    // handle, and every failure path after it exits through Boot::exit.
    let tsd = boot.tsd.expect("tailscaled phase ran");
    start_vw(&boot.cfg, tsd)
}

#[cfg(test)]
mod tests {
    use super::single_uid_is_allowed;

    /// Single-uid mode runs every child as PID 1; if PID 1 is root, that
    /// would make the vault root too. The image runs as 65532; this guard
    /// catches a `--user 0` override.
    #[test]
    fn single_uid_refuses_a_root_supervisor() {
        assert!(single_uid_is_allowed(false, 0));
        assert!(!single_uid_is_allowed(true, 0));
        assert!(single_uid_is_allowed(true, 65532));
    }
}
