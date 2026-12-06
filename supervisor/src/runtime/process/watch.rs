//! The vault watch loop and container teardown: the ordered shutdown that
//! brings every child down before exiting, and the maintenance reactor that
//! drives periodic state sync and DB backup. Reaping itself lives in the
//! reaper hub ([`super::reaper`]); this loop only reads the long-running
//! children's delivered statuses. tailscaled is the sole inbound path, so
//! its unexpected exit tears down the vault and exits 1.

use std::process::exit;
use std::time::Duration;

use nix::sys::signal::Signal;

use crate::config::{Config, PERSIST_BUDGET, PERSIST_FORCED_BUDGET};
use crate::runtime::{
    Gone, Handle, POLL, Reactor, TERM_GRACE, Task, exit_code, gate_bind, gate_describe, gate_serve,
    reap_until_gone, run_vaultwarden, signal_child, take_stop,
};
use crate::util::log;

/// Bind the exposed-port gate (the only public listener), start the
/// loopback-only vault, then watch both children and the maintenance reactor
/// until an exit or stop, and always exit through [`shutdown`].
pub fn start_vw(cfg: &Config, tsd: Handle) -> ! {
    // fail closed on a missing internal port: co-binding would expose the vault
    let Some(vault_port) = cfg.vault_port else {
        log::err("no room for the internal vault port above the exposed port; refusing to start");
        shutdown(Some(tsd), None, 1, None)
    };
    let gate = match gate_bind(cfg.port) {
        Ok(g) => g,
        Err(e) => {
            log::err(&format!(
                "gatekeeper bind failed on 0.0.0.0:{}: {e}",
                cfg.port
            ));
            shutdown(Some(tsd), None, 1, None)
        }
    };
    gate_describe(cfg.port, vault_port);
    let vault_addr = std::net::SocketAddr::from(([127, 0, 0, 1], vault_port));
    // The gate thread is the only public listener. A thread that cannot
    // start is a failed boot, not a vault nobody can health-check.
    let gate_thread = std::thread::Builder::new()
        .name("gate".into())
        .spawn(move || gate_serve(gate, Some(vault_addr)));
    if let Err(e) = gate_thread {
        log::err(&format!(
            "gatekeeper thread failed to start ({e}); refusing to run without the gate"
        ));
        shutdown(Some(tsd), None, 1, None);
    }

    log::info("starting vaultwarden");
    let Some(vw) = run_vaultwarden(vault_port, &cfg.vw_env, cfg.single_uid) else {
        shutdown(Some(tsd), None, 1, None)
    };
    // One reactor thread owns every periodic task and the final flush:
    // exactly one writer per durability resource after boot (why: see
    // `runtime::maintenance`). Periodic maintenance runs off the watch
    // loop so a bounded sync push or backup never delays reaping or stop
    // observation by up to its timeout (60s).
    let mut tasks = Vec::new();
    if let Some(backup) = cfg.backup.clone().filter(|b| b.periodic) {
        tasks.push(Task::backup(backup));
    }
    if let Some(sync) = cfg.sync.clone() {
        // Restore user content once, shortly after start and ahead of the
        // first push: attachments and Sends are not boot-critical, but a
        // not-yet-restored file must not look like a deletion to the push.
        tasks.push(Task::restore(sync.clone()));
        // First push on a short delay, not a full interval: vaultwarden
        // only creates /data/rsa_key.pem once it has started, and the boot
        // push ran before it existed. This is the push that preserves the
        // vault's signing key across a redeploy. A zero interval disables
        // the cadence but still flushes at shutdown.
        tasks.push(Task::sync(sync));
    }
    let status_path =
        std::path::Path::new(crate::config::SUPERVISOR_STATE).join(".maintenance-status");
    let reactor = match Reactor::start_with_status(tasks, Some(status_path)) {
        Ok(reactor) => reactor,
        Err(e) => {
            // Maintenance silently ceasing to exist is worse than refusing
            // to run: a thread that cannot start fails the boot.
            log::err(&format!(
                "maintenance thread failed to start ({e}); refusing to run without it"
            ));
            shutdown(Some(tsd), Some(vw), 1, None)
        }
    };

    let code = 'watch: loop {
        // Exits are delivered by the reaper hub into each child's slot;
        // the loop only reads. vw's exit is its own verdict; tsd's death
        // tears everything down.
        if let Some(raw) = vw.status() {
            break 'watch exit_code(raw);
        }
        if tsd.status().is_some() {
            // Tailscale is the only way in: no daemon, no reachable
            // vault. Tear everything down; the orchestrator restarts.
            log::err(
                "tailscaled exited unexpectedly; shutting down (restart to restore Tailscale)",
            );
            signal_child(&vw, Signal::SIGTERM);
            break 'watch 1;
        }
        if take_stop() {
            log::info("stop requested; terminating children");
            // Tell the reactor before teardown, not after: an in-flight
            // tick must observe the monotonic stop while children are
            // reaped, and the drain below then flushes on the same thread.
            if let Some(reactor) = &reactor {
                reactor.stop();
            }
            signal_child(&tsd, Signal::SIGTERM);
            signal_child(&vw, Signal::SIGTERM);
            break 'watch match reap_until_gone(&vw, TERM_GRACE) {
                Gone::Reaped(raw) => exit_code(raw),
                _ => 1,
            };
        }
        std::thread::sleep(POLL);
    };

    // No new periodic work from here on: an in-flight tick aborts on the
    // monotonic token while teardown runs, and the drain below then runs
    // the final flushes on the same thread.
    if let Some(reactor) = &reactor {
        reactor.stop();
    }
    shutdown(Some(tsd), Some(vw), code, reactor)
}

/// Send SIGTERM to every supplied child group. Repeated TERMs and
/// already-dead children are harmless. Split out so the watch tests can
/// prove both children are asked to stop without exiting the test process.
fn terminate_all(tsd: Option<&Handle>, vw: Option<&Handle>) {
    if let Some(t) = tsd {
        signal_child(t, Signal::SIGTERM);
    }
    if let Some(v) = vw {
        signal_child(v, Signal::SIGTERM);
    }
}

/// Tear down every child (TERM each group, KILL after `TERM_GRACE`), wait for
/// one clean reaper pass, run the reactor's final DB dump and state push, then
/// exit `code`. Already-dead children and repeated TERMs are harmless.
pub fn shutdown(tsd: Option<Handle>, vw: Option<Handle>, code: i32, reactor: Option<Reactor>) -> ! {
    log::info("shutting down");
    // Always TERM both, including the paths that pass a live vault without
    // a prior signal (a reactor-start failure). Waiting without TERM would
    // burn the whole grace and then SIGKILL a vault that would have
    // stopped cleanly.
    terminate_all(tsd.as_ref(), vw.as_ref());
    if let Some(t) = &tsd
        && matches!(reap_until_gone(t, TERM_GRACE), Gone::Stuck)
    {
        log::err(&format!("tailscaled (pid {}) did not exit cleanly", t.pid));
    }
    if let Some(v) = &vw
        && matches!(reap_until_gone(v, TERM_GRACE), Gone::Stuck)
    {
        log::err(&format!("vaultwarden (pid {}) did not exit cleanly", v.pid));
    }
    // One clean reaper pass before the final persists: strays reaped,
    // nothing pending. The hub is the only reaper, so teardown waits on it
    // rather than reaping anything itself.
    if !super::reaper::quiesce(Duration::from_secs(2)) {
        log::err("reaper did not quiesce; continuing shutdown");
    }
    // Final persists AFTER children are gone. The DB goes first — it
    // carries session and device state and is the smaller push, so it
    // should win any remaining drain budget over a potentially large
    // attachments upload; the reactor enforces the order.
    if let Some(reactor) = reactor {
        reactor.drain(PERSIST_BUDGET, PERSIST_FORCED_BUDGET);
    }
    exit(code)
}

#[cfg(test)]
mod tests {
    //! Teardown must TERM every child, not only the ones the watch loop
    //! already signaled.

    use std::process::Command;
    use std::time::Duration;

    use crate::runtime::spawn;

    use super::*;

    /// A live vault passed straight to teardown (the reactor-start-failure
    /// path) must get SIGTERM. The shell exits 0 only if it observes TERM;
    /// without the signal the reaper escalates to SIGKILL (137).
    #[test]
    fn teardown_terms_a_vault_that_was_never_signaled() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "trap 'exit 0' TERM; while :; do sleep 0.05; done"]);
        let vw = spawn(&mut cmd).expect("spawn a TERM-handling vault stand-in");
        // Let the shell install its trap before the signal arrives.
        std::thread::sleep(Duration::from_millis(150));

        terminate_all(None, Some(&vw));
        match reap_until_gone(&vw, Duration::from_secs(2)) {
            Gone::Reaped(raw) => assert_eq!(
                exit_code(raw),
                0,
                "the vault must stop on TERM, not on the KILL escalation"
            ),
            Gone::Stuck => panic!("the stand-in did not exit"),
        }
    }
}
