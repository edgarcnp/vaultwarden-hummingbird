//! Supervisor lifecycle: boot phases, child supervision, shutdown, final persist.
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use vh_domain::config::Settings;
use vh_domain::ctx::{Cancel, Ctx};
use vh_domain::ports::ObjectStore;
use vh_domain::process::{ChildProcess, ProcessHost, Signal, WaitOutcome};
use vh_domain::time::Clock;
use vh_platform::sqlite;

use crate::backup_engine::{BackupEngine, RestoreOutcome};

use crate::gate;
use crate::maintenance::{
    PersistenceGate, Reactor, final_persist, log_restore_outcome, log_sync_outcome,
};
pub use crate::services::Programs;
use crate::services::{self};
pub use crate::supervise_support::Timeouts;
use crate::supervise_support::{
    StagedKey, log, prepare_layout, run_bounded, stage_authkey, start_watcher_or_kill, status_code,
    wait_socket,
};
use crate::sync_engine::{RestoreScope, SyncEngine, SyncOutcome};

pub struct SupervisorDeps {
    pub host: Arc<dyn ProcessHost>,
    pub store: Option<Arc<dyn ObjectStore>>,
    pub clock: Arc<dyn Clock>,
    pub programs: Programs,
    pub timeouts: Timeouts,
}

struct ManagedChild {
    child: Arc<dyn ChildProcess>,
    exited: Arc<AtomicBool>,
}

struct Running {
    tailscaled: ManagedChild,
    vault: ManagedChild,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Tailscaled,
    Vault,
}

enum Event {
    Stop,
    ChildExited { role: Role, status: WaitOutcome },
}

#[derive(Clone)]
pub struct StopHandle {
    tx: Sender<Event>,
    cancel: Cancel,
}

impl StopHandle {
    pub fn stop(&self) {
        self.cancel.cancel();
        let _ = self.tx.send(Event::Stop);
    }
}

pub struct Supervisor {
    settings: Settings,
    deps: SupervisorDeps,
    events_tx: Sender<Event>,
    events_rx: Receiver<Event>,
    stop_cancel: Cancel,
    gate_cancel: Cancel,
    gate_join: Option<std::thread::JoinHandle<()>>,
}

impl Supervisor {
    pub fn new(settings: Settings, deps: SupervisorDeps) -> Result<Self, String> {
        if settings.s3().is_some() && deps.store.is_none() {
            return Err("S3 is configured but no object store was supplied".into());
        }
        let (events_tx, events_rx) = channel();
        Ok(Self {
            settings,
            deps,
            events_tx,
            events_rx,
            stop_cancel: Cancel::new(),
            gate_cancel: Cancel::new(),
            gate_join: None,
        })
    }

    pub fn stop_handle(&self) -> StopHandle {
        StopHandle {
            tx: self.events_tx.clone(),
            cancel: self.stop_cancel.clone(),
        }
    }

    pub fn run(mut self) -> i32 {
        let running = match self.boot() {
            Ok(running) => running,
            Err(code) => {
                self.stop_gate();
                return code;
            }
        };
        let mut reactor = match self.start_reactor() {
            Ok(reactor) => reactor,
            Err(error) => {
                log(&format!("cannot start maintenance reactor: {error}"));
                return self.shutdown(&running, None, 1, false);
            }
        };
        match self.events_rx.recv() {
            Ok(Event::Stop) => self.shutdown(&running, reactor.take(), 0, false),
            Ok(Event::ChildExited {
                role: Role::Tailscaled,
                ..
            }) => {
                log("tailscaled exited; tearing down the vault");
                self.shutdown(&running, reactor.take(), 1, false)
            }
            Ok(Event::ChildExited {
                role: Role::Vault,
                status,
            }) => {
                let code = status_code(&status);
                log(&format!("vaultwarden exited with code {code}"));
                self.shutdown(&running, reactor.take(), code, false)
            }
            Err(_) => self.shutdown(&running, reactor.take(), 1, false),
        }
    }

    fn start_reactor(&self) -> Result<Option<Reactor>, String> {
        let Some(store) = self.deps.store.as_ref() else {
            return Ok(None);
        };
        if self.settings.s3().is_none() && !self.settings.backup().enabled() {
            return Ok(None);
        }
        Reactor::spawn(
            &self.settings,
            Arc::clone(store),
            Arc::clone(&self.deps.clock),
        )
        .map(Some)
    }

    fn boot(&mut self) -> Result<Running, i32> {
        prepare_layout(self.settings.layout()).map_err(|e| {
            log(&format!("layout preparation failed: {e}"));
            1
        })?;
        let listener = gate::bind(self.settings.gate_port()).map_err(|e| {
            log(&format!("cannot bind gate port: {e}"));
            1
        })?;
        let vault_addr = SocketAddr::from(([127, 0, 0, 1], self.settings.vault_port()));
        let gate_cancel = self.gate_cancel.clone();
        let join = std::thread::Builder::new()
            .name("vh-gate".into())
            .spawn(move || {
                gate::serve_until(
                    listener,
                    Some(vault_addr),
                    gate::GateConfig::default(),
                    &gate_cancel,
                )
            })
            .map_err(|e| {
                log(&format!("cannot start gate thread: {e}"));
                1
            })?;
        self.gate_join = Some(join);

        self.boot_persistence()?;
        if self.stop_cancel.is_cancelled() {
            return Err(0);
        }
        self.restore_critical_state()?;
        if self.stop_cancel.is_cancelled() {
            return Err(0);
        }

        let spec = services::tailscaled_spec(&self.settings, &self.deps.programs);
        let tailscaled = self
            .spawn_managed("tailscaled", &spec, Role::Tailscaled)
            .map_err(|e| {
                log(&format!("tailscaled spawn failed: {e}"));
                1
            })?;

        if !wait_socket(
            &self.settings.layout().node_socket(),
            self.deps.timeouts.daemon_wait,
            &self.stop_cancel,
            &tailscaled.exited,
        ) {
            let code = if self.stop_cancel.is_cancelled() {
                0
            } else {
                1
            };
            if tailscaled.exited.load(Ordering::SeqCst) {
                log("tailscaled exited before its socket appeared");
            } else {
                log("tailscaled socket never appeared");
            }
            return Err(self.abort_boot(&tailscaled, code));
        }

        let key_guard = stage_authkey(&self.settings);
        let key_path = match &key_guard {
            StagedKey::Ready(temp) => Some(temp.path()),
            StagedKey::Absent => None,
            StagedKey::Failed(msg) => {
                log(&format!("cannot stage auth key: {msg}"));
                return Err(self.abort_boot(&tailscaled, 1));
            }
        };
        let up_spec = services::tailscale_up_spec(&self.settings, &self.deps.programs, key_path);
        let up_ok = run_bounded(
            self.deps.host.as_ref(),
            &up_spec,
            self.deps.timeouts.auth,
            &self.stop_cancel,
        );
        drop(key_guard);
        if !up_ok {
            let code = if self.stop_cancel.is_cancelled() {
                0
            } else {
                1
            };
            log("tailscale up failed");
            return Err(self.abort_boot(&tailscaled, code));
        }
        log("tailscale up: connected");

        if let Some(store) = self.deps.store.as_ref()
            && let Ok(engine) =
                SyncEngine::new(&self.settings, store.as_ref(), self.deps.clock.as_ref())
        {
            let ctx = Ctx::unbounded(self.stop_cancel.clone());
            let outcome = engine.push(&ctx);
            log_sync_outcome("post-up state push", &outcome);
            if matches!(outcome, SyncOutcome::Aborted) && self.stop_cancel.is_cancelled() {
                return Err(self.abort_boot(&tailscaled, 0));
            }
        }

        if self.settings.tailscale().serve()
            && let Err(code) = crate::serve::serve(
                &self.settings,
                self.deps.host.as_ref(),
                &self.deps.programs,
                &self.deps.timeouts,
                &self.stop_cancel,
            )
        {
            return Err(self.abort_boot(&tailscaled, code));
        }
        if self.stop_cancel.is_cancelled() {
            return Err(self.abort_boot(&tailscaled, 0));
        }

        let vw_spec = services::vaultwarden_spec(&self.settings, &self.deps.programs);
        let vault = match self.spawn_managed("vaultwarden", &vw_spec, Role::Vault) {
            Ok(child) => child,
            Err(e) => {
                log(&format!("vaultwarden spawn failed: {e}"));
                return Err(self.abort_boot(&tailscaled, 1));
            }
        };
        Ok(Running { tailscaled, vault })
    }

    fn boot_persistence(&mut self) -> Result<(), i32> {
        let Some(store) = self.deps.store.clone() else {
            return Ok(());
        };
        let clock = Arc::clone(&self.deps.clock);
        let ctx = Ctx::unbounded(self.stop_cancel.clone());
        if self.settings.backup().adopt() {
            let db_empty = match sqlite::is_empty(&self.settings.layout().db_path(), &ctx) {
                Ok(empty) => empty,
                Err(error) => {
                    log(&format!(
                        "cannot inspect database for backup adopt: {error}"
                    ));
                    return Err(1);
                }
            };
            if !db_empty {
                match BackupEngine::new(&self.settings, store.as_ref(), clock.as_ref()) {
                    Ok(engine) => match engine.adopt(&ctx) {
                        Ok(Some(generation)) => {
                            log(&format!("adopted backup lineage generation {generation}"))
                        }
                        Ok(None) => {}
                        Err(e) => log(&format!("backup adopt failed: {e}")),
                    },
                    Err(e) => log(&format!("backup adopt unavailable: {e}")),
                }
            }
        }
        if self.settings.backup().restore() {
            let engine = BackupEngine::new(&self.settings, store.as_ref(), clock.as_ref())
                .map_err(|e| {
                    log(&format!("backup restore unavailable: {e}"));
                    1
                })?;
            let outcome = engine.restore(&ctx);
            log_restore_outcome("database restore", &outcome);
            match outcome {
                RestoreOutcome::Restored { .. }
                | RestoreOutcome::NotNeeded
                | RestoreOutcome::NoBackups => {}
                RestoreOutcome::Aborted => return Err(0),
                RestoreOutcome::Exhausted
                | RestoreOutcome::Refused(_)
                | RestoreOutcome::Failed(_) => return Err(1),
            }
        }
        Ok(())
    }

    fn restore_critical_state(&mut self) -> Result<(), i32> {
        let Some(store) = self.deps.store.as_ref() else {
            return Ok(());
        };
        let engine = match SyncEngine::new(&self.settings, store.as_ref(), self.deps.clock.as_ref())
        {
            Ok(engine) => engine,
            Err(error) => {
                log(&format!("critical state restore unavailable: {error}"));
                return Err(1);
            }
        };
        let ctx = Ctx::unbounded(self.stop_cancel.clone());
        let outcome = engine.restore(RestoreScope::Critical, &ctx);
        match &outcome {
            SyncOutcome::Restored {
                pulled: 0,
                incomplete: 0,
            } => {}
            SyncOutcome::Refused(msg) if msg == "remote manifest is missing" => {
                log("critical state restore: no remote manifest; starting fresh");
            }
            SyncOutcome::Restored { incomplete: 0, .. } => {
                log_sync_outcome("critical state restore", &outcome)
            }
            SyncOutcome::Aborted if self.stop_cancel.is_cancelled() => {
                log_sync_outcome("critical state restore", &outcome);
                return Err(0);
            }
            _ => {
                log_sync_outcome("critical state restore", &outcome);
                log(
                    "refusing to start Vaultwarden after a failed or incomplete critical state restore",
                );
                return Err(1);
            }
        }
        if self.stop_cancel.is_cancelled() {
            return Err(0);
        }
        Ok(())
    }

    fn spawn_managed(
        &self,
        name: &str,
        spec: &vh_domain::process::ProcessSpec,
        role: Role,
    ) -> Result<ManagedChild, String> {
        let child: Arc<dyn ChildProcess> = Arc::from(self.deps.host.spawn(spec)?);
        let exited = Arc::new(AtomicBool::new(false));
        let watcher_child = Arc::clone(&child);
        let watcher_exited = Arc::clone(&exited);
        let tx = self.events_tx.clone();
        start_watcher_or_kill(&child, move || {
            std::thread::Builder::new()
                .name(format!("vh-watch-{name}"))
                .spawn(move || {
                    let outcome = loop {
                        match watcher_child.wait(Duration::from_secs(3600)) {
                            WaitOutcome::TimedOut => continue,
                            other => break other,
                        }
                    };
                    watcher_exited.store(true, Ordering::SeqCst);
                    let _ = tx.send(Event::ChildExited {
                        role,
                        status: outcome,
                    });
                })
                .map(|_| ())
                .map_err(|e| format!("cannot start watcher: {e}"))
        })?;
        Ok(ManagedChild { child, exited })
    }

    fn abort_boot(&mut self, tailscaled: &ManagedChild, code: i32) -> i32 {
        let mut forced = false;
        let term = self.deps.timeouts.term_grace;
        if !tailscaled.exited.load(Ordering::SeqCst) {
            let _ = tailscaled.child.signal(Signal::Term);
        }
        let list = [tailscaled];
        if !self.wait_exited(&list, term, &mut forced) {
            if !tailscaled.exited.load(Ordering::SeqCst) {
                let _ = tailscaled.child.signal(Signal::Kill);
            }
            let kill = self.deps.timeouts.kill_grace;
            let _ = self.wait_exited(&list, kill, &mut forced);
        }
        code
    }

    fn stop_gate(&mut self) {
        self.gate_cancel.cancel();
        if let Some(join) = self.gate_join.take() {
            let _ = join.join();
        }
    }

    fn shutdown(
        &mut self,
        running: &Running,
        reactor: Option<Reactor>,
        exit_code: i32,
        mut forced: bool,
    ) -> i32 {
        self.stop_gate();
        let children = [&running.tailscaled, &running.vault];
        for child in children {
            if !child.exited.load(Ordering::SeqCst) {
                let _ = child.child.signal(Signal::Term);
            }
        }
        let gate = reactor.as_ref().map(Reactor::persistence_gate);
        let reactor_stopped = match reactor {
            Some(reactor) => reactor.stop_bounded(Duration::from_secs(2)),
            None => true,
        };
        if !reactor_stopped {
            log(
                "maintenance reactor still running; waiting for in-flight persistence before final persistence",
            );
        }
        let term = self.deps.timeouts.term_grace;
        let exited = self.wait_exited(&children, term, &mut forced);
        if !exited {
            forced = true;
            for child in children {
                if !child.exited.load(Ordering::SeqCst) {
                    let _ = child.child.signal(Signal::Kill);
                }
            }
            let kill = self.deps.timeouts.kill_grace;
            let _ = self.wait_exited(&children, kill, &mut forced);
        }
        let budget = if forced {
            self.deps.timeouts.forced_persist
        } else {
            self.deps.timeouts.persist
        };
        let ctx = Ctx::timeout(budget, Cancel::new());
        self.final_persist(&ctx, gate.as_deref());
        exit_code
    }

    fn wait_exited(
        &mut self,
        children: &[&ManagedChild],
        grace: Duration,
        forced: &mut bool,
    ) -> bool {
        let start = Instant::now();
        loop {
            if children.iter().all(|c| c.exited.load(Ordering::SeqCst)) {
                return true;
            }
            let left = grace.saturating_sub(start.elapsed());
            if left.is_zero() {
                return false;
            }
            let slice = left.min(Duration::from_secs(3600));
            match self.events_rx.recv_timeout(slice) {
                Ok(Event::Stop) => *forced = true,
                Ok(Event::ChildExited { .. }) => {}
                Err(RecvTimeoutError::Timeout) => {
                    if grace.saturating_sub(start.elapsed()).is_zero() {
                        return false;
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return children.iter().all(|c| c.exited.load(Ordering::SeqCst));
                }
            }
        }
    }

    fn final_persist(&self, ctx: &Ctx, gate: Option<&PersistenceGate>) {
        let Some(store) = self.deps.store.as_ref() else {
            return;
        };
        let guard = match gate {
            Some(gate) => match gate.acquire(ctx) {
                Ok(guard) => Some(guard),
                Err(_) => {
                    log("final persistence budget expired waiting for in-flight maintenance");
                    return;
                }
            },
            None => None,
        };
        final_persist(
            &self.settings,
            store.as_ref(),
            self.deps.clock.as_ref(),
            ctx,
        );
        drop(guard);
    }
}
