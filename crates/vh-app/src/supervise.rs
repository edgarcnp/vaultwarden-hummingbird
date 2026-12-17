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
use crate::maintenance::{Reactor, final_persist};
pub use crate::services::Programs;
use crate::services::{self};
pub use crate::supervise_support::Timeouts;
use crate::supervise_support::{
    StagedKey, TempFile, log, log_outcome, prepare_layout, run_bounded, run_bounded_capture,
    stage_authkey, stage_path, status_code, wait_socket,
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
            Err(code) => return code,
        };
        let mut reactor = self.start_reactor();
        loop {
            match self.events_rx.recv() {
                Ok(Event::Stop) => {
                    return self.shutdown(&running, reactor.take(), 0, false);
                }
                Ok(Event::ChildExited {
                    role: Role::Tailscaled,
                    ..
                }) => {
                    log("tailscaled exited; tearing down the vault");
                    return self.shutdown(&running, reactor.take(), 1, false);
                }
                Ok(Event::ChildExited {
                    role: Role::Vault,
                    status,
                }) => {
                    let code = status_code(&status);
                    log(&format!("vaultwarden exited with code {code}"));
                    return self.shutdown(&running, reactor.take(), code, false);
                }
                Err(_) => return self.shutdown(&running, reactor.take(), 1, false),
            }
        }
    }

    fn start_reactor(&self) -> Option<Reactor> {
        let store = self.deps.store.as_ref()?;
        if self.settings.s3().is_none() && !self.settings.backup().enabled() {
            return None;
        }
        Some(Reactor::spawn(
            &self.settings,
            Arc::clone(store),
            Arc::clone(&self.deps.clock),
        ))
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
        std::thread::Builder::new()
            .name("vh-gate".into())
            .spawn(move || gate::serve(listener, Some(vault_addr)))
            .map_err(|e| {
                log(&format!("cannot start gate thread: {e}"));
                1
            })?;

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
        ) {
            let code = if self.stop_cancel.is_cancelled() {
                0
            } else {
                1
            };
            log("tailscaled socket never appeared");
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
            log_outcome("post-up state push", &outcome);
            if matches!(outcome, SyncOutcome::Aborted) && self.stop_cancel.is_cancelled() {
                return Err(self.abort_boot(&tailscaled, 0));
            }
        }

        if self.settings.tailscale().serve()
            && let Err(code) = self.serve(&tailscaled)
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
            let db_empty = sqlite::is_empty(&self.settings.layout().db_path()).unwrap_or(true);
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
            log_outcome("database restore", &outcome);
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
        let Ok(engine) = SyncEngine::new(&self.settings, store.as_ref(), self.deps.clock.as_ref())
        else {
            return Ok(());
        };
        let ctx = Ctx::unbounded(self.stop_cancel.clone());
        let outcome = engine.restore(RestoreScope::Critical, &ctx);
        if !matches!(
            outcome,
            SyncOutcome::Restored {
                pulled: 0,
                incomplete: 0
            }
        ) {
            log_outcome("critical state restore", &outcome);
        }
        if matches!(outcome, SyncOutcome::Aborted) && self.stop_cancel.is_cancelled() {
            return Err(0);
        }
        Ok(())
    }

    fn serve(&mut self, tailscaled: &ManagedChild) -> Result<(), i32> {
        let cancel = self.stop_cancel.clone();
        let deadline = Instant::now() + self.deps.timeouts.serve;
        if let Some(clear) =
            services::tailscale_serve_clear_spec(&self.settings, &self.deps.programs)
        {
            let left = deadline.saturating_duration_since(Instant::now());
            if !left.is_zero() {
                let _ = run_bounded(self.deps.host.as_ref(), &clear, left, &cancel);
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let serve_spec = services::tailscale_serve_spec(&self.settings, &self.deps.programs);
        if left.is_zero() || !run_bounded(self.deps.host.as_ref(), &serve_spec, left, &cancel) {
            log("tailscale serve failed");
            return Err(if cancel.is_cancelled() { 0 } else { 1 });
        }
        let target = format!("http://127.0.0.1:{}", self.settings.vault_port());
        let mut verified = false;
        for _ in 0..3 {
            if cancel.is_cancelled() || Instant::now() >= deadline {
                break;
            }
            let Ok(out_path) = stage_path(self.settings.layout(), "serve-status") else {
                break;
            };
            let temp = TempFile::new(out_path.clone());
            let spec = services::tailscale_serve_status_spec(
                &self.settings,
                &self.deps.programs,
                out_path,
            );
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            if let Some(status) = run_bounded_capture(self.deps.host.as_ref(), &spec, left, &cancel)
                && status.contains(&target)
            {
                verified = true;
                drop(temp);
                break;
            }
            drop(temp);
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(self.deps.timeouts.serve_retry_delay.min(left));
        }
        if !verified {
            log("tailscale serve status did not show the vault target");
            let _ = tailscaled;
            return Err(if cancel.is_cancelled() { 0 } else { 1 });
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
            .map_err(|e| format!("cannot start watcher: {e}"))?;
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

    fn shutdown(
        &mut self,
        running: &Running,
        reactor: Option<Reactor>,
        exit_code: i32,
        mut forced: bool,
    ) -> i32 {
        if let Some(reactor) = reactor {
            reactor.stop();
        }
        let children = [&running.tailscaled, &running.vault];
        for child in children {
            if !child.exited.load(Ordering::SeqCst) {
                let _ = child.child.signal(Signal::Term);
            }
        }
        let term = self.deps.timeouts.term_grace;
        let exited = self.wait_exited(&children, term, &mut forced);
        if !exited {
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
        self.final_persist(&ctx);
        exit_code
    }

    fn wait_exited(
        &mut self,
        children: &[&ManagedChild],
        grace: Duration,
        forced: &mut bool,
    ) -> bool {
        let deadline = Instant::now() + grace;
        loop {
            if children.iter().all(|c| c.exited.load(Ordering::SeqCst)) {
                return true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            match self.events_rx.recv_timeout(left) {
                Ok(Event::Stop) => *forced = true,
                Ok(Event::ChildExited { .. }) => {}
                Err(RecvTimeoutError::Timeout) => return false,
                Err(RecvTimeoutError::Disconnected) => {
                    return children.iter().all(|c| c.exited.load(Ordering::SeqCst));
                }
            }
        }
    }

    fn final_persist(&self, ctx: &Ctx) {
        if let Some(store) = self.deps.store.as_ref() {
            final_persist(
                &self.settings,
                store.as_ref(),
                self.deps.clock.as_ref(),
                ctx,
            );
        }
    }
}
