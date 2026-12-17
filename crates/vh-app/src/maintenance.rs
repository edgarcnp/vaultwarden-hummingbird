//! Background maintenance reactor: periodic state sync and database backups.
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use vh_domain::config::Settings;
use vh_domain::ctx::{Cancel, Cancelled, Ctx};
use vh_domain::ports::ObjectStore;
use vh_domain::time::Clock;

use crate::backup_engine::{BackupEngine, BackupOutcome, RestoreOutcome};
use crate::sync_engine::{RestoreScope, SyncEngine, SyncOutcome};

const RESTORE_RETRY_DELAY: Duration = Duration::from_secs(60);
const GATE_WAIT_SLICE: Duration = Duration::from_millis(25);

pub(crate) struct PersistenceGate {
    busy: Mutex<bool>,
    changed: Condvar,
}

impl PersistenceGate {
    fn new() -> Self {
        Self {
            busy: Mutex::new(false),
            changed: Condvar::new(),
        }
    }

    pub(crate) fn acquire(&self, ctx: &Ctx) -> Result<PersistenceGuard<'_>, Cancelled> {
        let mut busy = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            ctx.check()?;
            if !*busy {
                *busy = true;
                return Ok(PersistenceGuard { gate: self });
            }
            let wait = match ctx.remaining() {
                Some(remaining) => remaining.min(GATE_WAIT_SLICE),
                None => GATE_WAIT_SLICE,
            };
            if wait.is_zero() {
                return Err(Cancelled);
            }
            let (guard, _) = self
                .changed
                .wait_timeout(busy, wait)
                .unwrap_or_else(PoisonError::into_inner);
            busy = guard;
        }
    }
}

pub(crate) struct PersistenceGuard<'a> {
    gate: &'a PersistenceGate,
}

impl Drop for PersistenceGuard<'_> {
    fn drop(&mut self) {
        let mut busy = self
            .gate
            .busy
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *busy = false;
        self.gate.changed.notify_all();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TaskKind {
    BulkRestore,
    Sync,
    Backup,
}

#[derive(Clone, Copy, Debug)]
struct Task {
    kind: TaskKind,
    interval: Option<Duration>,
    next: Instant,
}

struct DoneGuard(Arc<(Mutex<bool>, Condvar)>);

impl Drop for DoneGuard {
    fn drop(&mut self) {
        let (lock, cv) = &*self.0;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        cv.notify_all();
    }
}

pub struct Reactor {
    cancel: Cancel,
    wake: Arc<(Mutex<bool>, Condvar)>,
    done: Arc<(Mutex<bool>, Condvar)>,
    gate: Arc<PersistenceGate>,
    join: Option<JoinHandle<()>>,
}

impl Reactor {
    pub fn spawn(
        settings: &Settings,
        store: Arc<dyn ObjectStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, String> {
        let tasks = build_tasks(settings);
        let cancel = Cancel::new();
        let wake = Arc::new((Mutex::new(false), Condvar::new()));
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let gate = Arc::new(PersistenceGate::new());
        let thread_cancel = cancel.clone();
        let thread_gate = Arc::clone(&gate);
        let thread_wake = Arc::clone(&wake);
        let thread_done = Arc::clone(&done);
        let thread_settings = settings.clone();
        let join = std::thread::Builder::new()
            .name("vh-reactor".into())
            .spawn(move || {
                let _done = DoneGuard(thread_done);
                reactor_loop(
                    &thread_settings,
                    store,
                    clock,
                    tasks,
                    thread_cancel,
                    thread_gate,
                    thread_wake,
                );
            })
            .map_err(|e| format!("cannot start reactor thread: {e}"))?;
        Ok(Self {
            cancel,
            wake,
            done,
            gate,
            join: Some(join),
        })
    }

    pub(crate) fn persistence_gate(&self) -> Arc<PersistenceGate> {
        Arc::clone(&self.gate)
    }

    pub fn stop(self) {
        let _ = self.stop_bounded(Duration::from_secs(5));
    }

    /// Returns whether the worker thread stopped within the timeout.
    pub fn stop_bounded(mut self, timeout: Duration) -> bool {
        self.cancel.cancel();
        let (lock, cv) = &*self.wake;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        cv.notify_all();
        let (done_lock, done_cv) = &*self.done;
        let mut done = done_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let deadline = Instant::now().checked_add(timeout);
        while !*done {
            let left = match deadline {
                Some(deadline) => deadline.saturating_duration_since(Instant::now()),
                None => Duration::from_millis(50),
            };
            if left.is_zero() {
                break;
            }
            let (guard, _) = done_cv
                .wait_timeout(done, left)
                .unwrap_or_else(PoisonError::into_inner);
            done = guard;
        }
        let finished = *done;
        drop(done);
        if finished {
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        } else {
            eprintln!(
                "maintenance: reactor did not stop within {} ms; detaching",
                timeout.as_millis()
            );
            drop(self.join.take());
        }
        finished
    }
}

impl Drop for Reactor {
    fn drop(&mut self) {
        if self.join.is_some() {
            self.cancel.cancel();
            let (lock, cv) = &*self.wake;
            *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
            cv.notify_all();
        }
    }
}

pub fn final_persist(settings: &Settings, store: &dyn ObjectStore, clock: &dyn Clock, ctx: &Ctx) {
    let cancel = ctx.cancel_token();
    let total = ctx.remaining();
    let backup_budget = total.map(|remaining| remaining.saturating_sub(remaining / 3));
    let backup_ctx = match backup_budget {
        Some(budget) => Ctx::timeout(budget, cancel.clone()),
        None => ctx.clone(),
    };
    if settings.backup().enabled() {
        match BackupEngine::new(settings, store, clock) {
            Ok(engine) => {
                let outcome = engine.tick(&backup_ctx);
                log_backup_outcome("final database dump", &outcome);
            }
            Err(error) => eprintln!("maintenance: final database dump unavailable: {error}"),
        }
    }
    if settings.s3().is_some() {
        let push_ctx = match total {
            Some(_) => match ctx.remaining() {
                Some(budget) => Ctx::timeout(budget, cancel),
                None => Ctx::unbounded(cancel),
            },
            None => ctx.clone(),
        };
        match SyncEngine::new(settings, store, clock) {
            Ok(engine) => {
                let outcome = engine.push(&push_ctx);
                log_sync_outcome("final state push", &outcome);
            }
            Err(error) => eprintln!("maintenance: final state push unavailable: {error}"),
        }
    }
}

fn build_tasks(settings: &Settings) -> Vec<Task> {
    let now = Instant::now();
    let mut tasks = Vec::new();
    if settings.s3().is_some() {
        tasks.push(Task {
            kind: TaskKind::BulkRestore,
            interval: None,
            next: now,
        });
    }
    if settings.s3().is_some()
        && let Some(interval) = settings.sync_interval()
    {
        tasks.push(Task {
            kind: TaskKind::Sync,
            interval: Some(interval),
            next: now.checked_add(interval).unwrap_or(now),
        });
    }
    if settings.backup().enabled() {
        let interval = settings.backup().interval();
        tasks.push(Task {
            kind: TaskKind::Backup,
            interval: Some(interval),
            next: now.checked_add(interval).unwrap_or(now),
        });
    }
    tasks
}

fn reactor_loop(
    settings: &Settings,
    store: Arc<dyn ObjectStore>,
    clock: Arc<dyn Clock>,
    mut tasks: Vec<Task>,
    cancel: Cancel,
    gate: Arc<PersistenceGate>,
    wake: Arc<(Mutex<bool>, Condvar)>,
) {
    loop {
        if cancel.is_cancelled() {
            break;
        }
        let now = Instant::now();
        if let Some(index) = tasks.iter().position(|task| task.next <= now) {
            let task = tasks.remove(index);
            let retry = run_task(
                settings,
                store.as_ref(),
                clock.as_ref(),
                &cancel,
                &gate,
                task.kind,
            );
            if cancel.is_cancelled() {
                break;
            }
            if retry {
                tasks.push(Task {
                    kind: task.kind,
                    interval: None,
                    next: Instant::now()
                        .checked_add(RESTORE_RETRY_DELAY)
                        .unwrap_or_else(Instant::now),
                });
            } else if let Some(interval) = task.interval {
                tasks.push(Task {
                    kind: task.kind,
                    interval: Some(interval),
                    next: Instant::now()
                        .checked_add(interval)
                        .unwrap_or_else(Instant::now),
                });
            }
            continue;
        }
        let next = tasks.iter().map(|task| task.next).min();
        let (lock, cv) = &*wake;
        let mut flag = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if *flag || cancel.is_cancelled() {
            break;
        }
        match next {
            Some(next) => {
                let wait = next.saturating_duration_since(Instant::now());
                if !wait.is_zero() {
                    let (guard, _) = cv
                        .wait_timeout(flag, wait)
                        .unwrap_or_else(PoisonError::into_inner);
                    flag = guard;
                }
            }
            None => {
                flag = cv.wait(flag).unwrap_or_else(PoisonError::into_inner);
            }
        }
        drop(flag);
    }
}

fn run_task(
    settings: &Settings,
    store: &dyn ObjectStore,
    clock: &dyn Clock,
    cancel: &Cancel,
    gate: &PersistenceGate,
    kind: TaskKind,
) -> bool {
    let ctx = Ctx::unbounded(cancel.clone());
    let _guard = match gate.acquire(&ctx) {
        Ok(guard) => guard,
        Err(_) => return false,
    };
    match kind {
        TaskKind::BulkRestore => match SyncEngine::new(settings, store, clock) {
            Ok(engine) => {
                let outcome = engine.restore(RestoreScope::Bulk, &ctx);
                log_sync_outcome("state bulk restore", &outcome);
                bulk_restore_needs_retry(&outcome)
            }
            Err(error) => {
                eprintln!("maintenance: state bulk restore unavailable: {error}");
                true
            }
        },
        TaskKind::Sync => {
            match SyncEngine::new(settings, store, clock) {
                Ok(engine) => {
                    let outcome = engine.push(&ctx);
                    log_sync_outcome("state sync push", &outcome);
                }
                Err(error) => eprintln!("maintenance: state sync push unavailable: {error}"),
            }
            false
        }
        TaskKind::Backup => {
            match BackupEngine::new(settings, store, clock) {
                Ok(engine) => {
                    let outcome = engine.tick(&ctx);
                    log_backup_outcome("database backup", &outcome);
                }
                Err(error) => eprintln!("maintenance: database backup unavailable: {error}"),
            }
            false
        }
    }
}

fn bulk_restore_needs_retry(outcome: &SyncOutcome) -> bool {
    match outcome {
        SyncOutcome::Failed(_) => true,
        SyncOutcome::Restored { incomplete, .. } => *incomplete > 0,
        _ => false,
    }
}

pub fn log_sync_outcome(task: &str, outcome: &SyncOutcome) {
    match outcome {
        SyncOutcome::NoChanges => {}
        SyncOutcome::Pushed {
            uploaded,
            manifest_updated,
        } => eprintln!(
            "maintenance: {task}: pushed {uploaded} objects (manifest_updated={manifest_updated})"
        ),
        SyncOutcome::Restored { pulled, incomplete } => {
            eprintln!("maintenance: {task}: restored {pulled} files ({incomplete} incomplete)")
        }
        SyncOutcome::Refused(msg) => eprintln!("maintenance: {task} refused: {msg}"),
        SyncOutcome::Aborted => eprintln!("maintenance: {task} aborted"),
        SyncOutcome::Failed(msg) => eprintln!("maintenance: {task} failed: {msg}"),
    }
}

pub fn log_backup_outcome(task: &str, outcome: &BackupOutcome) {
    match outcome {
        BackupOutcome::EmptyDatabase => {
            eprintln!("maintenance: {task}: database is empty; nothing to dump")
        }
        BackupOutcome::Unchanged { generation } => {
            eprintln!("maintenance: {task}: unchanged (generation {generation})")
        }
        BackupOutcome::Persisted { generation } => {
            eprintln!("maintenance: {task}: persisted generation {generation}")
        }
        BackupOutcome::Refused(msg) => eprintln!("maintenance: {task} refused: {msg}"),
        BackupOutcome::Aborted => eprintln!("maintenance: {task} aborted"),
        BackupOutcome::Failed(msg) => eprintln!("maintenance: {task} failed: {msg}"),
    }
}

pub fn log_restore_outcome(task: &str, outcome: &RestoreOutcome) {
    match outcome {
        RestoreOutcome::NotNeeded => {}
        RestoreOutcome::NoBackups => eprintln!("maintenance: {task}: no backups found"),
        RestoreOutcome::Restored { generation } => {
            eprintln!("maintenance: {task}: restored generation {generation}")
        }
        RestoreOutcome::Exhausted => eprintln!("maintenance: {task}: no usable backup candidate"),
        RestoreOutcome::Refused(msg) => eprintln!("maintenance: {task} refused: {msg}"),
        RestoreOutcome::Aborted => eprintln!("maintenance: {task} aborted"),
        RestoreOutcome::Failed(msg) => eprintln!("maintenance: {task} failed: {msg}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistence_gate_times_out_and_allows_reacquire() {
        let gate = Arc::new(PersistenceGate::new());
        let held = gate
            .acquire(&Ctx::unbounded(Cancel::new()))
            .expect("initial gate acquire");
        let waiter_gate = Arc::clone(&gate);
        let waiter = std::thread::spawn(move || {
            let ctx = Ctx::timeout(Duration::from_millis(40), Cancel::new());
            waiter_gate.acquire(&ctx).is_ok()
        });
        assert!(!waiter.join().expect("gate waiter thread"));
        drop(held);
        let ctx = Ctx::timeout(Duration::from_millis(100), Cancel::new());
        assert!(gate.acquire(&ctx).is_ok());
    }

    #[test]
    fn bulk_restore_retries_only_failed_or_incomplete_outcomes() {
        assert!(bulk_restore_needs_retry(&SyncOutcome::Failed("x".into())));
        assert!(bulk_restore_needs_retry(&SyncOutcome::Restored {
            pulled: 0,
            incomplete: 1,
        }));
        assert!(!bulk_restore_needs_retry(&SyncOutcome::Restored {
            pulled: 1,
            incomplete: 0,
        }));
        assert!(!bulk_restore_needs_retry(&SyncOutcome::NoChanges));
        assert!(!bulk_restore_needs_retry(&SyncOutcome::Aborted));
        assert!(!bulk_restore_needs_retry(&SyncOutcome::Refused("x".into())));
    }
}
