//! Background maintenance reactor: periodic state sync and database backups.
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use vh_domain::config::Settings;
use vh_domain::ctx::{Cancel, Ctx};
use vh_domain::ports::ObjectStore;
use vh_domain::time::Clock;

use crate::backup_engine::BackupEngine;
use crate::sync_engine::{RestoreScope, SyncEngine};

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

pub struct Reactor {
    cancel: Cancel,
    wake: Arc<(Mutex<bool>, Condvar)>,
    join: Option<JoinHandle<()>>,
}

impl Reactor {
    pub fn spawn(settings: &Settings, store: Arc<dyn ObjectStore>, clock: Arc<dyn Clock>) -> Self {
        let tasks = build_tasks(settings);
        let cancel = Cancel::new();
        let wake = Arc::new((Mutex::new(false), Condvar::new()));
        let thread_cancel = cancel.clone();
        let thread_wake = Arc::clone(&wake);
        let thread_settings = settings.clone();
        let join = std::thread::Builder::new()
            .name("vh-reactor".into())
            .spawn(move || {
                reactor_loop(
                    &thread_settings,
                    store,
                    clock,
                    tasks,
                    thread_cancel,
                    thread_wake,
                );
            })
            .ok();
        Self { cancel, wake, join }
    }

    pub fn stop(mut self) {
        self.cancel.cancel();
        let (lock, cv) = &*self.wake;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        cv.notify_all();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

pub fn final_persist(settings: &Settings, store: &dyn ObjectStore, clock: &dyn Clock, ctx: &Ctx) {
    if settings.backup().enabled()
        && let Ok(engine) = BackupEngine::new(settings, store, clock)
    {
        let outcome = engine.tick(ctx);
        log_outcome("final database dump", &outcome);
    }
    if settings.s3().is_some()
        && let Ok(engine) = SyncEngine::new(settings, store, clock)
    {
        let outcome = engine.push(ctx);
        log_outcome("final state push", &outcome);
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
            next: now + interval,
        });
    }
    if settings.backup().enabled() {
        let interval = settings.backup().interval();
        tasks.push(Task {
            kind: TaskKind::Backup,
            interval: Some(interval),
            next: now + interval,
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
    wake: Arc<(Mutex<bool>, Condvar)>,
) {
    loop {
        if cancel.is_cancelled() {
            break;
        }
        let now = Instant::now();
        if let Some(index) = tasks.iter().position(|task| task.next <= now) {
            let task = tasks.remove(index);
            run_task(settings, store.as_ref(), clock.as_ref(), &cancel, task.kind);
            if let Some(interval) = task.interval {
                tasks.push(Task {
                    kind: task.kind,
                    interval: Some(interval),
                    next: Instant::now() + interval,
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
    kind: TaskKind,
) {
    let ctx = Ctx::unbounded(cancel.clone());
    match kind {
        TaskKind::BulkRestore => {
            let Ok(engine) = SyncEngine::new(settings, store, clock) else {
                return;
            };
            let outcome = engine.restore(RestoreScope::Bulk, &ctx);
            log_outcome("state bulk restore", &outcome);
        }
        TaskKind::Sync => {
            let Ok(engine) = SyncEngine::new(settings, store, clock) else {
                return;
            };
            let outcome = engine.push(&ctx);
            log_outcome("state sync push", &outcome);
        }
        TaskKind::Backup => {
            let Ok(engine) = BackupEngine::new(settings, store, clock) else {
                return;
            };
            let outcome = engine.tick(&ctx);
            log_outcome("database backup", &outcome);
        }
    }
}

fn log_outcome<T: std::fmt::Debug>(task: &str, outcome: &T) {
    match format!("{outcome:?}") {
        text if text == "Aborted" => eprintln!("maintenance: {task} aborted"),
        text if text == "NoChanges" || text == "EmptyDatabase" => {}
        text if text.starts_with("Failed") || text.starts_with("Refused") => {
            eprintln!("maintenance: {task} failed: {text}");
        }
        text if text.starts_with("Restored")
            || text.starts_with("Pushed")
            || text.starts_with("Persisted")
            || text.starts_with("Unchanged") =>
        {
            eprintln!("maintenance: {task}: {text}");
        }
        _ => eprintln!("maintenance: {task}: {outcome:?}"),
    }
}
