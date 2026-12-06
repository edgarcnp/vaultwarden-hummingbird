//! The maintenance reactor: one scheduler thread owns every periodic task
//! (DB backup, state sync) and the final shutdown flush.
//!
//! Why one thread: the tasks share durability resources (staging dir, the
//! lineage sidecar, the bucket keyspace) with no locks between them. As
//! detached threads, an interval tick could overlap the shutdown tick and
//! even sweep away the other's staged dump. Here exactly one thread ever
//! starts a task or a final flush after boot, so writers cannot overlap.
//!
//! Shutdown protocol: the watch loop asks the reactor to stop as soon as it
//! decides to shut down. The stop token is monotonic — never cleared (the
//! process stop flag is consumed by `take_stop`, so it cannot serve this
//! purpose) — so an in-flight tick aborts at its next check. [`Reactor::drain`]
//! then runs the final flushes on the same thread in task order (DB dump
//! before state push), bounded by a deadline; a stop request observed while
//! draining shortens that deadline.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use super::backup::tick as backup_tick;
use super::sync::{restore_bulk, sync_state, wait_for_rsa_key};
use super::{POLL, stopping};
use crate::config::{
    BACKUP_FIRST_DELAY, BACKUP_RUN_BUDGET, BULK_RESTORE_FIRST_DELAY, DbBackupConfig,
    SYNC_FIRST_DELAY, SYNC_RSA_WAIT, SYNC_TIMEOUT, SyncConfig,
};
use crate::util::log;

/// Monotonic maintenance lifecycle token. `stop` is set at most once and
/// never cleared: an in-flight abort closure keeps seeing it until the
/// process exits.
struct Token {
    /// Set once a shutdown drain is requested; never cleared.
    stop: AtomicBool,
    /// Set when a stop request arrives during the drain ("hurry up").
    forced: AtomicBool,
}

impl Token {
    /// An unset token: periodic work runs and no hurry-up is pending.
    fn new() -> Self {
        Self {
            stop: AtomicBool::new(false),
            forced: AtomicBool::new(false),
        }
    }

    /// Whether the shutdown drain has been requested (periodic runs abort).
    fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Whether a stop request arrived while draining ("hurry up").
    fn forced(&self) -> bool {
        self.forced.load(Ordering::SeqCst)
    }

    /// Request a drain; monotonic, so every later check observes it.
    fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Shorten the drain to the forced budget.
    fn force(&self) {
        self.forced.store(true, Ordering::SeqCst);
    }
}

/// Ceiling on the reactor's own drain escape. Compose's 180-second grace
/// starts at the stop signal, and child teardown (up to `TERM_GRACE` plus a
/// quiesce pass) runs before the drain; a stuck flush must be abandoned well
/// inside that window so this process exits before an orchestrator SIGKILL.
const DRAIN_HARD_CAP: Duration = Duration::from_secs(150);

/// Periodic invocation; the token is the run's abort source. The bool is
/// whether the task actually persisted (the value the reactor tracks).
type RunFn = Box<dyn Fn(&Token) -> bool + Send>;
/// Final invocation; the closure receives the deadline-based abort.
type FinishFn = Box<dyn Fn(&(dyn Fn() -> bool + Sync)) -> bool + Send>;

/// What the reactor remembers about one persistence task.
#[derive(Default)]
struct TaskStatus {
    /// Consecutive runs that did not persist; reset by a success.
    failures: usize,
    /// Unix seconds of the last successful run; 0 = none yet.
    last_success_unix: u64,
}

impl TaskStatus {
    /// Record one run's result and escalate a persistent failure without
    /// flooding the log: first failure, third, then every tenth.
    fn record(&mut self, name: &str, ok: bool) {
        if ok {
            if self.failures > 0 {
                log::info(&format!(
                    "maintenance: {name} recovered after {} failed run(s)",
                    self.failures
                ));
            }
            self.failures = 0;
            self.last_success_unix = unix_now();
            return;
        }
        self.failures = self.failures.saturating_add(1);
        if self.failures != 1 && self.failures != 3 && !self.failures.is_multiple_of(10) {
            return;
        }
        if self.last_success_unix == 0 {
            log::err(&format!(
                "maintenance: {name} has failed {} consecutive time(s); no successful \
                 run yet — check the S3 settings and the container log",
                self.failures
            ));
        } else {
            log::err(&format!(
                "maintenance: {name} has failed {} consecutive time(s); the last \
                 success was {} seconds ago — RPO is growing",
                self.failures,
                unix_now().saturating_sub(self.last_success_unix)
            ));
        }
    }
}

/// Unix seconds; 0 when the clock is unavailable (the status shows "never").
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One schedulable task: a periodic run (disabled when `cadence` is `None`)
/// plus an optional final flush at drain. Constructors capture their config;
/// both invocations stay cancellable.
pub(crate) struct Task {
    /// Task name used in drain-budget log lines.
    name: &'static str,
    /// Delay from reactor start to the first periodic run.
    first_delay: Duration,
    /// Period between runs; `None` means no periodic runs.
    cadence: Option<Duration>,
    /// Run exactly once at `first_delay`, then never again (the bulk
    /// restore). Ignored when `cadence` is set.
    once: bool,
    /// The periodic invocation.
    run: RunFn,
    /// The optional final flush at drain.
    finish: Option<FinishFn>,
    /// Last success / consecutive failures, updated by the scheduler.
    status: TaskStatus,
}

impl Task {
    /// The periodic DB backup. Callers pass it only for periodic configs
    /// (restore-only backup setups have no final dump either, as before).
    pub(crate) fn backup(cfg: DbBackupConfig) -> Self {
        let periodic = cfg.clone();
        Self {
            name: "db backup",
            first_delay: BACKUP_FIRST_DELAY,
            cadence: Some(cfg.interval),
            once: false,
            run: Box::new(move |token| {
                let deadline = Instant::now() + BACKUP_RUN_BUDGET;
                backup_tick(&periodic, || token.stopping() || Instant::now() >= deadline)
            }),
            finish: Some(Box::new(move |abort| backup_tick(&cfg, abort))),
            status: TaskStatus::default(),
        }
    }

    /// The one-shot after-start restore of user content (attachments and
    /// Sends). It runs before the first push, so a not-yet-restored file is
    /// not mistaken for a deletion. No final flush: shutdown must not start
    /// a potentially large pull.
    pub(crate) fn restore(cfg: SyncConfig) -> Self {
        Self {
            name: "state restore",
            first_delay: BULK_RESTORE_FIRST_DELAY,
            cadence: None,
            once: true,
            run: Box::new(move |token| {
                let ok = restore_bulk(&cfg, || token.stopping());
                if !ok {
                    log::err(
                        "state restore: user content is incomplete; pushes will not \
                         delete or replace the affected paths, and a later boot retries",
                    );
                }
                ok
            }),
            finish: None,
            status: TaskStatus::default(),
        }
    }

    /// The state push. A zero interval means "no periodic pushes" but keeps
    /// the shutdown flush, matching the pre-reactor behavior.
    pub(crate) fn sync(cfg: SyncConfig) -> Self {
        let periodic = cfg.clone();
        Self {
            name: "state sync",
            first_delay: SYNC_FIRST_DELAY,
            cadence: (!cfg.interval.is_zero()).then_some(cfg.interval),
            once: false,
            run: Box::new({
                // Only the first periodic push waits: the vault creates its
                // signing key during startup, and a redeploy before the push
                // would otherwise lose every session.
                let first = AtomicBool::new(true);
                move |token| {
                    if first.swap(false, Ordering::SeqCst)
                        && !wait_for_rsa_key(SYNC_RSA_WAIT, || token.stopping())
                        && !token.stopping()
                    {
                        log::info(
                            "state sync: the vault's signing key is not present yet; \
                             the first push continues without it",
                        );
                    }
                    sync_state(&periodic, || token.stopping())
                }
            }),
            finish: Some(Box::new(move |abort| sync_state(&cfg, abort))),
            status: TaskStatus::default(),
        }
    }
}

/// A command from the reactor owner to the scheduler thread.
enum Command {
    /// Final-flush budgets as durations: the deadlines are computed when
    /// the reactor actually enters the flush, so an in-flight tick that
    /// overran cannot pre-consume the flush's window.
    Drain {
        /// Total budget for the final flushes.
        budget: Duration,
        /// Budget once a hurry-up is observed.
        forced_budget: Duration,
    },
}

/// What the scheduler loop's wait on the command channel produced.
enum Wait {
    /// A command arrived.
    Command(Command),
    /// The timeout elapsed with no command.
    Timeout,
    /// The sender was dropped; the loop exits.
    Closed,
}

/// The reactor handle: owns the scheduler thread until [`Self::drain`].
pub struct Reactor {
    /// The monotonic lifecycle token shared with tasks and the drain loop.
    token: Arc<Token>,
    /// Sends the single drain command to the scheduler thread.
    tx: Sender<Command>,
    /// The scheduler thread; joined during drain unless it overruns.
    handle: std::thread::JoinHandle<()>,
}

impl Reactor {
    /// Start the reactor for the given tasks; `Ok(None)` when there is nothing
    /// to schedule. A thread that cannot start is a failed boot, not a degraded
    /// one: maintenance silently ceasing to exist is worse than refusing to run.
    #[cfg(test)]
    pub fn start(tasks: Vec<Task>) -> std::io::Result<Option<Self>> {
        Self::start_with_status(tasks, None)
    }

    /// [`Self::start`] with an optional 0600 status sidecar. The watch loop
    /// passes `/state/.maintenance-status`; tests omit it.
    pub fn start_with_status(
        tasks: Vec<Task>,
        status_path: Option<std::path::PathBuf>,
    ) -> std::io::Result<Option<Self>> {
        if tasks.is_empty() {
            return Ok(None);
        }
        let token = Arc::new(Token::new());
        let (tx, rx) = channel();
        let thread_token = Arc::clone(&token);
        let handle = std::thread::Builder::new()
            .name("maintenance".into())
            .spawn(move || run(tasks, rx, thread_token, status_path))?;
        Ok(Some(Self { token, tx, handle }))
    }

    /// Ask the reactor to stop scheduling periodic work. Monotonic; call it
    /// as soon as shutdown is decided so an in-flight tick aborts promptly.
    pub fn stop(&self) {
        self.token.request_stop();
    }

    /// Stop, wait for the in-flight tick, run the final flushes in task order,
    /// and join. `budget` bounds the flush and is shortened to `forced_budget`
    /// by a stop request observed while draining; a stuck S3 call is left behind.
    pub fn drain(self, budget: Duration, forced_budget: Duration) {
        self.drain_with(budget, forced_budget, stopping);
    }

    /// [`Self::drain`] with the hurry-up source injected (tests).
    fn drain_with(self, budget: Duration, forced_budget: Duration, hurry: impl Fn() -> bool) {
        self.token.request_stop();
        let _ = self.tx.send(Command::Drain {
            budget,
            forced_budget,
        });
        // The wait bound leaves room for the in-flight tick, the flush's
        // whole budget, and one stuck S3 call. A hurry-up observed while
        // draining bounds the wait from that moment instead, so a second
        // stop signal actually shortens the shutdown. Cap it below the
        // orchestrator's grace: child teardown already consumed part of
        // that window, and the supervisor must exit before a SIGKILL.
        let hard_stop = Instant::now() + (budget + SYNC_TIMEOUT).min(DRAIN_HARD_CAP);
        let mut forced_at: Option<Instant> = None;
        loop {
            if self.handle.is_finished() {
                break;
            }
            if hurry() {
                self.token.force();
            }
            if self.token.forced() && forced_at.is_none() {
                forced_at = Some(Instant::now());
            }
            let bound = match forced_at {
                Some(at) => at + (forced_budget + SYNC_TIMEOUT).min(DRAIN_HARD_CAP),
                None => hard_stop,
            };
            if Instant::now() >= bound {
                log::err("maintenance: still draining at the hard deadline; exiting anyway");
                return; // dropping the handle detaches a stuck thread
            }
            std::thread::sleep(POLL);
        }
        if self.handle.join().is_err() {
            log::err("maintenance: thread panicked during drain");
        }
    }
}

/// Scheduler loop: run each due task (sequentially, in declaration order),
/// then sleep until the earliest next due time or a drain command.
fn run(
    mut tasks: Vec<Task>,
    rx: Receiver<Command>,
    token: Arc<Token>,
    status_path: Option<std::path::PathBuf>,
) {
    let mut due: Vec<Option<Instant>> = tasks
        .iter()
        .map(|task| {
            if task.cadence.is_none() && !task.once {
                return None;
            }
            Instant::now().checked_add(task.first_delay)
        })
        .collect();
    loop {
        let now = Instant::now();
        for (i, task) in tasks.iter_mut().enumerate() {
            if due[i].is_some_and(|at| now >= at) {
                due[i] = if task.once {
                    None
                } else {
                    task.cadence.and_then(|c| Instant::now().checked_add(c))
                };
                // A stop already observed means a drain is coming: never
                // start new periodic work after it.
                if token.stopping() {
                    continue;
                }
                let ok = (task.run)(&token);
                task.status.record(task.name, ok);
            }
        }
        write_status(status_path.as_deref(), &tasks);
        let next = due.iter().flatten().min().copied();
        let timeout = next.map(|at| at.saturating_duration_since(Instant::now()));
        match wait_for_command(&rx, timeout) {
            Wait::Command(Command::Drain {
                budget,
                forced_budget,
            }) => {
                flush(&mut tasks, budget, forced_budget, &token);
                write_status(status_path.as_deref(), &tasks);
                return;
            }
            Wait::Timeout => {}
            Wait::Closed => return,
        }
    }
}

/// Receive the next command, waiting at most `timeout`; `None` waits forever.
fn wait_for_command(rx: &Receiver<Command>, timeout: Option<Duration>) -> Wait {
    match timeout {
        Some(t) => match rx.recv_timeout(t) {
            Ok(cmd) => Wait::Command(cmd),
            Err(RecvTimeoutError::Timeout) => Wait::Timeout,
            Err(RecvTimeoutError::Disconnected) => Wait::Closed,
        },
        None => match rx.recv() {
            Ok(cmd) => Wait::Command(cmd),
            Err(_) => Wait::Closed,
        },
    }
}

/// Run the final flushes in task order, sharing the remaining budget across
/// the tasks still due so one slow flush cannot starve the next; once the
/// deadline passes, later tasks are skipped rather than started.
fn flush(tasks: &mut [Task], budget: Duration, forced_budget: Duration, token: &Token) {
    // Budgets start here, when the flush actually runs: an in-flight
    // periodic tick that overran must not eat the final flush's window.
    let deadline = Instant::now() + budget;
    let forced_deadline = Instant::now() + forced_budget;
    let abort = || {
        Instant::now()
            >= if token.forced() {
                forced_deadline
            } else {
                deadline
            }
    };
    let mut remaining = tasks.iter().filter(|task| task.finish.is_some()).count();
    for task in tasks {
        if task.finish.is_none() {
            continue;
        }
        let now = Instant::now();
        let global = if token.forced() {
            forced_deadline
        } else {
            deadline
        };
        if now >= global {
            log::err(&format!(
                "maintenance: {} final flush skipped (persist budget exhausted)",
                task.name
            ));
            remaining = remaining.saturating_sub(1);
            continue;
        }
        // Share what is left across the tasks still to run, so one slow
        // flush cannot consume the whole budget and skip the next.
        let slots = u32::try_from(remaining.max(1)).unwrap_or(u32::MAX);
        let share = global.saturating_duration_since(now) / slots;
        let task_deadline = now + share;
        let task_abort = || abort() || Instant::now() >= task_deadline;
        if let Some(finish) = task.finish.as_ref() {
            let ok = finish(&task_abort);
            task.status.record(task.name, ok);
        }
        remaining = remaining.saturating_sub(1);
    }
}

/// Write the per-task persistence status sidecar (best-effort, 0600). The
/// health endpoint stays vault-only: persistence is optional, but a growing
/// RPO is now visible here and in the escalated log lines.
fn write_status(path: Option<&std::path::Path>, tasks: &[Task]) {
    let Some(path) = path else {
        return;
    };
    let mut text = String::new();
    for task in tasks {
        text.push_str(&format!(
            "{}\t{}\t{}\n",
            task.name, task.status.failures, task.status.last_success_unix
        ));
    }
    if let Err(e) = crate::util::fs::write_atomic(&path.to_string_lossy(), text.as_bytes(), 0o600) {
        log::err(&format!(
            "maintenance: cannot write the status sidecar ({e})"
        ));
    }
}

#[cfg(test)]
mod tests {
    //! Reactor scheduling and drain-budget tests.

    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A task whose periodic run blocks until the drain token is set, so
    /// the test can prove the monotonic stop reaches an in-flight run.
    fn counting_task(
        runs: Arc<AtomicUsize>,
        finals: Arc<AtomicUsize>,
        saw_stop: Arc<AtomicBool>,
    ) -> Task {
        Task {
            name: "test",
            first_delay: Duration::from_millis(10),
            cadence: Some(Duration::from_millis(10)),
            once: false,
            run: Box::new(move |token| {
                let give_up = Instant::now() + Duration::from_secs(3);
                while !token.stopping() && Instant::now() < give_up {
                    std::thread::sleep(Duration::from_millis(2));
                }
                saw_stop.store(token.stopping(), Ordering::SeqCst);
                runs.fetch_add(1, Ordering::SeqCst);
                true
            }),
            finish: Some(Box::new(move |abort| {
                assert!(!abort(), "a fresh budget must not abort the final flush");
                finals.fetch_add(1, Ordering::SeqCst);
                true
            })),
            status: TaskStatus::default(),
        }
    }

    /// Drain stops the in-flight tick (the monotonic token is observed),
    /// runs the final flush exactly once, and schedules nothing after.
    #[test]
    fn drain_stops_in_flight_work_and_flushes_once() {
        let runs = Arc::new(AtomicUsize::new(0));
        let finals = Arc::new(AtomicUsize::new(0));
        let saw_stop = Arc::new(AtomicBool::new(false));
        let reactor = Reactor::start(vec![counting_task(
            Arc::clone(&runs),
            Arc::clone(&finals),
            Arc::clone(&saw_stop),
        )])
        .expect("reactor starts")
        .expect("one task schedules a reactor");

        // Let the periodic run begin; it blocks on the token.
        std::thread::sleep(Duration::from_millis(50));
        reactor.drain(Duration::from_secs(2), Duration::from_millis(500));

        assert_eq!(runs.load(Ordering::SeqCst), 1, "one periodic run");
        assert!(
            saw_stop.load(Ordering::SeqCst),
            "the in-flight run must observe the monotonic stop"
        );
        assert_eq!(finals.load(Ordering::SeqCst), 1, "one final flush");
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(
            runs.load(Ordering::SeqCst),
            1,
            "nothing runs after the drain"
        );
    }

    /// The reactor's status is fed by the task's bool: consecutive failures
    /// accumulate, a success clears them, and the last success is stamped.
    #[test]
    fn status_tracks_failures_and_resets_on_success() {
        let mut status = TaskStatus::default();
        status.record("test", false);
        assert_eq!(status.failures, 1);
        assert_eq!(status.last_success_unix, 0);
        status.record("test", false);
        assert_eq!(status.failures, 2);
        status.record("test", true);
        assert_eq!(status.failures, 0);
        assert!(status.last_success_unix > 0);
        status.record("test", false);
        assert_eq!(status.failures, 1, "a failure after success starts over");
    }

    /// A one-shot task runs at its first delay and is never rescheduled: the
    /// bulk restore must not repeat on every reactor pass.
    #[test]
    fn a_once_task_runs_exactly_once() {
        let runs = Arc::new(AtomicUsize::new(0));
        let flag = Arc::clone(&runs);
        let reactor = Reactor::start(vec![Task {
            name: "once",
            first_delay: Duration::from_millis(10),
            cadence: None,
            once: true,
            run: Box::new(move |_| {
                flag.fetch_add(1, Ordering::SeqCst);
                true
            }),
            finish: None,
            status: TaskStatus::default(),
        }])
        .expect("reactor starts")
        .expect("one task schedules a reactor");

        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(runs.load(Ordering::SeqCst), 1, "the one-shot ran");
        reactor.drain(Duration::from_millis(200), Duration::from_millis(100));
        assert_eq!(runs.load(Ordering::SeqCst), 1, "and never ran again");
    }

    /// A task without a cadence never runs periodically but still flushes at
    /// shutdown (the zero-interval state sync).
    #[test]
    fn a_cadence_less_task_only_flushes() {
        let runs = Arc::new(AtomicUsize::new(0));
        let finals = Arc::new(AtomicUsize::new(0));
        let run_flag = Arc::clone(&runs);
        let finish_flag = Arc::clone(&finals);
        let reactor = Reactor::start(vec![Task {
            name: "final-only",
            first_delay: Duration::ZERO,
            cadence: None,
            once: false,
            run: Box::new(move |_| {
                run_flag.fetch_add(1, Ordering::SeqCst);
                true
            }),
            finish: Some(Box::new(move |_| {
                finish_flag.fetch_add(1, Ordering::SeqCst);
                true
            })),
            status: TaskStatus::default(),
        }])
        .expect("reactor starts")
        .expect("one task schedules a reactor");

        std::thread::sleep(Duration::from_millis(30));
        reactor.drain(Duration::from_secs(2), Duration::from_secs(1));
        assert_eq!(runs.load(Ordering::SeqCst), 0, "no periodic run");
        assert_eq!(finals.load(Ordering::SeqCst), 1, "shutdown flush ran");
    }

    /// One slow flush may not consume the whole drain budget: each task gets
    /// a share, so the state push still runs when a large DB dump overruns.
    #[test]
    fn a_slow_flush_does_not_starve_the_next() {
        let second_ran = Arc::new(AtomicBool::new(false));
        let ran = Arc::clone(&second_ran);
        let first = Task {
            name: "slow",
            first_delay: Duration::from_secs(3600),
            cadence: None,
            once: false,
            run: Box::new(|_| panic!("must not run periodically")),
            finish: Some(Box::new(|abort| {
                let give_up = Instant::now() + Duration::from_secs(5);
                while !abort() && Instant::now() < give_up {
                    std::thread::sleep(Duration::from_millis(2));
                }
                true
            })),
            status: TaskStatus::default(),
        };
        let second = Task {
            name: "next",
            first_delay: Duration::from_secs(3600),
            cadence: None,
            once: false,
            run: Box::new(|_| panic!("must not run periodically")),
            finish: Some(Box::new(move |abort| {
                assert!(!abort(), "the second task must get its own budget");
                ran.store(true, Ordering::SeqCst);
                true
            })),
            status: TaskStatus::default(),
        };
        Reactor::start(vec![first, second])
            .expect("reactor starts")
            .expect("one task schedules a reactor")
            .drain(Duration::from_millis(250), Duration::from_millis(120));
        assert!(
            second_ran.load(Ordering::SeqCst),
            "the second flush must not be starved"
        );
    }

    /// The final flush is deadline-bounded: a stuck finish must end at the
    /// budget, not run forever.
    #[test]
    fn final_flush_aborts_at_the_budget() {
        let saw_abort = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&saw_abort);
        let task = Task {
            name: "stuck",
            first_delay: Duration::from_secs(3600),
            cadence: Some(Duration::from_secs(3600)),
            once: false,
            run: Box::new(|_| panic!("must not run periodically")),
            finish: Some(Box::new(move |abort| {
                let give_up = Instant::now() + Duration::from_secs(5);
                while !abort() && Instant::now() < give_up {
                    std::thread::sleep(Duration::from_millis(2));
                }
                flag.store(abort(), Ordering::SeqCst);
                true
            })),
            status: TaskStatus::default(),
        };
        let start = Instant::now();
        Reactor::start(vec![task])
            .expect("reactor starts")
            .expect("one task schedules a reactor")
            .drain(Duration::from_millis(80), Duration::from_millis(40));
        assert!(
            saw_abort.load(Ordering::SeqCst),
            "the flush must see the budget abort"
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "bounded by the budget, took {:?}",
            start.elapsed()
        );
    }

    /// A hurry-up request observed while draining shortens the budget: the
    /// same stuck flush ends at the forced budget instead of the full one.
    #[test]
    fn a_hurry_up_shortens_the_flush_budget() {
        let elapsed_ms = Arc::new(AtomicUsize::new(0));
        let flag = Arc::clone(&elapsed_ms);
        let task = Task {
            name: "stuck",
            first_delay: Duration::from_secs(3600),
            cadence: Some(Duration::from_secs(3600)),
            once: false,
            run: Box::new(|_| panic!("must not run periodically")),
            finish: Some(Box::new(move |abort| {
                let start = Instant::now();
                while !abort() && start.elapsed() < Duration::from_secs(10) {
                    std::thread::sleep(Duration::from_millis(2));
                }
                flag.store(start.elapsed().as_millis() as usize, Ordering::SeqCst);
                true
            })),
            status: TaskStatus::default(),
        };
        Reactor::start(vec![task])
            .expect("reactor starts")
            .expect("one task schedules a reactor")
            // Full budget 10s would dominate the test; the hurry-up must end
            // the flush at the forced 60ms instead.
            .drain_with(Duration::from_secs(10), Duration::from_millis(60), || true);
        let elapsed = Duration::from_millis(elapsed_ms.load(Ordering::SeqCst) as u64);
        assert!(
            elapsed < Duration::from_secs(3),
            "the forced budget must shorten the flush, took {elapsed:?}"
        );
    }
}
