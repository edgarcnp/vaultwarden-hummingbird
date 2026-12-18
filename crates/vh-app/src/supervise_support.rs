//! Bounded helpers and shared timing for supervisor boot and shutdown.
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use vh_domain::config::Settings;
use vh_domain::ctx::Cancel;
use vh_domain::paths::Layout;
use vh_domain::process::{ChildProcess, ProcessHost, Signal, WaitOutcome};
use vh_platform::fs;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
const KILL_GRACE: Duration = Duration::from_secs(2);

#[derive(Clone, Debug)]
pub struct Timeouts {
    pub daemon_wait: Duration,
    pub auth: Duration,
    pub serve: Duration,
    pub serve_retry_delay: Duration,
    pub term_grace: Duration,
    pub kill_grace: Duration,
    pub persist: Duration,
    pub forced_persist: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            daemon_wait: Duration::from_secs(30),
            auth: Duration::from_secs(90),
            serve: Duration::from_secs(30),
            serve_retry_delay: Duration::from_millis(500),
            term_grace: Duration::from_secs(10),
            kill_grace: Duration::from_secs(5),
            persist: Duration::from_secs(120),
            forced_persist: Duration::from_secs(15),
        }
    }
}

pub struct TempFile(PathBuf);

impl TempFile {
    pub fn new(path: PathBuf) -> Self {
        Self(path)
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub enum StagedKey {
    Ready(TempFile),
    Absent,
    Failed,
}

pub fn stage_path(layout: &Layout, prefix: &str) -> Result<PathBuf, String> {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(layout
        .staging_dir()
        .join(format!("{prefix}-{}-{seq}", std::process::id())))
}

pub fn stage_authkey(settings: &Settings) -> StagedKey {
    let Some(key) = settings.tailscale().authkey() else {
        return StagedKey::Absent;
    };
    let path = match stage_path(settings.layout(), "ts-authkey") {
        Ok(path) => path,
        Err(e) => {
            log(&format!("cannot stage auth key: {e}"));
            return StagedKey::Failed;
        }
    };
    match fs::write_atomic(&path, key.as_bytes(), 0o600) {
        Ok(()) => StagedKey::Ready(TempFile::new(path)),
        Err(e) => {
            // Only the I/O error is logged, never the staged key bytes.
            log(&format!("cannot stage auth key: {e}"));
            StagedKey::Failed
        }
    }
}

pub fn prepare_layout(layout: &Layout) -> Result<(), String> {
    fs::ensure_dir(layout.state_root(), 0o710).map_err(|e| e.to_string())?;
    fs::ensure_dir(&layout.control_dir(), 0o700).map_err(|e| e.to_string())?;
    fs::ensure_dir(&layout.sidecars_dir(), 0o700).map_err(|e| e.to_string())?;
    fs::ensure_dir(&layout.staging_dir(), 0o700).map_err(|e| e.to_string())?;
    fs::ensure_dir(&layout.node_dir(), 0o700).map_err(|e| e.to_string())?;
    fs::ensure_dir(layout.data_root(), 0o770).map_err(|e| e.to_string())?;
    sweep_staging(layout)
}

fn sweep_staging(layout: &Layout) -> Result<(), String> {
    let dir = layout.staging_dir();
    let entries = std::fs::read_dir(&dir)
        .map_err(|e| format!("cannot read staging directory {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read staging entry: {e}"))?;
        let file_type = entry
            .file_type()
            .map_err(|e| format!("cannot inspect staging entry: {e}"))?;
        if file_type.is_dir() {
            return Err(format!(
                "unexpected directory in staging: {}",
                entry.path().display()
            ));
        }
        std::fs::remove_file(entry.path())
            .map_err(|e| format!("cannot remove stale staging file: {e}"))?;
    }
    Ok(())
}

/// Start a watcher for a freshly spawned child; on failure kill and reap the
/// child instead of leaking a running process.
pub fn start_watcher_or_kill(
    child: &Arc<dyn ChildProcess>,
    spawn_watcher: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    spawn_watcher().inspect_err(|_| {
        let _ = child.signal(Signal::Kill);
        let _ = child.wait(KILL_GRACE);
    })
}

pub fn wait_socket(
    path: &Path,
    timeout: Duration,
    cancel: &Cancel,
    child_exited: &AtomicBool,
) -> bool {
    let deadline = Instant::now().checked_add(timeout);
    loop {
        if cancel.is_cancelled() || child_exited.load(Ordering::SeqCst) {
            return false;
        }
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            return true;
        }
        let left = match deadline {
            Some(deadline) => deadline.saturating_duration_since(Instant::now()),
            None => Duration::from_millis(50),
        };
        if left.is_zero() {
            return false;
        }
        std::thread::sleep(left.min(Duration::from_millis(50)));
    }
}

pub fn run_bounded(
    host: &dyn ProcessHost,
    spec: &vh_domain::process::ProcessSpec,
    timeout: Duration,
    cancel: &Cancel,
) -> bool {
    run_bounded_with_kill_grace(host, spec, timeout, cancel, KILL_GRACE)
}

fn run_bounded_with_kill_grace(
    host: &dyn ProcessHost,
    spec: &vh_domain::process::ProcessSpec,
    timeout: Duration,
    cancel: &Cancel,
    kill_grace: Duration,
) -> bool {
    let Ok(child) = host.spawn(spec) else {
        return false;
    };
    let deadline = Instant::now().checked_add(timeout);
    loop {
        let left = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        if cancel.is_cancelled() || left.is_some_and(|left| left.is_zero()) {
            terminate_child(child.as_ref(), kill_grace);
            return false;
        }
        let slice = left
            .map(|left| left.min(Duration::from_millis(100)))
            .unwrap_or(Duration::from_millis(100));
        match child.wait(slice) {
            WaitOutcome::Exited(status) => return status.success(),
            WaitOutcome::TimedOut => continue,
            WaitOutcome::Failed(_) => {
                terminate_child(child.as_ref(), kill_grace);
                return false;
            }
        }
    }
}

fn terminate_child(child: &dyn ChildProcess, kill_grace: Duration) {
    let _ = child.signal(Signal::Kill);
    let _ = child.wait(kill_grace);
}

pub fn run_bounded_capture(
    host: &dyn ProcessHost,
    spec: &vh_domain::process::ProcessSpec,
    timeout: Duration,
    cancel: &Cancel,
) -> Option<String> {
    let out_path = spec.stdout_path.clone()?;
    if !run_bounded(host, spec, timeout, cancel) {
        return None;
    }
    let bytes = fs::read_capped(&out_path, 16 * 1024 * 1024).ok()?;
    String::from_utf8(bytes).ok()
}

pub fn status_code(status: &WaitOutcome) -> i32 {
    match status {
        WaitOutcome::Exited(exit) => exit.code.unwrap_or(1),
        WaitOutcome::Failed(_) | WaitOutcome::TimedOut => 1,
    }
}

pub fn log(msg: &str) {
    eprintln!("supervisor: {msg}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use vh_domain::process::{ExitStatus, ProcessSpec};

    struct FakeChild {
        outcome: WaitOutcome,
        signals: Arc<Mutex<Vec<Signal>>>,
        waits: Arc<AtomicUsize>,
    }

    impl ChildProcess for FakeChild {
        fn pid(&self) -> u32 {
            1
        }
        fn wait(&self, _timeout: Duration) -> WaitOutcome {
            self.waits.fetch_add(1, Ordering::SeqCst);
            self.outcome.clone()
        }
        fn signal(&self, signal: Signal) -> Result<(), String> {
            self.signals.lock().unwrap().push(signal);
            Ok(())
        }
    }

    struct FakeHost {
        outcome: WaitOutcome,
        signals: Arc<Mutex<Vec<Signal>>>,
        waits: Arc<AtomicUsize>,
    }

    impl ProcessHost for FakeHost {
        fn spawn(&self, _spec: &ProcessSpec) -> Result<Box<dyn ChildProcess>, String> {
            Ok(Box::new(FakeChild {
                outcome: self.outcome.clone(),
                signals: Arc::clone(&self.signals),
                waits: Arc::clone(&self.waits),
            }))
        }
    }

    fn spec() -> ProcessSpec {
        ProcessSpec {
            program: "fake".into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            fs_allow: Vec::new(),
            stdout_path: None,
            landlock_abi8_fallback: false,
            deny_unix_sockets: false,
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vh-support-{name}-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn watcher_spawn_failure_kills_and_reaps_the_child() {
        let signals = Arc::new(Mutex::new(Vec::new()));
        let waits = Arc::new(AtomicUsize::new(0));
        let child: Arc<dyn ChildProcess> = Arc::new(FakeChild {
            outcome: WaitOutcome::Exited(ExitStatus {
                code: None,
                signal: Some(9),
            }),
            signals: Arc::clone(&signals),
            waits: Arc::clone(&waits),
        });
        let error = start_watcher_or_kill(&child, || Err("cannot start watcher".into()))
            .expect_err("must fail");
        assert!(error.contains("cannot start watcher"));
        assert_eq!(*signals.lock().unwrap(), vec![Signal::Kill]);
        assert_eq!(waits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn run_bounded_kills_when_wait_reports_failure() {
        let signals = Arc::new(Mutex::new(Vec::new()));
        let waits = Arc::new(AtomicUsize::new(0));
        let host = FakeHost {
            outcome: WaitOutcome::Failed("wait failed".into()),
            signals: Arc::clone(&signals),
            waits: Arc::clone(&waits),
        };
        assert!(!run_bounded(
            &host,
            &spec(),
            Duration::from_secs(1),
            &Cancel::new()
        ));
        assert_eq!(*signals.lock().unwrap(), vec![Signal::Kill]);
        assert_eq!(
            waits.load(Ordering::SeqCst),
            2,
            "wait failed then kill wait"
        );
    }

    #[test]
    fn kill_wait_is_bounded_when_child_never_reports_exit() {
        let signals = Arc::new(Mutex::new(Vec::new()));
        let waits = Arc::new(AtomicUsize::new(0));
        let host = FakeHost {
            outcome: WaitOutcome::Failed("still broken".into()),
            signals: Arc::clone(&signals),
            waits: Arc::clone(&waits),
        };
        let start = Instant::now();
        assert!(!run_bounded_with_kill_grace(
            &host,
            &spec(),
            Duration::from_secs(5),
            &Cancel::new(),
            Duration::from_millis(30),
        ));
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "kill wait must be bounded, took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn wait_socket_aborts_when_the_child_exits_early() {
        let root = scratch("socket-exit");
        let path = root.join("missing.sock");
        let exited = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&exited);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            flag.store(true, Ordering::SeqCst);
        });
        let start = Instant::now();
        assert!(!wait_socket(
            &path,
            Duration::from_secs(5),
            &Cancel::new(),
            &exited
        ));
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "wait_socket kept waiting after child exit: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn prepare_layout_sweeps_stale_staging_files_without_following_symlinks() {
        let root = scratch("sweep");
        let layout = Layout::new(root.join("data"), root.join("state"));
        let staging = layout.staging_dir();
        std::fs::create_dir_all(&staging).unwrap();
        let stale = staging.join("dump-stale.sqlite3");
        std::fs::write(&stale, b"old").unwrap();
        let outside = root.join("outside.txt");
        std::fs::write(&outside, b"keep").unwrap();
        let link = staging.join("ts-authkey-stale");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        prepare_layout(&layout).expect("prepare");
        assert!(!stale.exists(), "stale file must be swept");
        assert!(!link.exists(), "stale symlink must be removed");
        assert!(outside.exists(), "symlink target must be untouched");
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep");

        std::fs::create_dir(staging.join("unexpected-dir")).unwrap();
        assert!(
            prepare_layout(&layout).is_err(),
            "unexpected staging directory must fail closed"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
