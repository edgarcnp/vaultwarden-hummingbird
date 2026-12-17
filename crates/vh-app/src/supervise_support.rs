//! Bounded helpers and shared timing for supervisor boot and shutdown.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use vh_domain::config::Settings;
use vh_domain::ctx::Cancel;
use vh_domain::paths::Layout;
use vh_domain::process::{ProcessHost, WaitOutcome};
use vh_platform::fs;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
    Failed(String),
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
        Err(e) => return StagedKey::Failed(e),
    };
    match fs::write_atomic(&path, key.as_bytes(), 0o600) {
        Ok(()) => StagedKey::Ready(TempFile::new(path)),
        Err(e) => StagedKey::Failed(e.to_string()),
    }
}

pub fn prepare_layout(layout: &Layout) -> Result<(), String> {
    fs::ensure_dir(layout.state_root(), 0o710).map_err(|e| e.to_string())?;
    fs::ensure_dir(&layout.control_dir(), 0o700).map_err(|e| e.to_string())?;
    fs::ensure_dir(&layout.sidecars_dir(), 0o700).map_err(|e| e.to_string())?;
    fs::ensure_dir(&layout.staging_dir(), 0o700).map_err(|e| e.to_string())?;
    fs::ensure_dir(&layout.node_dir(), 0o700).map_err(|e| e.to_string())?;
    fs::ensure_dir(layout.data_root(), 0o770).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn wait_socket(path: &Path, timeout: Duration, cancel: &Cancel) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if cancel.is_cancelled() {
            return false;
        }
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            return true;
        }
        let left = deadline.saturating_duration_since(Instant::now());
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
    let Ok(child) = host.spawn(spec) else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || cancel.is_cancelled() {
            let _ = child.signal(vh_domain::process::Signal::Kill);
            let _ = child.wait(Duration::from_millis(200));
            return false;
        }
        match child.wait(left.min(Duration::from_millis(100))) {
            WaitOutcome::Exited(status) => return status.success(),
            WaitOutcome::TimedOut => continue,
            WaitOutcome::Failed(_) => return false,
        }
    }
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

pub fn log_outcome<T: std::fmt::Debug>(task: &str, outcome: &T) {
    log(&format!("{task}: {outcome:?}"));
}
