//! Linux process host: process-group children, explicit env, no_new_privs,
//! credential drop, and timeout/cached waits backed by a watcher thread.
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use nix::libc;
use wh_domain::process::{ChildProcess, ExitStatus, ProcessHost, ProcessSpec, Signal, WaitOutcome};

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemProcessHost;

type SharedStatus = Arc<(Mutex<Option<Result<ExitStatus, String>>>, Condvar)>;

struct SystemChild {
    pid: u32,
    status: SharedStatus,
}

impl ProcessHost for SystemProcessHost {
    fn spawn(&self, spec: &ProcessSpec) -> Result<Box<dyn ChildProcess>, String> {
        let mut command = Command::new(&spec.program);
        command.args(&spec.args);
        command.env_clear();
        for (key, value) in &spec.env {
            command.env(key, value);
        }
        command.stdin(Stdio::null());
        if let Some(path) = &spec.stdout_path {
            let file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| format!("cannot open stdout capture: {e}"))?;
            command.stdout(Stdio::from(file));
        }
        let pre = spec.clone();
        unsafe {
            command.pre_exec(move || pre_exec_setup(&pre));
        }
        let mut child = command
            .spawn()
            .map_err(|e| format!("cannot spawn process: {e}"))?;
        let pid = child.id();
        let shared: SharedStatus = Arc::new((Mutex::new(None), Condvar::new()));
        let watcher_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name(format!("wh-child-{pid}"))
            .spawn(move || {
                let result = child
                    .wait()
                    .map(|status| ExitStatus {
                        code: status.code(),
                        signal: status.signal(),
                    })
                    .map_err(|e| format!("wait failed: {e}"));
                let (lock, cv) = &*watcher_shared;
                let mut slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
                *slot = Some(result);
                cv.notify_all();
            })
            .map_err(|e| format!("cannot start child watcher: {e}"))?;
        Ok(Box::new(SystemChild {
            pid,
            status: shared,
        }))
    }
}

fn pre_exec_setup(spec: &ProcessSpec) -> std::io::Result<()> {
    if unsafe { libc::setpgid(0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // The supervisor blocks stop signals for its signalfd; children must not
    // inherit that mask.
    let mut empty: libc::sigset_t = unsafe { std::mem::zeroed() };
    if unsafe { libc::sigemptyset(&mut empty) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let rc = unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut()) };
    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(rc));
    }
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if !spec.groups.is_empty() {
        let groups: Vec<libc::gid_t> = spec.groups.iter().copied().collect();
        if unsafe { libc::setgroups(groups.len(), groups.as_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if let Some(gid) = spec.gid
        && unsafe { libc::setgid(gid) } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    if let Some(uid) = spec.uid
        && unsafe { libc::setuid(uid) } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

impl ChildProcess for SystemChild {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn wait(&mut self, timeout: Duration) -> WaitOutcome {
        let (lock, cv) = &*self.status;
        let mut slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(result) = slot.as_ref() {
            return wait_outcome(result);
        }
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return WaitOutcome::TimedOut;
            }
            let (guard, result) = cv
                .wait_timeout(slot, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            slot = guard;
            if let Some(result) = slot.as_ref() {
                return wait_outcome(result);
            }
            if result.timed_out() {
                return WaitOutcome::TimedOut;
            }
        }
    }

    fn signal(&mut self, signal: Signal) -> Result<(), String> {
        let signum = match signal {
            Signal::Term => libc::SIGTERM,
            Signal::Kill => libc::SIGKILL,
            Signal::Hup => libc::SIGHUP,
            Signal::Int => libc::SIGINT,
            Signal::Quit => libc::SIGQUIT,
        };
        let rc = unsafe { libc::kill(-(self.pid as i32), signum) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error().to_string())
        }
    }
}

fn wait_outcome(result: &Result<ExitStatus, String>) -> WaitOutcome {
    match result {
        Ok(status) => WaitOutcome::Exited(*status),
        Err(err) => WaitOutcome::Failed(err.clone()),
    }
}
