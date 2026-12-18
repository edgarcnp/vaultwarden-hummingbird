//! Linux process host: process-group children, explicit env, no_new_privs,
//! per-child Landlock filesystem allowlists, and timeout/cached waits backed
//! by a watcher thread.
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use nix::libc;
use vh_domain::process::{ChildProcess, ExitStatus, ProcessHost, ProcessSpec, Signal, WaitOutcome};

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
        let ruleset = crate::landlock::prepare(&spec.fs_allow, spec.landlock_abi8_fallback)
            .map_err(|e| format!("cannot enforce filesystem allowlist: {e}"))?;
        let ruleset_fd = ruleset.fd();
        let proc_self_access = ruleset.proc_self_access();
        let deny_unix_sockets = spec.deny_unix_sockets;
        unsafe {
            command
                .pre_exec(move || pre_exec_setup(ruleset_fd, proc_self_access, deny_unix_sockets));
        }
        let child = command
            .spawn()
            .map_err(|e| format!("cannot spawn process: {e}"))?;
        drop(ruleset);
        let pid = child.id();
        // The watcher uses waitid/waitpid on the PID directly; the Child handle
        // only owns stdio descriptors, so release it without reaping.
        drop(child);
        let shared: SharedStatus = Arc::new((Mutex::new(None), Condvar::new()));
        let watcher_shared = Arc::clone(&shared);
        match std::thread::Builder::new()
            .name(format!("vh-child-{pid}"))
            .spawn(move || watch_child(pid, watcher_shared))
        {
            Ok(_) => Ok(Box::new(SystemChild {
                pid,
                status: shared,
            })),
            Err(e) => {
                let _ = unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
                reap_child(pid);
                Err(format!("cannot start child watcher: {e}"))
            }
        }
    }
}

fn pre_exec_setup(
    ruleset_fd: i32,
    proc_self_access: u64,
    deny_unix_sockets: bool,
) -> std::io::Result<()> {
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
    unsafe { crate::landlock::restrict_in_child(ruleset_fd, proc_self_access)? };
    if deny_unix_sockets {
        crate::seccomp::deny_unix_sockets()?;
    }
    Ok(())
}

impl ChildProcess for SystemChild {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn wait(&self, timeout: Duration) -> WaitOutcome {
        let (lock, cv) = &*self.status;
        let mut slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(result) = slot.as_ref() {
            return wait_outcome(result);
        }
        let start = Instant::now();
        loop {
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return WaitOutcome::TimedOut;
            }
            let slice = remaining.min(Duration::from_secs(3600));
            let (guard, _) = cv
                .wait_timeout(slot, slice)
                .unwrap_or_else(PoisonError::into_inner);
            slot = guard;
            if let Some(result) = slot.as_ref() {
                return wait_outcome(result);
            }
        }
    }

    fn signal(&self, signal: Signal) -> Result<(), String> {
        let signum = match signal {
            Signal::Term => libc::SIGTERM,
            Signal::Kill => libc::SIGKILL,
            Signal::Hup => libc::SIGHUP,
            Signal::Int => libc::SIGINT,
            Signal::Quit => libc::SIGQUIT,
        };
        let (lock, _) = &*self.status;
        let slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
        // The watcher publishes exit status before reaping, so a None slot
        // means the PID cannot have been reused yet while we hold the lock.
        if slot.is_some() {
            return Ok(());
        }
        let rc = unsafe { libc::kill(-(self.pid as i32), signum) };
        if rc == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(())
        } else {
            Err(error.to_string())
        }
    }
}

fn watch_child(pid: u32, shared: SharedStatus) {
    let result = wait_child_exit(pid);
    {
        let (lock, cv) = &*shared;
        let mut slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
        *slot = Some(result);
        cv.notify_all();
    }
    // Reap only after publishing the status; until then signaling cannot race
    // with PID/PGID reuse. Any later signal observes the published status.
    reap_child(pid);
}

fn wait_child_exit(pid: u32) -> Result<ExitStatus, String> {
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            let status = unsafe { info.si_status() };
            if info.si_code == libc::CLD_EXITED {
                return Ok(ExitStatus {
                    code: Some(status),
                    signal: None,
                });
            }
            return Ok(ExitStatus {
                code: None,
                signal: Some(status),
            });
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(format!("waitid failed: {error}"));
    }
}

fn reap_child(pid: u32) {
    loop {
        let mut status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
        if rc == pid as libc::pid_t {
            return;
        }
        if rc == -1 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
        }
        return;
    }
}

fn wait_outcome(result: &Result<ExitStatus, String>) -> WaitOutcome {
    match result {
        Ok(status) => WaitOutcome::Exited(*status),
        Err(err) => WaitOutcome::Failed(err.clone()),
    }
}
