//! Process supervision port: bounded spawn, wait with timeout, and signals.
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsAccess {
    ReadOnly,
    ReadWrite,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathAllow {
    pub path: PathBuf,
    pub access: FsAccess,
}

impl PathAllow {
    pub fn read(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            access: FsAccess::ReadOnly,
        }
    }

    pub fn read_write(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            access: FsAccess::ReadWrite,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub fs_allow: Vec<PathAllow>,
    pub stdout_path: Option<PathBuf>,
    /// Permit the explicit Landlock ABI 8 fallback for this child.
    pub landlock_abi8_fallback: bool,
    /// Apply the seccomp fallback filter denying AF_UNIX sockets except
    /// Tokio's internal stream socketpair, plus io_uring setup.
    pub deny_unix_sockets: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    Term,
    Kill,
    Hup,
    Int,
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitStatus {
    pub code: Option<i32>,
    pub signal: Option<i32>,
}

impl ExitStatus {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WaitOutcome {
    Exited(ExitStatus),
    TimedOut,
    Failed(String),
}

pub trait ChildProcess: Send + Sync {
    fn pid(&self) -> u32;
    /// Wait up to timeout; an exited verdict is cached and returned again.
    fn wait(&self, timeout: Duration) -> WaitOutcome;
    /// Signal the child's process group.
    fn signal(&self, signal: Signal) -> Result<(), String>;
}

pub trait ProcessHost: Send + Sync {
    fn spawn(&self, spec: &ProcessSpec) -> Result<Box<dyn ChildProcess>, String>;
}
