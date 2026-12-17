//! Process supervision port: bounded spawn, wait with timeout, and signals.
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub groups: Vec<u32>,
    pub stdout_path: Option<PathBuf>,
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

pub trait ChildProcess: Send {
    fn pid(&self) -> u32;
    /// Wait up to timeout; an exited verdict is cached and returned again.
    fn wait(&mut self, timeout: Duration) -> WaitOutcome;
    /// Signal the child's process group.
    fn signal(&mut self, signal: Signal) -> Result<(), String>;
}

pub trait ProcessHost: Send + Sync {
    fn spawn(&self, spec: &ProcessSpec) -> Result<Box<dyn ChildProcess>, String>;
}
