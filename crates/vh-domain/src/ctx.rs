//! Explicit run context: one cancellation source and optional deadline
//! passed to every operation instead of ad hoc abort closures.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Shared cancellation flag. Cancellation is sticky.
#[derive(Clone, Debug, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Work was refused by cancellation or by its deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("operation was cancelled")
    }
}

impl std::error::Error for Cancelled {}

/// Deadline plus cancellation shared by one operation tree.
#[derive(Clone, Debug)]
pub struct Ctx {
    deadline: Option<Instant>,
    cancel: Cancel,
}

impl Ctx {
    /// An unbounded context sharing the given cancellation token.
    pub fn unbounded(cancel: Cancel) -> Self {
        Self {
            deadline: None,
            cancel,
        }
    }

    /// A context bounded by an absolute monotonic deadline.
    pub fn at(deadline: Instant, cancel: Cancel) -> Self {
        Self {
            deadline: Some(deadline),
            cancel,
        }
    }

    /// A context bounded by a duration from now.
    pub fn timeout(duration: Duration, cancel: Cancel) -> Self {
        Self::at(Instant::now() + duration, cancel)
    }

    /// A context with the smaller of this deadline and the new duration.
    pub fn with_timeout(&self, duration: Duration) -> Self {
        let candidate = Instant::now() + duration;
        let deadline = Some(match self.deadline {
            Some(existing) => existing.min(candidate),
            None => candidate,
        });
        Self {
            deadline,
            cancel: self.cancel.clone(),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Remaining time, or None when unbounded.
    pub fn remaining(&self) -> Option<Duration> {
        let deadline = self.deadline?;
        Some(deadline.saturating_duration_since(Instant::now()))
    }

    /// Fail closed if cancelled or past the deadline.
    pub fn check(&self) -> Result<(), Cancelled> {
        if self.cancel.is_cancelled() {
            return Err(Cancelled);
        }
        if let Some(deadline) = self.deadline
            && Instant::now() >= deadline
        {
            return Err(Cancelled);
        }
        Ok(())
    }

    /// The inner cancellation token.
    pub fn cancel_token(&self) -> Cancel {
        self.cancel.clone()
    }
}
