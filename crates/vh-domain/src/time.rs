//! Wall-clock time as integer Unix seconds.

use std::fmt;
use std::time::Duration;

/// Seconds since the Unix epoch (UTC).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(u64);

impl Timestamp {
    pub const ZERO: Self = Self(0);

    pub const fn from_unix(seconds: u64) -> Self {
        Self(seconds)
    }

    pub const fn as_unix(self) -> u64 {
        self.0
    }

    /// Saturating add; used for grace and retention deadlines.
    pub fn plus(self, duration: Duration) -> Self {
        let secs = duration.as_secs();
        Self(self.0.saturating_add(secs))
    }

    /// Elapsed time if self is later than earlier.
    pub fn since(self, earlier: Self) -> Option<Duration> {
        self.0.checked_sub(earlier.0).map(Duration::from_secs)
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Wall-clock port. Implementations must only report wall time here;
/// elapsed durations use a monotonic instant instead.
pub trait Clock: Send + Sync {
    fn now(&self) -> Timestamp;
}
