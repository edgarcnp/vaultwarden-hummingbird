//! TTL-cached liveness verdict with single-flight probing.
use std::net::SocketAddr;
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::probe::get_alive;

struct State {
    verdict: Option<(Instant, bool)>,
    in_flight: bool,
}

pub(super) struct Liveness {
    vault: Option<SocketAddr>,
    ttl: Duration,
    probe_timeout: Duration,
    state: Mutex<State>,
    ready: Condvar,
}

impl Liveness {
    pub(super) fn new(vault: Option<SocketAddr>, ttl: Duration, probe_timeout: Duration) -> Self {
        Self {
            vault,
            ttl,
            probe_timeout,
            state: Mutex::new(State {
                verdict: None,
                in_flight: false,
            }),
            ready: Condvar::new(),
        }
    }

    pub(super) fn alive(&self) -> bool {
        self.acquire(|| {
            self.vault
                .is_some_and(|addr| get_alive(addr, self.probe_timeout))
        })
    }

    fn acquire<F: FnOnce() -> bool>(&self, probe: F) -> bool {
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                if let Some((at, ok)) = state.verdict
                    && at.elapsed() < self.ttl
                {
                    return ok;
                }
                if state.in_flight {
                    state = self
                        .ready
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                    continue;
                }
                state.in_flight = true;
                break;
            }
        }
        let mut flight = FlightGuard {
            liveness: self,
            active: true,
        };
        let ok = probe();
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.verdict = Some((Instant::now(), ok));
            state.in_flight = false;
            self.ready.notify_all();
        }
        flight.active = false;
        ok
    }
}

struct FlightGuard<'a> {
    liveness: &'a Liveness,
    active: bool,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut state = self
            .liveness
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.in_flight = false;
        self.liveness.ready.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_during_probe_releases_the_in_flight_slot() {
        let liveness = Liveness::new(None, Duration::from_secs(1), Duration::from_millis(50));
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            liveness.acquire(|| panic!("probe panic"));
        }));
        assert!(panicked.is_err());
        {
            let state = liveness.state.lock().unwrap();
            assert!(!state.in_flight, "panic must clear in_flight");
            assert!(state.verdict.is_none());
        }
        assert!(!liveness.alive());
    }
}
