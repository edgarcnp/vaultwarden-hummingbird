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
            drop(state);
            let ok = self
                .vault
                .is_some_and(|addr| get_alive(addr, self.probe_timeout));
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.verdict = Some((Instant::now(), ok));
            state.in_flight = false;
            self.ready.notify_all();
            return ok;
        }
    }
}
