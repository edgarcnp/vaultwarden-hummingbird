//! One-shot healthcheck mode: probe the gate chain on loopback.
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::probe::{PROBE_TIMEOUT, get_alive};

const HEALTHCHECK_TIMEOUT: Duration = Duration::from_secs(6);
const POLL: Duration = Duration::from_millis(100);

pub fn healthcheck(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    healthcheck_until(
        SocketAddr::from(([127, 0, 0, 1], port)),
        HEALTHCHECK_TIMEOUT,
    )
}

pub fn healthcheck_until(addr: SocketAddr, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        if get_alive(addr, remaining.min(PROBE_TIMEOUT)) {
            return true;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        std::thread::sleep(POLL.min(left));
    }
}
