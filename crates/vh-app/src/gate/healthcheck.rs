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
    let start = Instant::now();
    let remaining = || budget.saturating_sub(start.elapsed());
    loop {
        let left = remaining();
        if left.is_zero() {
            return false;
        }
        if get_alive(addr, left.min(PROBE_TIMEOUT)) {
            return true;
        }
        let left = remaining();
        if left.is_zero() {
            return false;
        }
        std::thread::sleep(POLL.min(left));
    }
}
