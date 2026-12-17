//! Public health-only gate: bind the exposed port, answer only GET /alive
//! with a bounded, cached verdict from the loopback vault, and refuse the rest.

mod healthcheck;
mod limiter;
mod liveness;
mod probe;
mod server;

pub use healthcheck::{healthcheck, healthcheck_until};
pub use probe::get_alive;
pub use server::{GateConfig, bind, serve, serve_until, serve_with};
