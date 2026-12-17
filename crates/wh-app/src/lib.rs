//! Application engines and orchestration for the supervisor.

pub mod backup_engine;
mod backup_sidecars;
pub mod config_plan;
pub mod gate;
mod identity;
pub mod scan;
mod sidecar_io;
pub mod sync_engine;
mod sync_sidecars;
