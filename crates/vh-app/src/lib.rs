//! Application engines and orchestration for the supervisor.

pub mod backup_engine;
mod backup_sidecars;
pub mod config_plan;
pub mod gate;
mod identity;
pub mod maintenance;
pub mod scan;
mod serve;
pub mod services;
mod sidecar_io;
pub mod supervise;
mod supervise_support;
pub mod sync_engine;
mod sync_paths;
mod sync_sidecars;
