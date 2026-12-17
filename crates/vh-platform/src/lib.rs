//! I/O adapters implementing domain ports.

pub mod clock;
pub mod fs;
pub mod hash;
mod landlock;
pub mod memory_store;
pub mod process;
pub mod s3;
pub mod signals;
pub mod sqlite;
