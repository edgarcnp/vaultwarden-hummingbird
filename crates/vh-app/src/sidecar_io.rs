//! Shared capped reads and change-detecting atomic writes for sidecars.
use std::path::Path;

use vh_platform::fs::{self, FsError};

pub fn read_optional(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
    match fs::read_capped(path, max_bytes) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(FsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read sidecar: {e}")),
    }
}

pub fn write_if_changed(path: &Path, bytes: &[u8]) -> Result<(), String> {
    match read_optional(path, bytes.len().max(1)) {
        Ok(Some(existing)) if existing == bytes => return Ok(()),
        _ => {}
    }
    fs::write_atomic(path, bytes, 0o600).map_err(|e| format!("cannot write sidecar: {e}"))
}
