//! Shared object-key validation for all ObjectStore adapters.
use vh_domain::ports::StoreError;

pub const MAX_KEY_BYTES: usize = 1024;

/// Validate an S3/object-store key consistently across adapters.
pub fn validate_key(key: &str) -> Result<(), StoreError> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES || key.chars().any(char::is_control) {
        return Err(StoreError::Permanent("invalid object key".into()));
    }
    Ok(())
}
