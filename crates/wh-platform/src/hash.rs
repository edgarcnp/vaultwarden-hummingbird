//! SHA-256 adapter producing validated content hashes.
use std::fmt;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};
use wh_domain::content::ContentHash;

use crate::fs::{self, FsError};

#[derive(Debug)]
pub enum HashError {
    Fs(FsError),
    Internal,
}

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HashError::Fs(e) => write!(f, "hash read failed: {e}"),
            HashError::Internal => f.write_str("internal hash formatting error"),
        }
    }
}

impl std::error::Error for HashError {}

impl From<FsError> for HashError {
    fn from(value: FsError) -> Self {
        Self::Fs(value)
    }
}

impl From<std::io::Error> for HashError {
    fn from(value: std::io::Error) -> Self {
        Self::Fs(FsError::Io(value))
    }
}

pub fn sha256_bytes(data: &[u8]) -> Result<ContentHash, HashError> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        write!(&mut hex, "{byte:02x}").map_err(|_| HashError::Internal)?;
    }
    ContentHash::parse(&hex).map_err(|_| HashError::Internal)
}

/// Hash a file up to a hard byte cap.
pub fn sha256_file(path: &Path, max_bytes: usize) -> Result<ContentHash, HashError> {
    let mut file = fs::open_read_nofollow(path)?;
    let limit = max_bytes as u64;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > limit {
            return Err(HashError::Fs(FsError::TooLarge { limit: max_bytes }));
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        write!(&mut hex, "{byte:02x}").map_err(|_| HashError::Internal)?;
    }
    ContentHash::parse(&hex).map_err(|_| HashError::Internal)
}
