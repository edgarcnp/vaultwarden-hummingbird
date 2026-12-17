//! SHA-256 adapter producing validated content hashes.
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};
use vh_domain::content::ContentHash;
use vh_domain::ctx::Ctx;

use crate::fs::{self, FsError};

#[derive(Debug)]
pub enum HashError {
    Fs(FsError),
    Aborted,
    Internal,
}

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HashError::Fs(e) => write!(f, "hash read failed: {e}"),
            HashError::Aborted => f.write_str("hash aborted"),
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

/// Lowercase hexadecimal encoding shared by digests and SigV4.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn content_hash(digest: &[u8]) -> Result<ContentHash, HashError> {
    ContentHash::parse(&hex_encode(digest)).map_err(|_| HashError::Internal)
}

pub fn sha256_bytes(data: &[u8]) -> Result<ContentHash, HashError> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    content_hash(&hasher.finalize())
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
    content_hash(&hasher.finalize())
}

/// Hash an already-opened file up to a hard byte cap, checking cancellation
/// each chunk so the descriptor identity cannot be swapped by a path race.
pub fn sha256_open_file(
    file: &File,
    max_bytes: usize,
    ctx: &Ctx,
) -> Result<ContentHash, HashError> {
    let limit = max_bytes as u64;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    let mut reader = file;
    loop {
        ctx.check().map_err(|_| HashError::Aborted)?;
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > limit {
            return Err(HashError::Fs(FsError::TooLarge { limit: max_bytes }));
        }
        hasher.update(&buf[..n]);
    }
    content_hash(&hasher.finalize())
}
