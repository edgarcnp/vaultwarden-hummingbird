//! Ports implemented by platform adapters.
use std::fmt;
use std::path::Path;

use crate::content::ContentHash;
use crate::ctx::Ctx;
use crate::time::Timestamp;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectMeta {
    pub size: u64,
    pub last_modified: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedObject {
    pub key: String,
    pub size: u64,
    pub last_modified: Option<Timestamp>,
}

#[derive(Clone, Debug)]
pub struct Expect {
    pub size: Option<u64>,
    pub sha256: Option<ContentHash>,
    pub max_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionedBytes {
    pub bytes: Vec<u8>,
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    Missing,
    Invalid(String),
    Transient(String),
    Permanent(String),
    Local(String),
    Conflict,
    Aborted,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Missing => f.write_str("object is missing"),
            StoreError::Invalid(why) => write!(f, "object is invalid: {why}"),
            StoreError::Transient(why) => write!(f, "transient store error: {why}"),
            StoreError::Permanent(why) => write!(f, "permanent store error: {why}"),
            StoreError::Local(why) => write!(f, "local store error: {why}"),
            StoreError::Conflict => f.write_str("store object changed concurrently"),
            StoreError::Aborted => f.write_str("store operation aborted"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Object-store port shared by state sync and database backups. Retryability
/// is decided inside adapters; callers see one error taxonomy.
pub trait ObjectStore: Send + Sync {
    fn put_bytes(&self, key: &str, bytes: &[u8], ctx: &Ctx) -> Result<(), StoreError>;
    fn put_file(
        &self,
        key: &str,
        path: &Path,
        size: u64,
        sha256: &ContentHash,
        ctx: &Ctx,
    ) -> Result<(), StoreError>;
    /// None means the object does not exist.
    fn get_bytes(
        &self,
        key: &str,
        max_bytes: usize,
        ctx: &Ctx,
    ) -> Result<Option<Vec<u8>>, StoreError>;
    /// Read bytes with an opaque version token for conditional replacement.
    fn get_bytes_versioned(
        &self,
        key: &str,
        max_bytes: usize,
        ctx: &Ctx,
    ) -> Result<Option<VersionedBytes>, StoreError>;
    /// Replace bytes only when the current version matches; None requires
    /// the object to be absent. Returns Conflict on any mismatch.
    fn put_bytes_versioned(
        &self,
        key: &str,
        bytes: &[u8],
        expected: Option<&str>,
        ctx: &Ctx,
    ) -> Result<(), StoreError>;
    fn get_to_file(
        &self,
        key: &str,
        dst: &Path,
        expect: &Expect,
        ctx: &Ctx,
    ) -> Result<(), StoreError>;
    fn head(&self, key: &str, ctx: &Ctx) -> Result<Option<ObjectMeta>, StoreError>;
    fn list(&self, prefix: &str, ctx: &Ctx) -> Result<Vec<ListedObject>, StoreError>;
    fn delete(&self, key: &str, ctx: &Ctx) -> Result<(), StoreError>;
    fn delete_many(&self, keys: &[String], ctx: &Ctx) -> Result<(), StoreError>;
}
