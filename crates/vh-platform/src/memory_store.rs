//! In-memory ObjectStore adapter for tests and local use.
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use vh_domain::content::ContentHash;
use vh_domain::ctx::Ctx;
use vh_domain::ports::{Expect, ListedObject, ObjectMeta, ObjectStore, StoreError, VersionedBytes};
use vh_domain::time::Clock;

use crate::clock::SystemClock;
use crate::fs;
use crate::hash::sha256_bytes;
use crate::object_key::validate_key;

struct Stored {
    bytes: Vec<u8>,
    last_modified: vh_domain::time::Timestamp,
    version: String,
}

pub struct MemoryObjectStore {
    objects: Mutex<BTreeMap<String, Stored>>,
    next_version: AtomicU64,
    clock: Box<dyn Clock + Send + Sync>,
}

impl Default for MemoryObjectStore {
    fn default() -> Self {
        Self::new(Box::new(SystemClock))
    }
}

impl MemoryObjectStore {
    pub fn new(clock: Box<dyn Clock + Send + Sync>) -> Self {
        Self {
            objects: Mutex::new(BTreeMap::new()),
            next_version: AtomicU64::new(1),
            clock,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Stored>> {
        self.objects.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn insert(&self, key: &str, bytes: Vec<u8>) {
        let version = self
            .next_version
            .fetch_add(1, Ordering::Relaxed)
            .to_string();
        self.lock().insert(
            key.to_owned(),
            Stored {
                bytes,
                last_modified: self.clock.now(),
                version,
            },
        );
    }
}

fn checked(ctx: &Ctx) -> Result<(), StoreError> {
    ctx.check().map_err(|_| StoreError::Aborted)
}

impl ObjectStore for MemoryObjectStore {
    fn put_bytes(&self, key: &str, bytes: &[u8], ctx: &Ctx) -> Result<(), StoreError> {
        checked(ctx)?;
        validate_key(key)?;
        self.insert(key, bytes.to_vec());
        Ok(())
    }

    fn put_file(
        &self,
        key: &str,
        path: &Path,
        size: u64,
        sha256: &ContentHash,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        checked(ctx)?;
        validate_key(key)?;
        let file = crate::fs::open_read_nofollow(path)
            .map_err(|e| StoreError::Local(format!("cannot open upload: {e}")))?;
        let meta = file
            .metadata()
            .map_err(|e| StoreError::Local(format!("cannot inspect upload: {e}")))?;
        if !meta.is_file() || meta.len() != size {
            return Err(StoreError::Local("file size changed before upload".into()));
        }
        let mut file = file;
        let mut bytes = Vec::new();
        let mut remaining = size;
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            checked(ctx)?;
            let want = remaining.min(buf.len() as u64) as usize;
            let read = file
                .read(&mut buf[..want])
                .map_err(|e| StoreError::Local(e.to_string()))?;
            if read == 0 {
                break;
            }
            bytes
                .try_reserve(read)
                .map_err(|_| StoreError::Local("cannot allocate upload buffer".into()))?;
            bytes.extend_from_slice(&buf[..read]);
            remaining -= read as u64;
        }
        if remaining != 0 {
            return Err(StoreError::Local("file size changed before upload".into()));
        }
        let mut extra = [0u8; 1];
        if file
            .read(&mut extra)
            .map_err(|e| StoreError::Local(e.to_string()))?
            != 0
        {
            return Err(StoreError::Local("file size changed before upload".into()));
        }
        let actual = sha256_bytes(&bytes).map_err(|e| StoreError::Local(e.to_string()))?;
        if &actual != sha256 {
            return Err(StoreError::Local(
                "file content changed before upload".into(),
            ));
        }
        self.insert(key, bytes);
        Ok(())
    }

    fn get_bytes(
        &self,
        key: &str,
        max_bytes: usize,
        ctx: &Ctx,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .get_bytes_versioned(key, max_bytes, ctx)?
            .map(|v| v.bytes))
    }

    fn get_bytes_versioned(
        &self,
        key: &str,
        max_bytes: usize,
        ctx: &Ctx,
    ) -> Result<Option<VersionedBytes>, StoreError> {
        checked(ctx)?;
        validate_key(key)?;
        let (bytes, version) = {
            let guard = self.lock();
            let Some(stored) = guard.get(key) else {
                return Ok(None);
            };
            if stored.bytes.len() > max_bytes {
                return Err(StoreError::Invalid("object exceeds byte cap".into()));
            }
            (stored.bytes.clone(), stored.version.clone())
        };
        Ok(Some(VersionedBytes { bytes, version }))
    }

    fn put_bytes_versioned(
        &self,
        key: &str,
        bytes: &[u8],
        expected: Option<&str>,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        checked(ctx)?;
        validate_key(key)?;
        let mut guard = self.lock();
        let matches = match (guard.get(key), expected) {
            (None, None) => true,
            (Some(stored), Some(version)) => stored.version == version,
            _ => false,
        };
        if !matches {
            return Err(StoreError::Conflict);
        }
        let version = self
            .next_version
            .fetch_add(1, Ordering::Relaxed)
            .to_string();
        guard.insert(
            key.to_owned(),
            Stored {
                bytes: bytes.to_vec(),
                last_modified: self.clock.now(),
                version,
            },
        );
        Ok(())
    }

    fn get_to_file(
        &self,
        key: &str,
        dst: &Path,
        expect: &Expect,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        checked(ctx)?;
        validate_key(key)?;
        let Some(stored) = self.lock().get(key).map(|s| s.bytes.clone()) else {
            return Err(StoreError::Missing);
        };
        let len = stored.len() as u64;
        if len > expect.max_bytes {
            return Err(StoreError::Invalid("object exceeds max_bytes".into()));
        }
        if expect.size.is_some_and(|s| s != len) {
            return Err(StoreError::Invalid(
                "size does not match expectation".into(),
            ));
        }
        if let Some(want) = &expect.sha256 {
            let actual = sha256_bytes(&stored).map_err(|e| StoreError::Local(e.to_string()))?;
            if &actual != want {
                return Err(StoreError::Invalid(
                    "hash does not match expectation".into(),
                ));
            }
        }
        fs::write_atomic(dst, &stored, 0o600).map_err(|e| StoreError::Local(e.to_string()))?;
        Ok(())
    }

    fn head(&self, key: &str, ctx: &Ctx) -> Result<Option<ObjectMeta>, StoreError> {
        checked(ctx)?;
        validate_key(key)?;
        Ok(self.lock().get(key).map(|stored| ObjectMeta {
            size: stored.bytes.len() as u64,
            last_modified: Some(stored.last_modified),
        }))
    }

    fn list(&self, prefix: &str, ctx: &Ctx) -> Result<Vec<ListedObject>, StoreError> {
        checked(ctx)?;
        let guard = self.lock();
        Ok(guard
            .iter()
            .filter(|(key, _)| key.starts_with(prefix))
            .map(|(key, stored)| ListedObject {
                key: key.clone(),
                size: stored.bytes.len() as u64,
                last_modified: Some(stored.last_modified),
            })
            .collect())
    }

    fn delete(&self, key: &str, ctx: &Ctx) -> Result<(), StoreError> {
        checked(ctx)?;
        validate_key(key)?;
        self.lock().remove(key);
        Ok(())
    }

    fn delete_many(&self, keys: &[String], ctx: &Ctx) -> Result<(), StoreError> {
        checked(ctx)?;
        let mut guard = self.lock();
        for key in keys {
            validate_key(key)?;
            guard.remove(key);
        }
        Ok(())
    }
}
