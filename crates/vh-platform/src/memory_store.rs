//! In-memory ObjectStore adapter for tests and local use.
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use vh_domain::content::ContentHash;
use vh_domain::ctx::Ctx;
use vh_domain::ports::{Expect, ListedObject, ObjectMeta, ObjectStore, StoreError};
use vh_domain::time::Clock;

use crate::clock::SystemClock;
use crate::fs;
use crate::hash::{sha256_bytes, sha256_file};

const MAX_KEY_BYTES: usize = 1024;

struct Stored {
    bytes: Vec<u8>,
    last_modified: vh_domain::time::Timestamp,
}

pub struct MemoryObjectStore {
    objects: Mutex<BTreeMap<String, Stored>>,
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
            clock,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Stored>> {
        self.objects.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn validate_key(key: &str) -> Result<(), StoreError> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES || key.chars().any(char::is_control) {
        return Err(StoreError::Permanent("invalid object key".into()));
    }
    Ok(())
}

fn checked(ctx: &Ctx) -> Result<(), StoreError> {
    ctx.check().map_err(|_| StoreError::Aborted)
}

impl ObjectStore for MemoryObjectStore {
    fn put_bytes(&self, key: &str, bytes: &[u8], ctx: &Ctx) -> Result<(), StoreError> {
        checked(ctx)?;
        validate_key(key)?;
        let now = self.clock.now();
        self.lock().insert(
            key.to_owned(),
            Stored {
                bytes: bytes.to_vec(),
                last_modified: now,
            },
        );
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
        let cap = usize::try_from(size).map_err(|_| StoreError::Local("file too large".into()))?;
        let bytes = fs::read_capped(path, cap).map_err(|e| StoreError::Local(e.to_string()))?;
        if bytes.len() as u64 != size {
            return Err(StoreError::Local("file size changed before upload".into()));
        }
        let actual = sha256_file(path, cap).map_err(|e| StoreError::Local(e.to_string()))?;
        if &actual != sha256 {
            return Err(StoreError::Local(
                "file content changed before upload".into(),
            ));
        }
        let now = self.clock.now();
        self.lock().insert(
            key.to_owned(),
            Stored {
                bytes,
                last_modified: now,
            },
        );
        Ok(())
    }

    fn get_bytes(
        &self,
        key: &str,
        max_bytes: usize,
        ctx: &Ctx,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        checked(ctx)?;
        validate_key(key)?;
        let Some(stored) = self.lock().get(key).map(|s| s.bytes.clone()) else {
            return Ok(None);
        };
        if stored.len() > max_bytes {
            return Err(StoreError::Invalid("object exceeds byte cap".into()));
        }
        Ok(Some(stored))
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
