//! S3 upload/download/stream helpers: capped reads, single-open put_file,
//! and verified temporary-file downloads.
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};
use ureq::http::Response;
use vh_domain::content::ContentHash;
use vh_domain::ctx::{Cancel, Ctx};
use vh_domain::ports::{Expect, StoreError};

use super::multipart::MULTIPART_THRESHOLD;
use super::{S3Store, check_status, map_ureq, status_error, validate_key, with_budget};

struct TempGuard(PathBuf);

impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl S3Store {
    pub(super) fn read_capped(
        response: Response<ureq::Body>,
        max_bytes: usize,
        ctx: &Ctx,
    ) -> Result<Vec<u8>, StoreError> {
        let mut reader = response.into_body().into_reader();
        let mut out = Vec::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            if ctx.check().is_err() {
                return Err(StoreError::Aborted);
            }
            let n = reader
                .read(&mut buf)
                .map_err(|e| StoreError::Transient(e.to_string()))?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max_bytes {
                return Err(StoreError::Invalid("object exceeds max_bytes".into()));
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    }

    pub(super) fn upload_file(
        &self,
        key: &str,
        path: &Path,
        size: u64,
        sha256: &ContentHash,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        validate_key(key)?;
        if ctx.check().is_err() {
            return Err(StoreError::Aborted);
        }
        let mut file = crate::fs::open_read_nofollow(path)
            .map_err(|e| StoreError::Local(format!("cannot open upload: {e}")))?;
        let before = file
            .metadata()
            .map_err(|e| StoreError::Local(format!("cannot inspect upload: {e}")))?;
        if !before.is_file() {
            return Err(StoreError::Local(
                "upload path is not a regular file".into(),
            ));
        }
        if before.len() != size {
            return Err(StoreError::Local("upload size changed".into()));
        }
        let cap = usize::try_from(size)
            .map_err(|_| StoreError::Local("file too large for platform".into()))?;
        let actual = crate::hash::sha256_open_file(&file, cap, ctx)
            .map_err(|e| StoreError::Local(format!("cannot hash upload: {e}")))?;
        if &actual != sha256 {
            return Err(StoreError::Local("upload hash changed".into()));
        }
        let hash_text = sha256.as_str();
        let result = if size > MULTIPART_THRESHOLD {
            self.upload_multipart(key, &mut file, size, sha256, &before, ctx)
        } else {
            self.with_retry(ctx, || {
                file.seek(SeekFrom::Start(0))
                    .map_err(|e| StoreError::Local(format!("cannot seek upload: {e}")))?;
                let signed = self.sign("PUT", Some(key), &[], hash_text, ctx)?;
                let response = with_budget(self.agent.put(&signed.url), ctx)
                    .header("Authorization", signed.auth.as_str())
                    .header("x-amz-date", signed.amz_date.as_str())
                    .header("x-amz-content-sha256", hash_text)
                    .send(&file)
                    .map_err(map_ureq)?;
                if ctx.check().is_err() {
                    return Err(StoreError::Aborted);
                }
                check_status(&response)
            })
        };
        match result {
            Ok(()) => {
                if size <= MULTIPART_THRESHOLD {
                    let after = file
                        .metadata()
                        .map_err(|e| StoreError::Local(format!("cannot re-inspect upload: {e}")))?;
                    if !same_file_state(&before, &after, size) {
                        let ctx = Ctx::timeout(Duration::from_secs(10), Cancel::new());
                        if let Err(err) = self.delete_once(key, &ctx) {
                            eprintln!("supervisor: cannot remove unverified upload: {err}");
                        }
                        return Err(StoreError::Local("upload file changed during send".into()));
                    }
                }
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    pub(super) fn get_to_file_once(
        &self,
        key: &str,
        dst: &Path,
        expect: &Expect,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        if ctx.check().is_err() {
            return Err(StoreError::Aborted);
        }
        let response = self.execute_once("GET", Some(key), Vec::new(), ctx)?;
        let status = response.status().as_u16();
        if status == 404 {
            return Err(StoreError::Missing);
        }
        if !(200..300).contains(&status) {
            return Err(status_error(status));
        }
        let parent = dst
            .parent()
            .ok_or_else(|| StoreError::Local("destination has no parent".into()))?;
        let temp_path = parent.join(crate::fs::temp_file_name());
        let _guard = TempGuard(temp_path.clone());
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp_path)
            .map_err(|e| StoreError::Local(format!("cannot create temp file: {e}")))?;
        let mut reader = response.into_body().into_reader();
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        let mut buf = [0u8; 64 * 1024];
        loop {
            if ctx.check().is_err() {
                return Err(StoreError::Aborted);
            }
            let n = reader
                .read(&mut buf)
                .map_err(|e| StoreError::Transient(e.to_string()))?;
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .ok_or_else(|| StoreError::Invalid("object exceeds max_bytes".into()))?;
            if total > expect.max_bytes {
                return Err(StoreError::Invalid("object exceeds max_bytes".into()));
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n])
                .map_err(|e| StoreError::Local(format!("temp write failed: {e}")))?;
        }
        file.sync_all()
            .map_err(|e| StoreError::Local(format!("temp sync failed: {e}")))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| StoreError::Local(format!("temp chmod failed: {e}")))?;
        drop(file);
        if let Some(size) = expect.size
            && size != total
        {
            return Err(StoreError::Invalid(
                "size does not match expectation".into(),
            ));
        }
        if let Some(want) = &expect.sha256 {
            let digest = hasher.finalize();
            let actual = crate::hash::hex_encode(&digest);
            if actual != want.as_str() {
                return Err(StoreError::Invalid(
                    "hash does not match expectation".into(),
                ));
            }
        }
        std::fs::rename(&temp_path, dst)
            .map_err(|e| StoreError::Local(format!("cannot publish download: {e}")))?;
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

fn same_file_state(before: &std::fs::Metadata, after: &std::fs::Metadata, size: u64) -> bool {
    after.dev() == before.dev()
        && after.ino() == before.ino()
        && after.len() == size
        && after.mtime() == before.mtime()
        && after.mtime_nsec() == before.mtime_nsec()
        && after.ctime() == before.ctime()
        && after.ctime_nsec() == before.ctime_nsec()
}
