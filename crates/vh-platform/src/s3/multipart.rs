//! S3 multipart upload: single-attempt initiate, per-part retry, complete, and
//! abort cleanup.
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use sha2::{Digest, Sha256};
use ureq::http::Response;
use vh_domain::content::ContentHash;
use vh_domain::ctx::{Cancel, Ctx};
use vh_domain::ports::StoreError;

use super::xml::{complete_body, parse_upload_id};
use super::{S3Store, map_ureq, status_error, validate_key, with_budget};

pub(super) const MULTIPART_PART_BYTES: usize = 8 * 1024 * 1024;
pub(super) const MULTIPART_THRESHOLD: u64 = MULTIPART_PART_BYTES as u64;
const MAX_PARTS: u64 = 10_000;
const META_CAP: usize = 64 * 1024;
const ABORT_TIMEOUT: Duration = Duration::from_secs(10);

impl S3Store {
    fn send_body(
        &self,
        method: &str,
        key: &str,
        query: Vec<(String, String)>,
        body: &[u8],
        payload_hash: &str,
        ctx: &Ctx,
    ) -> Result<Response<ureq::Body>, StoreError> {
        let signed = self.sign(method, Some(key), &query, payload_hash, ctx)?;
        let builder = match method {
            "POST" => self.agent.post(&signed.url),
            "PUT" => self.agent.put(&signed.url),
            _ => {
                return Err(StoreError::Permanent(format!(
                    "unsupported S3 method {method}"
                )));
            }
        };
        let response = with_budget(builder, ctx)
            .header("Authorization", signed.auth.as_str())
            .header("x-amz-date", signed.amz_date.as_str())
            .header("x-amz-content-sha256", payload_hash)
            .send(body)
            .map_err(map_ureq)?;
        if ctx.check().is_err() {
            return Err(StoreError::Aborted);
        }
        Ok(response)
    }

    fn initiate_upload(&self, key: &str, ctx: &Ctx) -> Result<String, StoreError> {
        let empty_hash = super::checked_hash(b"")?;
        // CreateMultipartUpload is not idempotent: a blind retry after an
        // ambiguous response would leave the first upload ID unknown. Fail the
        // upload instead; bucket lifecycle rules should abort incomplete
        // multipart uploads.
        let response = self.send_body(
            "POST",
            key,
            vec![("uploads".to_string(), String::new())],
            b"",
            &empty_hash,
            ctx,
        )?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(status_error(status));
        }
        let bytes = Self::read_capped(response, META_CAP, ctx)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            StoreError::Permanent("initiate multipart upload response is not UTF-8".into())
        })?;
        parse_upload_id(text).map_err(StoreError::Permanent)
    }

    fn upload_part_once(
        &self,
        key: &str,
        upload_id: &str,
        number: u32,
        bytes: &[u8],
        payload_hash: &str,
        ctx: &Ctx,
    ) -> Result<String, StoreError> {
        let response = self.send_body(
            "PUT",
            key,
            vec![
                ("partNumber".to_string(), number.to_string()),
                ("uploadId".to_string(), upload_id.to_owned()),
            ],
            bytes,
            payload_hash,
            ctx,
        )?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(status_error(status));
        }
        let etag = response
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| StoreError::Permanent("missing part etag header".into()))?;
        if etag.chars().any(char::is_control) {
            return Err(StoreError::Permanent("invalid part etag".into()));
        }
        Ok(etag)
    }

    fn complete_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[(u32, String)],
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        let body = complete_body(parts).map_err(StoreError::Permanent)?;
        let payload_hash = super::checked_hash(body.as_bytes())?;
        let response = self.send_body(
            "POST",
            key,
            vec![("uploadId".to_string(), upload_id.to_owned())],
            body.as_bytes(),
            &payload_hash,
            ctx,
        )?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(status_error(status));
        }
        let bytes = Self::read_capped(response, META_CAP, ctx)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            StoreError::Permanent("complete multipart upload response is not UTF-8".into())
        })?;
        if text.contains("<Error>") || text.contains("<Error ") {
            return Err(StoreError::Permanent(
                "complete multipart upload returned an error".into(),
            ));
        }
        Ok(())
    }

    fn abort_upload(&self, key: &str, upload_id: &str) {
        let ctx = Ctx::timeout(ABORT_TIMEOUT, Cancel::new());
        let response = match self.execute_once(
            "DELETE",
            Some(key),
            vec![("uploadId".to_string(), upload_id.to_owned())],
            &ctx,
        ) {
            Ok(response) => response,
            Err(err) => {
                eprintln!("supervisor: cannot abort multipart upload: {err}");
                return;
            }
        };
        let status = response.status().as_u16();
        if !(200..300).contains(&status) && status != 404 {
            eprintln!(
                "supervisor: abort multipart upload failed: {}",
                status_error(status)
            );
        }
    }

    pub(super) fn upload_multipart(
        &self,
        key: &str,
        file: &mut File,
        size: u64,
        expected: &ContentHash,
        before: &std::fs::Metadata,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        validate_key(key)?;
        if ctx.check().is_err() {
            return Err(StoreError::Aborted);
        }
        let part_bytes = MULTIPART_PART_BYTES as u64;
        let parts_needed = size.div_ceil(part_bytes);
        if parts_needed == 0 {
            return Err(StoreError::Local("upload has no parts".into()));
        }
        if parts_needed > MAX_PARTS {
            return Err(StoreError::Permanent(
                "multipart upload exceeds part limit".into(),
            ));
        }
        let upload_id = self.initiate_upload(key, ctx)?;
        let result = (|| -> Result<(), StoreError> {
            let mut parts: Vec<(u32, String)> = Vec::with_capacity(parts_needed as usize);
            let mut overall = Sha256::new();
            let mut offset = 0u64;
            let mut number = 1u32;
            while offset < size {
                if ctx.check().is_err() {
                    return Err(StoreError::Aborted);
                }
                let remaining = size - offset;
                let len = remaining.min(part_bytes) as usize;
                let mut chunk = vec![0u8; len];
                file.seek(SeekFrom::Start(offset))
                    .map_err(|e| StoreError::Local(format!("cannot seek upload: {e}")))?;
                file.read_exact(&mut chunk)
                    .map_err(|e| StoreError::Local(format!("cannot read upload: {e}")))?;
                overall.update(&chunk);
                let hash = crate::hash::sha256_bytes(&chunk)
                    .map_err(|e| StoreError::Local(e.to_string()))?;
                let hash_text = hash.as_str().to_owned();
                let etag = self.with_retry(ctx, || {
                    self.upload_part_once(key, &upload_id, number, &chunk, &hash_text, ctx)
                })?;
                parts.push((number, etag));
                offset = offset
                    .checked_add(len as u64)
                    .ok_or_else(|| StoreError::Local("upload size overflow".into()))?;
                number = number.checked_add(1).ok_or_else(|| {
                    StoreError::Permanent("multipart part number overflow".into())
                })?;
            }
            if ctx.check().is_err() {
                return Err(StoreError::Aborted);
            }
            let actual = crate::hash::hex_encode(&overall.finalize());
            if actual != expected.as_str() {
                return Err(StoreError::Local("upload hash changed".into()));
            }
            let after = file
                .metadata()
                .map_err(|e| StoreError::Local(format!("cannot re-inspect upload: {e}")))?;
            let unchanged = after.dev() == before.dev()
                && after.ino() == before.ino()
                && after.len() == size
                && after.mtime() == before.mtime()
                && after.mtime_nsec() == before.mtime_nsec()
                && after.ctime() == before.ctime()
                && after.ctime_nsec() == before.ctime_nsec();
            if !unchanged {
                return Err(StoreError::Local("upload file changed during send".into()));
            }
            self.complete_upload(key, &upload_id, &parts, ctx)?;
            Ok(())
        })();
        if let Err(err) = result {
            self.abort_upload(key, &upload_id);
            return Err(err);
        }
        Ok(())
    }
}
