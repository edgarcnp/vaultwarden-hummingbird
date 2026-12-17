//! S3 ObjectStore adapter: SigV4, path or virtual-host style, capped streaming.
mod request;
mod sigv4;
mod xml;

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};
use ureq::http::Response;
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, TlsProvider};
use vh_domain::config::S3Settings;
use vh_domain::content::ContentHash;
use vh_domain::ctx::Ctx;
use vh_domain::ports::{Expect, ListedObject, ObjectMeta, ObjectStore, StoreError};
use vh_domain::time::Clock;

use self::request::parse_endpoint;
use self::xml::parse_list;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
const LIST_CAP: usize = 16 * 1024 * 1024;
const CA_CAP: usize = 1024 * 1024;

pub struct S3Store {
    s3: S3Settings,
    endpoint: request::Endpoint,
    agent: ureq::Agent,
    clock: Arc<dyn Clock>,
}

struct TempGuard(PathBuf);

impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl S3Store {
    pub fn new(s3: &S3Settings, clock: Arc<dyn Clock>) -> Result<Self, String> {
        let endpoint = parse_endpoint(s3.endpoint())?;
        if !s3.path_style() && endpoint.host.starts_with('[') {
            return Err("virtual-host style requires a DNS endpoint host".into());
        }
        let mut tls = TlsConfig::builder().provider(TlsProvider::Rustls);
        // ring's provider lacks post-quantum key exchange (rustls deprecation notice);
        // we accept that trade-off to avoid the aws-lc-rs/cmake build dependency.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        tls = tls.unversioned_rustls_crypto_provider(Arc::new(provider));
        if let Some(ca) = s3.ca_file() {
            let bytes = crate::fs::read_capped(ca, CA_CAP)
                .map_err(|e| format!("cannot read S3 CA bundle: {e}"))?;
            let mut certs: Vec<Certificate<'static>> = Vec::new();
            for item in ureq::tls::parse_pem(&bytes) {
                match item {
                    Ok(PemItem::Certificate(cert)) => certs.push(cert.to_owned()),
                    Ok(_) => {}
                    Err(e) => return Err(format!("cannot parse S3 CA bundle: {e}")),
                }
            }
            if certs.is_empty() {
                return Err("S3 CA bundle contains no certificates".into());
            }
            tls = tls.root_certs(RootCerts::new_with_certs(&certs));
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .tls_config(tls.build())
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_send_body(Some(Duration::from_secs(300)))
            .timeout_recv_body(Some(Duration::from_secs(300)))
            .build()
            .into();
        Ok(Self {
            s3: s3.clone(),
            endpoint,
            agent,
            clock,
        })
    }

    fn execute_without_body(
        &self,
        method: &str,
        key: Option<&str>,
        query: Vec<(String, String)>,
        ctx: &Ctx,
    ) -> Result<Response<ureq::Body>, StoreError> {
        let empty_hash = sigv4::sha256_hex(b"");
        let signed = self.sign(method, key, &query, &empty_hash, ctx)?;
        let builder = match method {
            "GET" => self.agent.get(&signed.url),
            "HEAD" => self.agent.head(&signed.url),
            "DELETE" => self.agent.delete(&signed.url),
            _ => return Err(StoreError::Permanent("unsupported S3 method".into())),
        };
        let response = builder
            .header("Authorization", signed.auth.as_str())
            .header("x-amz-date", signed.amz_date.as_str())
            .header("x-amz-content-sha256", empty_hash.as_str())
            .call()
            .map_err(map_ureq)?;
        if ctx.check().is_err() {
            return Err(StoreError::Aborted);
        }
        Ok(response)
    }

    fn read_capped(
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
}

fn map_ureq(error: ureq::Error) -> StoreError {
    match error {
        ureq::Error::StatusCode(code) => status_error(code),
        ureq::Error::Timeout(_)
        | ureq::Error::Io(_)
        | ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed => StoreError::Transient(error.to_string()),
        ureq::Error::Tls(_) | ureq::Error::Pem(_) | ureq::Error::Rustls(_) => {
            StoreError::Local(error.to_string())
        }
        _ => StoreError::Permanent(error.to_string()),
    }
}

fn status_error(status: u16) -> StoreError {
    match status {
        408 | 429 | 500..=599 => StoreError::Transient(format!("S3 status {status}")),
        _ => StoreError::Permanent(format!("S3 status {status}")),
    }
}

fn check_status(response: &Response<ureq::Body>) -> Result<(), StoreError> {
    let status = response.status().as_u16();
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(status_error(status))
    }
}

fn checked_hash(bytes: &[u8]) -> Result<String, StoreError> {
    let hash = crate::hash::sha256_bytes(bytes).map_err(|e| StoreError::Local(e.to_string()))?;
    Ok(hash.as_str().to_owned())
}

impl ObjectStore for S3Store {
    fn put_bytes(&self, key: &str, bytes: &[u8], ctx: &Ctx) -> Result<(), StoreError> {
        if ctx.check().is_err() {
            return Err(StoreError::Aborted);
        }
        let payload_hash = checked_hash(bytes)?;
        let signed = self.sign("PUT", Some(key), &[], &payload_hash, ctx)?;
        let response = self
            .agent
            .put(&signed.url)
            .header("Authorization", signed.auth.as_str())
            .header("x-amz-date", signed.amz_date.as_str())
            .header("x-amz-content-sha256", payload_hash.as_str())
            .send(bytes)
            .map_err(map_ureq)?;
        if ctx.check().is_err() {
            return Err(StoreError::Aborted);
        }
        check_status(&response)
    }

    fn put_file(
        &self,
        key: &str,
        path: &Path,
        size: u64,
        sha256: &ContentHash,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        if ctx.check().is_err() {
            return Err(StoreError::Aborted);
        }
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| StoreError::Local(format!("cannot inspect upload: {e}")))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(StoreError::Local(
                "upload path is not a regular file".into(),
            ));
        }
        if meta.len() != size {
            return Err(StoreError::Local("upload size changed".into()));
        }
        let cap = usize::try_from(size)
            .map_err(|_| StoreError::Local("file too large for platform".into()))?;
        let actual = crate::hash::sha256_file(path, cap)
            .map_err(|e| StoreError::Local(format!("cannot hash upload: {e}")))?;
        if &actual != sha256 {
            return Err(StoreError::Local("upload hash changed".into()));
        }
        let file = crate::fs::open_read_nofollow(path)
            .map_err(|e| StoreError::Local(format!("cannot open upload: {e}")))?;
        let signed = self.sign("PUT", Some(key), &[], sha256.as_str(), ctx)?;
        let response = self
            .agent
            .put(&signed.url)
            .header("Authorization", signed.auth.as_str())
            .header("x-amz-date", signed.amz_date.as_str())
            .header("x-amz-content-sha256", sha256.as_str())
            .send(file)
            .map_err(map_ureq)?;
        if ctx.check().is_err() {
            return Err(StoreError::Aborted);
        }
        check_status(&response)
    }

    fn get_bytes(
        &self,
        key: &str,
        max_bytes: usize,
        ctx: &Ctx,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let response = self.execute_without_body("GET", Some(key), Vec::new(), ctx)?;
        let status = response.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(status_error(status));
        }
        Self::read_capped(response, max_bytes, ctx).map(Some)
    }

    fn get_to_file(
        &self,
        key: &str,
        dst: &Path,
        expect: &Expect,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        if ctx.check().is_err() {
            return Err(StoreError::Aborted);
        }
        let response = self.execute_without_body("GET", Some(key), Vec::new(), ctx)?;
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
        let name = dst
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "object".into());
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_path = parent.join(format!(".{name}.s3tmp-{}-{seq}", std::process::id()));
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
            let actual = sigv4::hex_encode(&digest);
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

    fn head(&self, key: &str, ctx: &Ctx) -> Result<Option<ObjectMeta>, StoreError> {
        let response = self.execute_without_body("HEAD", Some(key), Vec::new(), ctx)?;
        let status = response.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(status_error(status));
        }
        let size = response
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| StoreError::Permanent("missing content-length header".into()))?;
        Ok(Some(ObjectMeta {
            size,
            last_modified: None,
        }))
    }

    fn list(&self, prefix: &str, ctx: &Ctx) -> Result<Vec<ListedObject>, StoreError> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..10_000 {
            if ctx.check().is_err() {
                return Err(StoreError::Aborted);
            }
            let mut query = vec![
                ("list-type".to_string(), "2".to_string()),
                ("prefix".to_string(), prefix.to_string()),
            ];
            if let Some(tok) = &token {
                query.push(("continuation-token".to_string(), tok.clone()));
            }
            let response = self.execute_without_body("GET", None, query, ctx)?;
            let status = response.status().as_u16();
            if !(200..300).contains(&status) {
                return Err(status_error(status));
            }
            let bytes = Self::read_capped(response, LIST_CAP, ctx)?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| StoreError::Permanent("listing is not UTF-8".into()))?;
            let page = parse_list(text).map_err(StoreError::Permanent)?;
            out.extend(page.objects);
            match page.next_token {
                Some(tok) if !tok.is_empty() => token = Some(tok),
                _ => return Ok(out),
            }
        }
        Err(StoreError::Permanent("listing exceeded page cap".into()))
    }

    fn delete(&self, key: &str, ctx: &Ctx) -> Result<(), StoreError> {
        let response = self.execute_without_body("DELETE", Some(key), Vec::new(), ctx)?;
        let status = response.status().as_u16();
        if (200..300).contains(&status) || status == 404 {
            Ok(())
        } else {
            Err(status_error(status))
        }
    }

    fn delete_many(&self, keys: &[String], ctx: &Ctx) -> Result<(), StoreError> {
        for key in keys {
            if ctx.check().is_err() {
                return Err(StoreError::Aborted);
            }
            self.delete(key, ctx)?;
        }
        Ok(())
    }
}
