//! S3 ObjectStore adapter: SigV4, path or virtual-host style, capped streaming,
//! bounded timeouts/retries, no redirects, and closed-by-default transport.
mod multipart;
mod request;
mod sigv4;
mod transfer;
mod xml;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ureq::http::Response;
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, TlsProvider};
use vh_domain::config::{Endpoint, S3Settings, parse_endpoint};
use vh_domain::content::ContentHash;
use vh_domain::ctx::Ctx;
use vh_domain::ports::{Expect, ListedObject, ObjectMeta, ObjectStore, StoreError, VersionedBytes};
use vh_domain::time::Clock;

use self::xml::parse_list;
use crate::object_key::validate_key;

const LIST_CAP: usize = 16 * 1024 * 1024;
const CA_CAP: usize = 1024 * 1024;
const MAX_ATTEMPTS: u32 = 3;
const LIST_MAX_PAGES: usize = 256;
const LIST_MAX_OBJECTS: usize = 500_000;
const LIST_MAX_BYTES: usize = 64 * 1024 * 1024;

const TIMEOUT_CONNECT: Duration = Duration::from_secs(10);
const TIMEOUT_SEND_REQUEST: Duration = Duration::from_secs(30);
const TIMEOUT_RECV_RESPONSE: Duration = Duration::from_secs(30);
const TIMEOUT_SEND_BODY: Duration = Duration::from_secs(300);
const TIMEOUT_RECV_BODY: Duration = Duration::from_secs(300);
const TIMEOUT_GLOBAL: Duration = Duration::from_secs(900);
const TIMEOUT_PER_CALL: Duration = Duration::from_secs(600);

fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub struct S3Store {
    s3: S3Settings,
    endpoint: Endpoint,
    agent: ureq::Agent,
    clock: Arc<dyn Clock>,
}

fn not_zero(duration: Duration) -> Duration {
    if duration.is_zero() {
        Duration::from_millis(1)
    } else {
        duration
    }
}

fn capped_timeout(default: Duration, remaining: Option<Duration>) -> Duration {
    not_zero(remaining.map_or(default, |left| left.min(default)))
}

fn with_budget<B>(builder: ureq::RequestBuilder<B>, ctx: &Ctx) -> ureq::RequestBuilder<B> {
    let remaining = ctx.remaining();
    let cap = |default: Duration| capped_timeout(default, remaining);
    builder
        .config()
        .timeout_resolve(Some(cap(TIMEOUT_CONNECT)))
        .timeout_connect(Some(cap(TIMEOUT_CONNECT)))
        .timeout_send_request(Some(cap(TIMEOUT_SEND_REQUEST)))
        .timeout_recv_response(Some(cap(TIMEOUT_RECV_RESPONSE)))
        .timeout_send_body(Some(cap(TIMEOUT_SEND_BODY)))
        .timeout_recv_body(Some(cap(TIMEOUT_RECV_BODY)))
        .timeout_per_read(Some(cap(TIMEOUT_RECV_RESPONSE)))
        .timeout_per_write(Some(cap(TIMEOUT_SEND_REQUEST)))
        .timeout_per_call(Some(cap(TIMEOUT_PER_CALL)))
        .timeout_global(Some(capped_timeout(TIMEOUT_GLOBAL, remaining)))
        .build()
}

impl S3Store {
    pub fn new(s3: &S3Settings, clock: Arc<dyn Clock>) -> Result<Self, String> {
        let endpoint = parse_endpoint(s3.endpoint())?;
        if !s3.path_style() && endpoint.host.contains(':') {
            return Err("virtual-host style requires a DNS endpoint host".into());
        }
        let mut tls = TlsConfig::builder().provider(TlsProvider::Rustls);
        tls = tls.unversioned_rustls_crypto_provider(tls_provider());
        if let Some(ca) = s3.ca_file() {
            let bytes = crate::fs::read_capped_anchored(ca, CA_CAP)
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
        let https_only = endpoint.scheme.as_str() == "https";
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .https_only(https_only)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .tls_config(tls.build())
            .timeout_connect(Some(TIMEOUT_CONNECT))
            .timeout_send_request(Some(TIMEOUT_SEND_REQUEST))
            .timeout_recv_response(Some(TIMEOUT_RECV_RESPONSE))
            .timeout_send_body(Some(TIMEOUT_SEND_BODY))
            .timeout_recv_body(Some(TIMEOUT_RECV_BODY))
            .timeout_global(Some(TIMEOUT_GLOBAL))
            .timeout_per_call(Some(TIMEOUT_PER_CALL))
            .build()
            .into();
        Ok(Self {
            s3: s3.clone(),
            endpoint,
            agent,
            clock,
        })
    }

    fn with_retry<T>(
        &self,
        ctx: &Ctx,
        mut op: impl FnMut() -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut attempt = 0u32;
        loop {
            ctx.check().map_err(|_| StoreError::Aborted)?;
            match op() {
                Ok(value) => return Ok(value),
                Err(err)
                    if matches!(err, StoreError::Transient(_)) && attempt + 1 < MAX_ATTEMPTS =>
                {
                    attempt += 1;
                    let backoff = Duration::from_millis(100u64 << attempt);
                    let delay = match ctx.remaining() {
                        Some(r) if r.is_zero() => return Err(StoreError::Aborted),
                        Some(r) => r.min(backoff),
                        None => backoff,
                    };
                    std::thread::sleep(delay);
                    if ctx.check().is_err() {
                        return Err(StoreError::Aborted);
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn execute_once(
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
        let response = with_budget(builder, ctx)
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

    fn put_bytes_inner(
        &self,
        key: &str,
        bytes: &[u8],
        payload_hash: &str,
        condition: Option<(&str, &str)>,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        let signed = self.sign("PUT", Some(key), &[], payload_hash, ctx)?;
        let mut request = with_budget(self.agent.put(&signed.url), ctx)
            .header("Authorization", signed.auth.as_str())
            .header("x-amz-date", signed.amz_date.as_str())
            .header("x-amz-content-sha256", payload_hash);
        if let Some((name, value)) = condition {
            request = request.header(name, value);
        }
        let response = request.send(bytes).map_err(map_ureq)?;
        if ctx.check().is_err() {
            return Err(StoreError::Aborted);
        }
        check_status(&response)
    }

    fn delete_once(&self, key: &str, ctx: &Ctx) -> Result<(), StoreError> {
        validate_key(key)?;
        let response = self.execute_once("DELETE", Some(key), Vec::new(), ctx)?;
        let status = response.status().as_u16();
        if (200..300).contains(&status) || status == 404 {
            Ok(())
        } else {
            Err(status_error(status))
        }
    }
}

fn map_ureq(error: ureq::Error) -> StoreError {
    match error {
        ureq::Error::StatusCode(code) => status_error(code),
        ureq::Error::Io(ref io)
            if io
                .get_ref()
                .is_some_and(|inner| inner.is::<rustls::Error>()) =>
        {
            StoreError::Local(error.to_string())
        }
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
        409 | 412 => StoreError::Conflict,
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
        validate_key(key)?;
        if ctx.check().is_err() {
            return Err(StoreError::Aborted);
        }
        let payload_hash = checked_hash(bytes)?;
        self.with_retry(ctx, || {
            self.put_bytes_inner(key, bytes, &payload_hash, None, ctx)
        })
    }

    fn put_bytes_versioned(
        &self,
        key: &str,
        bytes: &[u8],
        expected: Option<&str>,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        validate_key(key)?;
        if ctx.check().is_err() {
            return Err(StoreError::Aborted);
        }
        let payload_hash = checked_hash(bytes)?;
        let condition = expected
            .map(|version| ("If-Match", version))
            .unwrap_or(("If-None-Match", "*"));
        let result = self.with_retry(ctx, || {
            self.put_bytes_inner(key, bytes, &payload_hash, Some(condition), ctx)
        });
        match result {
            // A retry after an ambiguous timeout can conflict with our own
            // committed write. Reconcile against the capped remote object.
            Err(StoreError::Conflict) => match self.get_bytes(key, bytes.len(), ctx) {
                Ok(Some(remote)) if remote == bytes => Ok(()),
                Err(StoreError::Aborted) => Err(StoreError::Aborted),
                _ => Err(StoreError::Conflict),
            },
            other => other,
        }
    }

    fn put_file(
        &self,
        key: &str,
        path: &Path,
        size: u64,
        sha256: &ContentHash,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        validate_key(key)?;
        self.upload_file(key, path, size, sha256, ctx)
    }

    fn get_bytes(
        &self,
        key: &str,
        max_bytes: usize,
        ctx: &Ctx,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        validate_key(key)?;
        self.with_retry(ctx, || {
            let response = self.execute_once("GET", Some(key), Vec::new(), ctx)?;
            let status = response.status().as_u16();
            if status == 404 {
                return Ok(None);
            }
            if !(200..300).contains(&status) {
                return Err(status_error(status));
            }
            Self::read_capped(response, max_bytes, ctx).map(Some)
        })
    }

    fn get_bytes_versioned(
        &self,
        key: &str,
        max_bytes: usize,
        ctx: &Ctx,
    ) -> Result<Option<VersionedBytes>, StoreError> {
        validate_key(key)?;
        self.with_retry(ctx, || {
            let response = self.execute_once("GET", Some(key), Vec::new(), ctx)?;
            let status = response.status().as_u16();
            if status == 404 {
                return Ok(None);
            }
            if !(200..300).contains(&status) {
                return Err(status_error(status));
            }
            let version = response
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| StoreError::Permanent("missing etag header".into()))?;
            let bytes = Self::read_capped(response, max_bytes, ctx)?;
            Ok(Some(VersionedBytes { bytes, version }))
        })
    }

    fn get_to_file(
        &self,
        key: &str,
        dst: &Path,
        expect: &Expect,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        validate_key(key)?;
        self.with_retry(ctx, || self.get_to_file_once(key, dst, expect, ctx))
    }

    fn head(&self, key: &str, ctx: &Ctx) -> Result<Option<ObjectMeta>, StoreError> {
        validate_key(key)?;
        self.with_retry(ctx, || {
            let response = self.execute_once("HEAD", Some(key), Vec::new(), ctx)?;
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
        })
    }

    fn list(&self, prefix: &str, ctx: &Ctx) -> Result<Vec<ListedObject>, StoreError> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        let mut seen_tokens: BTreeSet<String> = BTreeSet::new();
        let mut total_bytes = 0usize;
        for _page in 0..LIST_MAX_PAGES {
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
            let page = self.with_retry(ctx, || {
                let response = self.execute_once("GET", None, query.clone(), ctx)?;
                let status = response.status().as_u16();
                if !(200..300).contains(&status) {
                    return Err(status_error(status));
                }
                let bytes = Self::read_capped(response, LIST_CAP, ctx)?;
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| StoreError::Permanent("listing is not UTF-8".into()))?;
                let parsed = parse_list(text).map_err(StoreError::Permanent)?;
                Ok((parsed, bytes.len()))
            })?;
            let (page, page_bytes) = page;
            total_bytes = total_bytes.saturating_add(page_bytes);
            if total_bytes > LIST_MAX_BYTES {
                return Err(StoreError::Permanent("listing exceeded byte cap".into()));
            }
            if out.len().saturating_add(page.objects.len()) > LIST_MAX_OBJECTS {
                return Err(StoreError::Permanent("listing exceeded object cap".into()));
            }
            out.extend(page.objects);
            match page.next_token {
                Some(tok) if !tok.is_empty() => {
                    if !seen_tokens.insert(tok.clone()) {
                        return Err(StoreError::Permanent(
                            "listing repeated continuation token".into(),
                        ));
                    }
                    token = Some(tok);
                }
                _ => return Ok(out),
            }
        }
        Err(StoreError::Permanent("listing exceeded page cap".into()))
    }

    fn delete(&self, key: &str, ctx: &Ctx) -> Result<(), StoreError> {
        validate_key(key)?;
        self.with_retry(ctx, || self.delete_once(key, ctx))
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

#[cfg(test)]
mod tests {
    use super::{TIMEOUT_GLOBAL, capped_timeout, tls_provider};
    use rustls::NamedGroup;
    use std::time::Duration;

    #[test]
    fn request_budget_timeouts_are_capped_by_the_global_limit() {
        assert_eq!(capped_timeout(TIMEOUT_GLOBAL, None), TIMEOUT_GLOBAL);
        assert_eq!(
            capped_timeout(TIMEOUT_GLOBAL, Some(Duration::from_secs(3600))),
            TIMEOUT_GLOBAL
        );
        assert_eq!(
            capped_timeout(TIMEOUT_GLOBAL, Some(Duration::from_secs(5))),
            Duration::from_secs(5)
        );
        assert_eq!(
            capped_timeout(TIMEOUT_GLOBAL, Some(Duration::ZERO)),
            Duration::from_millis(1)
        );
    }

    #[test]
    fn tls_provider_offers_post_quantum_key_exchange() {
        let provider = tls_provider();
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|group| group.name() == NamedGroup::X25519MLKEM768),
            "provider must include X25519MLKEM768"
        );
    }
}
