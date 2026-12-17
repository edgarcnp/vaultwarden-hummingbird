//! Endpoint parsing, bucket/key URI construction, and SigV4 signing for S3.

use vh_domain::ctx::Ctx;
use vh_domain::ports::StoreError;

use super::S3Store;
use super::sigv4::{self, AuthInput, authorization, encode_key, encode_query};

pub(super) struct Signed {
    pub(super) url: String,
    pub(super) amz_date: String,
    pub(super) auth: String,
}

impl S3Store {
    fn host_header(&self, host: &str) -> String {
        let base = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        match self.endpoint.port {
            Some(port) => format!("{base}:{port}"),
            None => base,
        }
    }

    fn target(&self, key: Option<&str>) -> Result<(String, String, String), StoreError> {
        let bucket = self.s3.bucket();
        if self.s3.path_style() {
            let host_header = self.host_header(&self.endpoint.host);
            let base_url = format!("{}://{}/{}", self.endpoint.scheme, host_header, bucket);
            let base_uri = format!("/{}", sigv4::uri_encode(bucket, false));
            match key {
                Some(key) => {
                    let encoded = encode_key(key);
                    Ok((
                        format!("{base_url}/{encoded}"),
                        format!("{base_uri}/{encoded}"),
                        host_header,
                    ))
                }
                None => Ok((base_url, base_uri, host_header)),
            }
        } else {
            let host = format!("{bucket}.{}", self.endpoint.host);
            let host_header = self.host_header(&host);
            let base_url = format!("{}://{}", self.endpoint.scheme, host_header);
            match key {
                Some(key) => {
                    let encoded = encode_key(key);
                    Ok((
                        format!("{base_url}/{encoded}"),
                        format!("/{encoded}"),
                        host_header,
                    ))
                }
                None => Ok((format!("{base_url}/"), "/".into(), host_header)),
            }
        }
    }

    pub(super) fn sign(
        &self,
        method: &str,
        key: Option<&str>,
        query: &[(String, String)],
        payload_hash: &str,
        ctx: &Ctx,
    ) -> Result<Signed, StoreError> {
        if ctx.check().is_err() {
            return Err(StoreError::Aborted);
        }
        let (base_url, canonical_uri, host) = self.target(key)?;
        let canonical_query = encode_query(query);
        let url = if canonical_query.is_empty() {
            base_url
        } else {
            format!("{base_url}?{canonical_query}")
        };
        let (date, amz_date) = sigv4::amz_dates(self.clock.now());
        let auth = authorization(&AuthInput {
            method,
            host: &host,
            canonical_uri: &canonical_uri,
            canonical_query: &canonical_query,
            payload_hash,
            region: self.s3.region(),
            access_key: self.s3.access_key(),
            secret_key: self.s3.secret_key(),
            date: &date,
            amz_date: &amz_date,
        });
        Ok(Signed {
            url,
            amz_date,
            auth,
        })
    }
}
