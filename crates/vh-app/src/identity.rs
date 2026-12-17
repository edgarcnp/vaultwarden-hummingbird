//! Stable identity hash for per-bucket sidecars.
use vh_domain::config::S3Settings;
use vh_platform::hash::sha256_bytes;

pub fn sidecar_identity(s3: &S3Settings) -> Result<String, String> {
    let identity = format!("{}\n{}\n{}", s3.endpoint(), s3.bucket(), s3.prefix());
    let digest = sha256_bytes(identity.as_bytes())
        .map_err(|e| format!("cannot compute sidecar identity: {e}"))?;
    Ok(digest.as_str().chars().take(16).collect())
}
