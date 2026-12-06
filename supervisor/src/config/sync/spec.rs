//! S3 connection settings shared by state sync and DB backup. `remote` keeps
//! its `name:bucket[/prefix]` shape but is parsed here into a [`RemoteSpec`],
//! the parts the in-crate S3 client needs; no external tool consumes it.

use std::time::Duration;

use anyhow::bail;

use crate::s3::{BucketStyle, RemoteSpec};

/// S3-backed persistence for the durable set across `/data` and `/state`
/// (opt-in): the same tailnet node, vaultwarden RSA keys, and user content
/// survive ephemeral redeploys.
#[derive(Clone)]
pub struct SyncConfig {
    /// the remote as configured (e.g. `r2:vw-state/sub`), for logs
    pub remote: String,
    /// the resolved bucket/prefix/credentials/endpoint
    pub target: RemoteSpec,
    /// periodic push cadence (0 disables periodic pushes)
    pub interval: Duration,
    /// State file name directly under the state root, so sync carries the
    /// identity and the daemon's derived cert cache (`<root>/certs`). `None` =
    /// `mem:` or outside the root; the default `tailscaled.state` name still passes.
    pub state_file: Option<String>,
}

impl SyncConfig {
    /// Build from raw knob values; the endpoint is required, with no provider
    /// default. `Err` names the problem so callers can degrade, not guess.
    pub fn new(
        remote: String,
        key_id: String,
        key_secret: String,
        endpoint: String,
        interval: Duration,
    ) -> anyhow::Result<Self> {
        let endpoint = endpoint.trim();
        if endpoint.is_empty() {
            bail!(
                "SUPERVISOR_S3_ENDPOINT is required; every S3-compatible provider \
                 (AWS included) is configured by its endpoint"
            );
        }
        // A bare host gets the safe scheme; an explicit one is validated.
        let endpoint = if endpoint.contains("://") {
            endpoint.to_string()
        } else {
            format!("https://{endpoint}")
        };
        // Validate at config resolution, before a boot can depend on it.
        // The client repeats the parse and enforces the HTTP policy
        // (defense in depth).
        let parsed: url::Url = endpoint
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid SUPERVISOR_S3_ENDPOINT: {e}"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            bail!("SUPERVISOR_S3_ENDPOINT must use http or https");
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            bail!(
                "SUPERVISOR_S3_ENDPOINT must not embed credentials; use \
                 SUPERVISOR_S3_ACCESS_KEY_ID and SUPERVISOR_S3_SECRET_ACCESS_KEY"
            );
        }
        let target = parse_remote(&remote, key_id, key_secret, parsed)?;
        Ok(Self {
            remote,
            target,
            interval,
            state_file: None,
        })
    }

    /// Point sync at `rel`, a file name directly under the state root. Unsafe
    /// names (empty, separator, traversal, control character) leave it `None`.
    pub fn set_state_file_rel(&mut self, rel: &str) {
        let safe = !rel.is_empty()
            && rel.trim() == rel
            && rel != "."
            && rel != ".."
            && !rel.contains('/')
            && !rel.chars().any(char::is_control)
            && !crate::util::fs::is_partial_name(rel);
        self.state_file = safe.then(|| rel.to_string());
    }

    /// The sync's bucket-relative key prefix (empty, or ending in `/`).
    pub fn prefix(&self) -> &str {
        &self.target.prefix
    }

    /// The bucket-addressing identity shared by every local sidecar:
    /// bucket, normalized prefix, and endpoint origin. The remote label
    /// (`r2:`, `s3:`, …) is documentation and is deliberately excluded,
    /// so relabeling the same bucket does not fork the sidecars.
    pub fn identity(&self) -> String {
        format!(
            "{}\0{}\0{}",
            self.target.bucket,
            self.target.prefix,
            self.target.endpoint.origin().ascii_serialization()
        )
    }

    /// A short stable key for [`Self::identity`].
    pub fn identity_key(&self) -> String {
        crate::util::hash::sha256_bytes(self.identity().as_bytes())[..16].to_string()
    }

    /// A local sidecar name scoped to this identity, e.g.
    /// `.sync-cache-<key>`. A sidecar written for a different bucket,
    /// prefix, or endpoint is ignored rather than inherited.
    pub fn sidecar_name(&self, kind: &str) -> String {
        format!(".{kind}-{}", self.identity_key())
    }

    /// Permit plaintext HTTP to a non-loopback endpoint (opt-in).
    pub fn set_allow_http(&mut self, allow: bool) {
        self.target.allow_http = allow;
    }

    /// A PEM CA bundle replacing the built-in roots.
    pub fn set_ca_file(&mut self, path: String) {
        self.target.ca_file = Some(path);
    }

    /// Override the SigV4 signing region.
    pub fn set_region(&mut self, region: String) {
        self.target.region = Some(region);
    }

    /// Path-style or virtual-hosted bucket addressing.
    pub fn set_style(&mut self, style: BucketStyle) {
        self.target.style = style;
    }
}

/// Parse `name:bucket[/prefix]` into a [`RemoteSpec`]; the legacy name before
/// the colon is accepted and ignored. Reject buckets that could change the
/// request URL, and normalize a non-empty prefix to end with `/`.
fn parse_remote(
    remote: &str,
    key_id: String,
    key_secret: String,
    endpoint: url::Url,
) -> anyhow::Result<RemoteSpec> {
    let Some((_, path)) = remote.split_once(':') else {
        bail!("must be remote:bucket[/prefix]");
    };
    let path = path.trim();
    let (bucket, prefix) = match path.split_once('/') {
        Some((b, p)) => (b, p),
        None => (path, ""),
    };
    if bucket.is_empty()
        || bucket == "."
        || bucket == ".."
        || bucket.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, ':' | '/' | '?' | '#' | '%')
        })
    {
        bail!(
            "bucket must be non-empty and free of whitespace, control characters, \
             ':', '/', '?', '#', '%', and '.'/'..' segments"
        );
    }
    // Empty stays empty; anything else becomes a directory-style prefix.
    let prefix = prefix.trim_start_matches('/');
    let prefix = if prefix.is_empty() {
        String::new()
    } else {
        format!("{prefix}/")
    };
    Ok(RemoteSpec {
        bucket: bucket.to_string(),
        prefix,
        key_id,
        key_secret,
        endpoint,
        allow_http: false,
        ca_file: None,
        region: None,
        style: BucketStyle::Path,
    })
}

#[cfg(test)]
mod tests {
    //! Remote parsing, endpoint validation, and identity-name safety.

    use std::time::Duration;

    use super::*;

    /// Parse `remote` and return its bucket and prefix.
    fn ok(remote: &str) -> (String, String) {
        let cfg = SyncConfig::new(
            remote.into(),
            "id".into(),
            "secret".into(),
            "https://s3.example.invalid".into(),
            Duration::from_secs(60),
        )
        .expect("valid remote");
        (cfg.target.bucket, cfg.target.prefix)
    }

    #[test]
    fn remotes_parse_into_bucket_and_prefix() {
        assert_eq!(ok("r2:vw-state"), ("vw-state".into(), String::new()));
        assert_eq!(ok("r2:vw-state/sub"), ("vw-state".into(), "sub/".into()));
        // trailing slash on the bucket alone stays root
        assert_eq!(ok("r2:vw-state/"), ("vw-state".into(), String::new()));
        // nested prefix keeps its structure
        assert_eq!(ok("s3:bucket/a/b"), ("bucket".into(), "a/b/".into()));
        // leading slash in the path is normalized away
        assert_eq!(ok("r2:vw-state//sub"), ("vw-state".into(), "sub/".into()));
        // the legacy name is accepted verbatim, whatever it holds
        assert_eq!(ok("my rem:vw-state"), ("vw-state".into(), String::new()));
    }

    #[test]
    fn invalid_remotes_are_rejected() {
        for remote in [
            "no-colon-here", // would once have meant a local path
            "r2:",           // empty bucket
            "r2:/sub",       // empty bucket before the slash
            "r2:my bucket",  // whitespace
            "r2:vw:state",   // colon in the bucket
            "r2:.",          // path segment
            "r2:..",         // path segment
            "r2:a?b",        // query delimiter
            "r2:a#b",        // fragment delimiter
            "r2:a%b",        // percent escape
            "r2:a\tb",       // control character
        ] {
            assert!(
                SyncConfig::new(
                    remote.into(),
                    "id".into(),
                    "secret".into(),
                    "https://s3.example.invalid".into(),
                    Duration::from_secs(60)
                )
                .is_err(),
                "{remote} must be rejected"
            );
        }
    }

    /// The synced identity name is a single normal component directly under
    /// the state root: no separators, traversal, or control characters.
    #[test]
    fn state_file_rel_is_a_single_safe_component() {
        let mut cfg = SyncConfig::new(
            "r2:vw-state".into(),
            "id".into(),
            "secret".into(),
            "https://s3.example.invalid".into(),
            Duration::from_secs(60),
        )
        .expect("valid config");
        cfg.set_state_file_rel("tailscaled.state");
        assert_eq!(cfg.state_file.as_deref(), Some("tailscaled.state"));
        for rel in ["", ".", "..", "../etc/passwd", "sub/node.state", "a\nb"] {
            cfg.set_state_file_rel(rel);
            assert_eq!(cfg.state_file, None, "{rel:?} must not be mapped");
        }
    }

    /// The endpoint is parsed at resolution, not only at first request.
    #[test]
    fn malformed_endpoint_is_rejected() {
        assert!(
            SyncConfig::new(
                "r2:vw-state".into(),
                "id".into(),
                "secret".into(),
                "not a url".into(),
                Duration::from_secs(60)
            )
            .is_err()
        );
        assert!(
            SyncConfig::new(
                "r2:vw-state".into(),
                "id".into(),
                "secret".into(),
                "ftp://example.invalid".into(),
                Duration::from_secs(60)
            )
            .is_err()
        );
        assert!(
            SyncConfig::new(
                "r2:vw-state".into(),
                "id".into(),
                "secret".into(),
                "https://user:pass@s3.example.invalid".into(),
                Duration::from_secs(60)
            )
            .is_err()
        );
    }

    /// A bare host gets HTTPS; an explicit scheme is preserved.
    #[test]
    fn endpoint_defaults_to_https() {
        let cfg = SyncConfig::new(
            "r2:vw-state".into(),
            "id".into(),
            "secret".into(),
            "s3.example.invalid".into(),
            Duration::from_secs(60),
        )
        .expect("bare host");
        assert_eq!(cfg.target.endpoint.as_str(), "https://s3.example.invalid/");
        let cfg = SyncConfig::new(
            "r2:vw-state".into(),
            "id".into(),
            "secret".into(),
            "https://s3.example.invalid".into(),
            Duration::from_secs(60),
        )
        .expect("explicit https");
        assert_eq!(cfg.target.endpoint.as_str(), "https://s3.example.invalid/");
    }

    /// No provider is a default: the endpoint is required, AWS included.
    #[test]
    fn empty_endpoint_is_rejected() {
        assert!(
            SyncConfig::new(
                "r2:vw-state".into(),
                "id".into(),
                "secret".into(),
                String::new(),
                Duration::from_secs(60)
            )
            .is_err()
        );
    }

    /// One identity for every sidecar: bucket, normalized prefix, and
    /// endpoint origin. The label is documentation and is ignored.
    #[test]
    fn sidecar_identity_is_bucket_prefix_and_endpoint() {
        let base = SyncConfig::new(
            "r2:vw-state".into(),
            "id".into(),
            "secret".into(),
            "https://s3.example.invalid".into(),
            Duration::from_secs(60),
        )
        .expect("valid config");
        let relabeled = SyncConfig::new(
            "s3:vw-state".into(),
            "id".into(),
            "secret".into(),
            "https://s3.example.invalid".into(),
            Duration::from_secs(60),
        )
        .expect("valid config");
        assert_eq!(base.identity_key(), relabeled.identity_key());
        assert_eq!(
            base.sidecar_name("sync-cache"),
            format!(".sync-cache-{}", base.identity_key())
        );

        for (remote, endpoint) in [
            ("r2:other", "https://s3.example.invalid"),
            ("r2:vw-state/prefix", "https://s3.example.invalid"),
            ("r2:vw-state", "https://other.example.invalid"),
        ] {
            let other = SyncConfig::new(
                remote.into(),
                "id".into(),
                "secret".into(),
                endpoint.into(),
                Duration::from_secs(60),
            )
            .expect("valid config");
            assert_ne!(
                base.identity_key(),
                other.identity_key(),
                "{remote} at {endpoint} must be a different identity"
            );
        }
    }
}
