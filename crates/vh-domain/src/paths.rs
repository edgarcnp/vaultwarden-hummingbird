//! Allowlisted path types and the container/state layout.
//!
//! Every durable local resource has exactly one logical name. Nothing outside
//! the explicit allowlist can be synced, and no user-supplied filename can
//! collide with supervisor-owned files because all owned paths are fixed here.

use std::fmt;
use std::path::{Component, Path, PathBuf};

/// Maximum number of components in a logical relative path.
const MAX_COMPONENTS: usize = 64;
/// Maximum byte length of a logical relative path.
const MAX_PATH_BYTES: usize = 1024;

/// A validated, relative, slash-separated durable path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelativePath(String);

impl RelativePath {
    /// Parse and validate a logical path.
    pub fn parse(input: &str) -> Result<Self, PathError> {
        if input.is_empty() {
            return Err(PathError::new("path is empty"));
        }
        if input.len() > MAX_PATH_BYTES {
            return Err(PathError::new("path is too long"));
        }
        if input.trim() != input {
            return Err(PathError::new("path has leading or trailing whitespace"));
        }
        if input.starts_with('/') || input.ends_with('/') {
            return Err(PathError::new(
                "path must be relative without a trailing slash",
            ));
        }
        if input.contains('\\') {
            return Err(PathError::new("path must use '/' separators"));
        }
        let mut count = 0usize;
        for part in input.split('/') {
            count += 1;
            if count > MAX_COMPONENTS {
                return Err(PathError::new("path has too many components"));
            }
            if part.is_empty() || part == "." || part == ".." {
                return Err(PathError::new("path contains an empty or dot component"));
            }
            if part.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(PathError::new(
                    "path contains whitespace or a control character",
                ));
            }
        }
        Ok(Self(input.to_owned()))
    }

    /// The normalized string form.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Component iterator.
    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    /// Join a validated child suffix.
    pub fn join(&self, suffix: &str) -> Result<Self, PathError> {
        Self::parse(&format!("{}/{}", self.0, suffix))
    }
}

impl fmt::Display for RelativePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Path validation failure; messages are safe to log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathError(String);

impl PathError {
    fn new(msg: &str) -> Self {
        Self(msg.to_owned())
    }
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PathError {}

/// Durability class of a synced file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DurableClass {
    /// Needed to boot: node identity, certs, signing keys, vault config.
    Critical,
    /// User content restored after start: attachments and Sends.
    Bulk,
}

/// Fixed volume layout. Container paths are /data and /state; tests
/// construct other roots directly and never through environment knobs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    data_root: PathBuf,
    state_root: PathBuf,
}

impl Layout {
    /// The production container layout.
    pub fn container() -> Self {
        Self::new("/data", "/state")
    }

    /// Build a layout with explicit roots (test or embedded use).
    pub fn new(data_root: impl Into<PathBuf>, state_root: impl Into<PathBuf>) -> Self {
        Self {
            data_root: data_root.into(),
            state_root: state_root.into(),
        }
    }

    pub fn data_root(&self) -> &Path {
        &self.data_root
    }

    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    /// tailscaled-owned subtree (chosen with a basename Tailscale does not
    /// chmod to 0700, avoiding the legacy symlink workaround).
    pub fn node_dir(&self) -> PathBuf {
        self.state_root.join("node")
    }

    pub fn node_state_file(&self) -> PathBuf {
        self.node_dir().join("tailscaled.state")
    }

    pub fn node_socket(&self) -> PathBuf {
        self.node_dir().join("tailscaled.sock")
    }

    pub fn node_cert_dir(&self) -> PathBuf {
        self.node_dir().join("certs")
    }

    /// Supervisor-only directory: sidecars, staging, env file.
    pub fn control_dir(&self) -> PathBuf {
        self.state_root.join("control")
    }

    pub fn sidecars_dir(&self) -> PathBuf {
        self.control_dir().join("sidecars")
    }

    pub fn staging_dir(&self) -> PathBuf {
        self.control_dir().join("staging")
    }

    /// Fixed operator environment file location.
    pub fn env_file(&self) -> PathBuf {
        self.control_dir().join("env")
    }

    /// Fixed Vaultwarden database path.
    pub fn db_path(&self) -> PathBuf {
        self.data_root.join("db.sqlite3")
    }
}

impl Default for Layout {
    fn default() -> Self {
        Self::container()
    }
}

/// Whether rel is in the durable-set allowlist.
pub fn is_allowed(rel: &RelativePath) -> bool {
    let parts: Vec<&str> = rel.components().collect();
    match parts.as_slice() {
        ["node", "state"] => true,
        ["node", "certs", rest @ ..] if !rest.is_empty() => true,
        ["vault", "config.json"] => true,
        ["vault", "rsa_key.pem"] | ["vault", "rsa_key.pub.pem"] => true,
        ["vault", "attachments", rest @ ..] if !rest.is_empty() => true,
        ["vault", "sends", rest @ ..] if !rest.is_empty() => true,
        _ => false,
    }
}

/// Map a logical path to its fixed local path, or None if not allowlisted.
pub fn local_path(layout: &Layout, rel: &RelativePath) -> Option<PathBuf> {
    if !is_allowed(rel) {
        return None;
    }
    let parts: Vec<&str> = rel.components().collect();
    match parts.as_slice() {
        ["node", "state"] => Some(layout.node_state_file()),
        ["node", "certs", rest @ ..] => {
            let mut path = layout.node_cert_dir();
            for part in rest {
                path.push(part);
            }
            Some(path)
        }
        ["vault", rest @ ..] => {
            let mut path = layout.data_root.clone();
            for part in rest {
                path.push(part);
            }
            Some(path)
        }
        _ => None,
    }
}

/// Map a local path under the layout back to its logical path, if allowlisted.
pub fn logical_path_from_local(layout: &Layout, local: &Path) -> Option<RelativePath> {
    if let Ok(rest) = local.strip_prefix(&layout.data_root) {
        let mut logical = String::from("vault");
        if !append_components(&mut logical, rest) {
            return None;
        }
        let rel = RelativePath::parse(&logical).ok()?;
        return is_allowed(&rel).then_some(rel);
    }
    if local == layout.node_state_file() {
        return RelativePath::parse("node/state").ok();
    }
    if let Ok(rest) = local.strip_prefix(layout.node_cert_dir()) {
        let mut logical = String::from("node/certs");
        if !append_components(&mut logical, rest) {
            return None;
        }
        let rel = RelativePath::parse(&logical).ok()?;
        return is_allowed(&rel).then_some(rel);
    }
    None
}

fn append_components(out: &mut String, path: &Path) -> bool {
    let mut any = false;
    for comp in path.components() {
        match comp {
            Component::Normal(part) => {
                let Some(part) = part.to_str() else {
                    return false;
                };
                out.push('/');
                out.push_str(part);
                any = true;
            }
            _ => return false,
        }
    }
    any
}

/// Durability class of an allowlisted path; None for foreign paths.
pub fn durable_class(layout: &Layout, rel: &RelativePath) -> Option<DurableClass> {
    local_path(layout, rel)?;
    let parts: Vec<&str> = rel.components().collect();
    match parts.as_slice() {
        ["vault", "attachments", ..] | ["vault", "sends", ..] => Some(DurableClass::Bulk),
        _ => Some(DurableClass::Critical),
    }
}

/// Whether local deletion of this path is allowed to become a tombstone.
/// Identity, certificates, signing keys, and vault config are never deletable.
pub fn is_deletable_relative(rel: &RelativePath) -> bool {
    let parts: Vec<&str> = rel.components().collect();
    match parts.as_slice() {
        ["vault", "attachments", rest @ ..] | ["vault", "sends", rest @ ..] => !rest.is_empty(),
        _ => false,
    }
}

pub fn is_deletable(layout: &Layout, rel: &RelativePath) -> bool {
    local_path(layout, rel).is_some() && is_deletable_relative(rel)
}
