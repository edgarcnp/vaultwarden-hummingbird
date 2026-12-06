//! The durable set: which files sync to and from the bucket. It covers the
//! machine's identity (`tailscaled.state`, `certs/**`) on the
//! supervisor-only `/state` volume, plus the vault's own data (`rsa_key*`,
//! `config.json`, `attachments/**`, and `sends/**`) on `/data`. Bucket keys
//! are the historical names, independent of which local volume holds the
//! file, so an existing bucket restores into either layout unchanged.
//!
//! Pure policy, no I/O against the bucket — both sync directions filter
//! through it (what push may upload is exactly what pull may write), so
//! the set lives in one auditable place.
//!
//! The bucket holds secrets and user data: whatever passes here is what
//! a bucket writer could plant on a volume, so keep the set to files that
//! are safe to restore wholesale.
//!
//! Enumeration and upload are descriptor-anchored (`openat` with
//! `O_NOFOLLOW` per component), so a vault-created symlink in the tree can
//! neither redirect the scan nor the upload. A scan that cannot prove the
//! complete set is a failed push: the deletion lifecycle never runs on a
//! partial view.

#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;

use crate::config::SUPERVISOR_STATE;

/// Recursive trees on the vault data volume, as bucket-relative names.
pub(super) const DATA_TREES: [&str; 2] = ["attachments", "sends"];
/// Recursive trees on the supervisor state volume. Tailscale's cert cache
/// lives under its `--statedir`, which is the state file's parent.
pub(super) const STATE_TREES: [&str; 1] = ["certs"];

/// The two local volumes behind one bucket namespace. One is the vault's
/// writable data volume; the other is the supervisor-only state volume.
#[derive(Clone, Debug)]
pub(super) struct Roots {
    /// The vault data volume (`/data` in production).
    pub(super) data: PathBuf,
    /// The supervisor-only state volume (`/state` in production).
    pub(super) state: PathBuf,
}

impl Roots {
    /// The production volumes.
    pub(super) fn production() -> Self {
        Self {
            data: PathBuf::from("/data"),
            state: PathBuf::from(SUPERVISOR_STATE),
        }
    }

    /// A single scratch directory for both roles (tests).
    #[cfg(test)]
    pub(super) fn one(root: &Path) -> Self {
        Self {
            data: root.to_path_buf(),
            state: root.to_path_buf(),
        }
    }

    /// Which volume owns a bucket-relative path: the identity file and the
    /// cert tree live on the state volume, everything else on data.
    fn owns_state(&self, rel: &str, state_file: Option<&str>) -> bool {
        state_file == Some(rel) || rel == "tailscaled.state" || rel.starts_with("certs/")
    }

    /// The local root for a rel: `/state/tailscale` for the identity and
    /// cert tree, `/data` otherwise.
    pub(super) fn local_root(&self, rel: &str, state_file: Option<&str>) -> PathBuf {
        if self.owns_state(rel, state_file) {
            self.state.join("tailscale")
        } else {
            self.data.clone()
        }
    }

    /// The local path a synced file is read from or written to.
    pub(super) fn local(&self, rel: &str, state_file: Option<&str>) -> PathBuf {
        self.local_root(rel, state_file).join(rel)
    }
}

/// Exact mode for a downloaded file: supervisor-owned and group-writable, so the
/// owning service reads through its group, never through world access.
pub(super) const DOWNLOAD_MODE: u32 = 0o660;

/// Whether the tombstone lifecycle may remove a path. Identity and certs never
/// are: a transient volume loss must not erase the machine's identity.
pub(super) fn is_deletable(rel: &str) -> bool {
    rel == "config.json" || rel.starts_with("attachments/") || rel.starts_with("sends/")
}

/// Whether a synced path is user content restored after the vault starts.
/// The boot pass restores identity, keys, config, and certs only, so a large
/// attachment tree cannot delay Tailscale or the gate; the bulk task fills
/// these paths once the vault is running.
pub(super) fn is_bulk(rel: &str) -> bool {
    rel.starts_with("attachments/") || rel.starts_with("sends/")
}

/// Whether a bucket-relative path is inside the durable set. Traversal,
/// absolute paths, control characters, and `.vw-part` staging names never pass;
/// a user `.part` file does, and a custom state file only as a direct child.
pub(super) fn is_synced_file(rel: &str, state_file: Option<&str>) -> bool {
    if rel.is_empty()
        || rel.trim() != rel
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || rel.chars().any(char::is_control)
        || crate::util::fs::is_partial_name(rel)
        || rel.split('/').count() > MAX_SYNC_COMPONENTS
    {
        return false;
    }
    // Only normal components. A `..` inside a name (`foo..bar`) is a name;
    // a `..` component is traversal.
    if !std::path::Path::new(rel)
        .components()
        .all(|part| matches!(part, std::path::Component::Normal(_)))
    {
        return false;
    }
    if rel == "tailscaled.state"
        || rel == "config.json"
        || (state_file == Some(rel) && !rel.contains('/'))
        || (rel.starts_with("rsa_key") && !rel.contains('/'))
    {
        return true;
    }
    match rel.split_once('/') {
        Some((dir, _)) => DATA_TREES.contains(&dir) || STATE_TREES.contains(&dir),
        None => false,
    }
}

/// Bound on the entries one scan may materialize. The manifest itself is
/// capped at 4 MiB (~40k paths); a larger local tree is refused rather than
/// letting a hostile or broken tree exhaust PID 1.
pub(super) const MAX_SCAN_ENTRIES: usize = 50_000;

/// Bound on directory nesting. The tree is user-controlled; a depth this
/// large is already pathological and keeps recursion/FD use bounded.
pub(super) const MAX_SCAN_DEPTH: usize = 32;

/// Bound on bucket-path components: the tree name, up to [`MAX_SCAN_DEPTH`]
/// directories, and the file. Deeper keys are rejected so a pull cannot create
/// a tree the next push would refuse.
const MAX_SYNC_COMPONENTS: usize = MAX_SCAN_DEPTH + 2;

mod scan;
#[cfg(test)]
pub(super) use scan::ScanError;
pub(super) use scan::{clear_partials, local_synced_files};

#[cfg(test)]
mod tests;
