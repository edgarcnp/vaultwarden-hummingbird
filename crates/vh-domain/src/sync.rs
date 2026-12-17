//! Sync manifest/tombstone codecs and the pure push planner.

use std::collections::{BTreeMap, BTreeSet};

use crate::content::ContentHash;
use crate::paths::{RelativePath, is_allowed, is_deletable_relative};
use crate::sidecar::{CodecError, strict_lines};
use crate::time::Timestamp;

pub const SYNC_MANIFEST_HEADER: &str = "vh-sync-v1";
pub const TOMBSTONE_HEADER: &str = "vh-tomb-v1";
pub const MISSING_GRACE_SECS: u64 = 86_400;
pub const OBJECT_GC_GRACE_SECS: u64 = 86_400;
pub const TOMBSTONE_RETENTION_SECS: u64 = 30 * 86_400;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncEntry {
    pub hash: ContentHash,
    pub size: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncManifest {
    entries: BTreeMap<RelativePath, SyncEntry>,
}

impl SyncManifest {
    pub fn get(&self, path: &RelativePath) -> Option<&SyncEntry> {
        self.entries.get(path)
    }

    pub fn insert(&mut self, path: RelativePath, entry: SyncEntry) -> Option<SyncEntry> {
        self.entries.insert(path, entry)
    }

    pub fn remove(&mut self, path: &RelativePath) -> Option<SyncEntry> {
        self.entries.remove(path)
    }

    pub fn entries(&self) -> impl Iterator<Item = (&RelativePath, &SyncEntry)> {
        self.entries.iter()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn encode(&self) -> String {
        let mut out = String::from(SYNC_MANIFEST_HEADER);
        out.push('\n');
        for (path, entry) in &self.entries {
            out.push_str(&format!("{} {} {}\n", entry.hash, entry.size, path));
        }
        out
    }

    pub fn decode(input: &str, max_bytes: usize) -> Result<Self, CodecError> {
        if input.len() > max_bytes {
            return Err(CodecError::new(0, "manifest exceeds byte cap"));
        }
        let lines = strict_lines(input)?;
        match lines.first().copied() {
            Some(first) if first == SYNC_MANIFEST_HEADER => {}
            Some(_) => return Err(CodecError::new(1, "wrong manifest header")),
            None => return Err(CodecError::new(1, "missing manifest header")),
        }
        let mut manifest = Self::default();
        for (idx, line) in lines.iter().skip(1).enumerate() {
            let line_no = idx + 2;
            if line.is_empty() {
                return Err(CodecError::new(line_no, "empty manifest line"));
            }
            let parts: Vec<&str> = line.split(' ').collect();
            if parts.len() != 3 {
                return Err(CodecError::new(line_no, "expected <hash> <size> <path>"));
            }
            let hash = ContentHash::parse(parts[0])
                .map_err(|e| CodecError::new(line_no, e.to_string()))?;
            let size = parts[1]
                .parse::<u64>()
                .map_err(|_| CodecError::new(line_no, "invalid size"))?;
            let path = RelativePath::parse(parts[2])
                .map_err(|e| CodecError::new(line_no, e.to_string()))?;
            if !is_allowed(&path) {
                return Err(CodecError::new(
                    line_no,
                    "path is outside the durable-set allowlist",
                ));
            }
            if manifest.insert(path, SyncEntry { hash, size }).is_some() {
                return Err(CodecError::new(line_no, "duplicate path"));
            }
        }
        Ok(manifest)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tombstone {
    pub hash: ContentHash,
    pub size: u64,
    pub deleted_at: Timestamp,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tombstones {
    entries: BTreeMap<RelativePath, Tombstone>,
}

impl Tombstones {
    pub fn get(&self, path: &RelativePath) -> Option<&Tombstone> {
        self.entries.get(path)
    }

    pub fn insert(&mut self, path: RelativePath, tombstone: Tombstone) -> Option<Tombstone> {
        self.entries.insert(path, tombstone)
    }

    pub fn remove(&mut self, path: &RelativePath) -> Option<Tombstone> {
        self.entries.remove(path)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&RelativePath, &Tombstone)> {
        self.entries.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn encode(&self) -> String {
        let mut out = String::from(TOMBSTONE_HEADER);
        out.push('\n');
        for (path, t) in &self.entries {
            out.push_str(&format!(
                "{} {} {} {}\n",
                t.deleted_at, t.hash, t.size, path
            ));
        }
        out
    }

    pub fn decode(input: &str, max_bytes: usize) -> Result<Self, CodecError> {
        if input.len() > max_bytes {
            return Err(CodecError::new(0, "tombstones exceed byte cap"));
        }
        let lines = strict_lines(input)?;
        match lines.first().copied() {
            Some(first) if first == TOMBSTONE_HEADER => {}
            Some(_) => return Err(CodecError::new(1, "wrong tombstones header")),
            None => return Err(CodecError::new(1, "missing tombstones header")),
        }
        let mut out = Self::default();
        for (idx, line) in lines.iter().skip(1).enumerate() {
            let line_no = idx + 2;
            if line.is_empty() {
                return Err(CodecError::new(line_no, "empty tombstone line"));
            }
            let parts: Vec<&str> = line.split(' ').collect();
            if parts.len() != 4 {
                return Err(CodecError::new(
                    line_no,
                    "expected <deleted_at> <hash> <size> <path>",
                ));
            }
            let deleted_at = parts[0]
                .parse::<u64>()
                .map(Timestamp::from_unix)
                .map_err(|_| CodecError::new(line_no, "invalid timestamp"))?;
            let hash = ContentHash::parse(parts[1])
                .map_err(|e| CodecError::new(line_no, e.to_string()))?;
            let size = parts[2]
                .parse::<u64>()
                .map_err(|_| CodecError::new(line_no, "invalid size"))?;
            let path = RelativePath::parse(parts[3])
                .map_err(|e| CodecError::new(line_no, e.to_string()))?;
            if !is_allowed(&path) || !is_deletable_relative(&path) {
                return Err(CodecError::new(
                    line_no,
                    "path is not an allowlisted deletable path",
                ));
            }
            if out
                .insert(
                    path,
                    Tombstone {
                        hash,
                        size,
                        deleted_at,
                    },
                )
                .is_some()
            {
                return Err(CodecError::new(line_no, "duplicate path"));
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalFile {
    pub hash: ContentHash,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct PushInput {
    pub local: BTreeMap<RelativePath, LocalFile>,
    pub remote_manifest: Option<SyncManifest>,
    pub remote_tombstones: Tombstones,
    pub remote_objects: BTreeSet<ContentHash>,
    pub missing: BTreeMap<RelativePath, Timestamp>,
    pub incomplete: BTreeSet<RelativePath>,
    pub repair: BTreeSet<RelativePath>,
    pub now: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upload {
    pub path: RelativePath,
    pub object: ContentHash,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushPlan {
    pub uploads: Vec<Upload>,
    pub manifest: SyncManifest,
    pub manifest_changed: bool,
    pub tombstones: Tombstones,
    pub missing: BTreeMap<RelativePath, Timestamp>,
    pub gc_objects: BTreeSet<ContentHash>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PushRefusal {
    InvalidPath(RelativePath),
    CriticalMissing(RelativePath),
    MassDeletion { tombstoned: usize, manifest: usize },
}

fn validate_push_input(input: &PushInput) -> Result<(), PushRefusal> {
    let invalid = |path: &RelativePath| Err(PushRefusal::InvalidPath(path.clone()));
    for path in input.local.keys() {
        if !is_allowed(path) {
            return invalid(path);
        }
    }
    if let Some(manifest) = &input.remote_manifest {
        for (path, _) in manifest.entries() {
            if !is_allowed(path) {
                return invalid(path);
            }
        }
    }
    for (path, _) in input.remote_tombstones.iter() {
        if !is_allowed(path) || !is_deletable_relative(path) {
            return invalid(path);
        }
    }
    for path in input.missing.keys() {
        if !is_allowed(path) || !is_deletable_relative(path) {
            return invalid(path);
        }
    }
    for path in &input.incomplete {
        if !is_allowed(path) {
            return invalid(path);
        }
    }
    for path in &input.repair {
        if !is_allowed(path) {
            return invalid(path);
        }
    }
    Ok(())
}

/// Plan a push from observed local/remote state without doing any I/O.
pub fn plan_push(input: &PushInput) -> Result<PushPlan, PushRefusal> {
    validate_push_input(input)?;
    let now = input.now;
    let old_manifest = input.remote_manifest.clone().unwrap_or_default();
    let mut new_manifest = SyncManifest::default();
    let mut tombstones = input.remote_tombstones.clone();
    let mut missing_out: BTreeMap<RelativePath, Timestamp> = BTreeMap::new();
    let mut uploads = Vec::new();

    // Reappearing local files clear tombstones immediately.
    for path in input.local.keys() {
        tombstones.remove(path);
    }
    // Expired tombstones are pruned before GC computation.
    let expired: Vec<RelativePath> = tombstones
        .iter()
        .filter(|(_, t)| {
            now.as_unix().saturating_sub(t.deleted_at.as_unix()) >= TOMBSTONE_RETENTION_SECS
        })
        .map(|(p, _)| p.clone())
        .collect();
    for path in expired {
        tombstones.remove(&path);
    }

    let mut new_tombstones: Vec<(RelativePath, SyncEntry)> = Vec::new();
    for (path, entry) in old_manifest.entries() {
        if input.local.contains_key(path) {
            continue;
        }
        if input.incomplete.contains(path) {
            new_manifest.insert(path.clone(), entry.clone());
            continue;
        }
        if !is_deletable_relative(path) {
            return Err(PushRefusal::CriticalMissing(path.clone()));
        }
        let first = input.missing.get(path).copied().unwrap_or(now);
        if now.as_unix().saturating_sub(first.as_unix()) >= MISSING_GRACE_SECS {
            new_tombstones.push((path.clone(), entry.clone()));
        } else {
            missing_out.insert(path.clone(), first);
            new_manifest.insert(path.clone(), entry.clone());
        }
    }

    let manifest_len = old_manifest.len();
    let tombstoned = new_tombstones.len();
    if manifest_len > 0 {
        let all = tombstoned == manifest_len;
        let many = tombstoned > 32;
        let quarter = manifest_len > 4 && tombstoned * 4 > manifest_len;
        if all || many || quarter {
            return Err(PushRefusal::MassDeletion {
                tombstoned,
                manifest: manifest_len,
            });
        }
    }
    for (path, entry) in new_tombstones {
        tombstones.insert(
            path,
            Tombstone {
                hash: entry.hash,
                size: entry.size,
                deleted_at: now,
            },
        );
    }

    for (path, local) in &input.local {
        if input.incomplete.contains(path) {
            if let Some(old) = old_manifest.get(path) {
                new_manifest.insert(path.clone(), old.clone());
            }
            continue;
        }
        let target = SyncEntry {
            hash: local.hash.clone(),
            size: local.size,
        };
        let remote_missing = !input.remote_objects.contains(&local.hash);
        let repair = input.repair.contains(path);
        if remote_missing || repair {
            uploads.push(Upload {
                path: path.clone(),
                object: local.hash.clone(),
                size: local.size,
            });
        }
        new_manifest.insert(path.clone(), target);
    }
    missing_out
        .retain(|path, _| !input.local.contains_key(path) && new_manifest.get(path).is_some());

    let manifest_changed = match &input.remote_manifest {
        Some(old) => old != &new_manifest,
        None => !new_manifest.is_empty(),
    };
    let protected: BTreeSet<ContentHash> = tombstones
        .iter()
        .filter(|(_, t)| {
            now.as_unix().saturating_sub(t.deleted_at.as_unix()) < OBJECT_GC_GRACE_SECS
        })
        .map(|(_, t)| t.hash.clone())
        .collect();
    let referenced: BTreeSet<ContentHash> = new_manifest
        .entries()
        .map(|(_, entry)| entry.hash.clone())
        .collect();
    let gc_objects: BTreeSet<ContentHash> = input
        .remote_objects
        .iter()
        .filter(|hash| !referenced.contains(*hash) && !protected.contains(*hash))
        .cloned()
        .collect();

    Ok(PushPlan {
        uploads,
        manifest: new_manifest,
        manifest_changed,
        tombstones,
        missing: missing_out,
        gc_objects,
    })
}
