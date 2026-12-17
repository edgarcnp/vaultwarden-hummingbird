//! Backup manifest, generation ordering, and retention.
use std::collections::{BTreeMap, BTreeSet};

use crate::content::ContentHash;
use crate::sidecar::{CodecError, strict_lines};

pub const BACKUP_MANIFEST_HEADER: &str = "vh-backup-v1";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BackupId(String);

impl BackupId {
    pub fn parse(input: &str) -> Result<Self, CodecError> {
        let first_ok = input
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
        let ok = first_ok
            && input.len() <= 128
            && !input.contains("..")
            && input.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-'
            });
        if !ok {
            return Err(CodecError::new(0, "invalid backup id"));
        }
        Ok(Self(input.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for BackupId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupEntry {
    pub generation: u64,
    pub id: BackupId,
    pub size: u64,
    pub hash: ContentHash,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackupManifest {
    entries: BTreeMap<u64, BackupEntry>,
}

impl BackupManifest {
    pub fn insert(&mut self, entry: BackupEntry) -> Option<BackupEntry> {
        self.entries.insert(entry.generation, entry)
    }

    pub fn entries(&self) -> impl Iterator<Item = &BackupEntry> {
        self.entries.values()
    }

    pub fn newest_first(&self) -> impl Iterator<Item = &BackupEntry> {
        self.entries.values().rev()
    }

    pub fn latest(&self) -> Option<&BackupEntry> {
        self.entries.values().next_back()
    }

    pub fn next_generation(&self) -> Option<u64> {
        match self.latest() {
            None => Some(1),
            Some(entry) => entry.generation.checked_add(1),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Keep only the newest keep entries; return evicted entries oldest-first.
    pub fn retain(&mut self, keep: usize) -> Vec<BackupEntry> {
        let total = self.entries.len();
        if keep >= total {
            return Vec::new();
        }
        let split = total - keep;
        let keys: Vec<u64> = self.entries.keys().take(split).copied().collect();
        keys.into_iter()
            .filter_map(|generation| self.entries.remove(&generation))
            .collect()
    }

    pub fn encode(&self) -> String {
        let mut out = String::from(BACKUP_MANIFEST_HEADER);
        out.push('\n');
        for entry in self.entries.values() {
            out.push_str(&format!(
                "{} {} {} {}\n",
                entry.generation, entry.id, entry.size, entry.hash
            ));
        }
        out
    }

    pub fn decode(input: &str, max_bytes: usize) -> Result<Self, CodecError> {
        if input.len() > max_bytes {
            return Err(CodecError::new(0, "manifest exceeds byte cap"));
        }
        let lines = strict_lines(input)?;
        match lines.first().copied() {
            Some(first) if first == BACKUP_MANIFEST_HEADER => {}
            Some(_) => return Err(CodecError::new(1, "wrong backup manifest header")),
            None => return Err(CodecError::new(1, "missing backup manifest header")),
        }
        let mut manifest = Self::default();
        let mut last_generation: Option<u64> = None;
        let mut ids = BTreeSet::new();
        for (idx, line) in lines.iter().skip(1).enumerate() {
            let line_no = idx + 2;
            if line.is_empty() {
                return Err(CodecError::new(line_no, "empty manifest line"));
            }
            let parts: Vec<&str> = line.split(' ').collect();
            if parts.len() != 4 {
                return Err(CodecError::new(
                    line_no,
                    "expected <generation> <id> <size> <sha256>",
                ));
            }
            let generation = parts[0]
                .parse::<u64>()
                .map_err(|_| CodecError::new(line_no, "invalid generation"))?;
            if generation == 0 {
                return Err(CodecError::new(line_no, "generation must be non-zero"));
            }
            if last_generation.is_some_and(|last| generation <= last) {
                return Err(CodecError::new(
                    line_no,
                    "generations must be strictly ascending",
                ));
            }
            let id = BackupId::parse(parts[1]).map_err(|e| CodecError::new(line_no, e.message))?;
            if !ids.insert(parts[1].to_owned()) {
                return Err(CodecError::new(line_no, "duplicate backup id"));
            }
            let size = parts[2]
                .parse::<u64>()
                .map_err(|_| CodecError::new(line_no, "invalid size"))?;
            let hash = ContentHash::parse(parts[3])
                .map_err(|e| CodecError::new(line_no, e.to_string()))?;
            last_generation = Some(generation);
            manifest.insert(BackupEntry {
                generation,
                id,
                size,
                hash,
            });
        }
        Ok(manifest)
    }
}
