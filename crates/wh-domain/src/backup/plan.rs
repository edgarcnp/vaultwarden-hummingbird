//! Pure backup tick/restore planning with typed outcomes.

use crate::backup::lineage::{LineageVerdict, verdict};
use crate::backup::manifest::{BackupEntry, BackupId, BackupManifest};
use crate::content::ContentHash;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DumpFingerprint {
    pub hash: ContentHash,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct TickInput {
    pub db_empty: bool,
    pub remote_manifest: Option<BackupManifest>,
    pub lineage: Option<u64>,
    pub local_dump: Option<DumpFingerprint>,
    pub previous_hash: Option<ContentHash>,
    pub newest_remote_ok: bool,
    pub keep: u32,
    pub new_id: BackupId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DumpUpload {
    pub id: BackupId,
    pub hash: ContentHash,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TickPlan {
    pub upload: DumpUpload,
    pub manifest: BackupManifest,
    pub manifest_changed: bool,
    pub evicted: Vec<BackupEntry>,
    pub generation: u64,
    pub last_hash: ContentHash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TickOutcome {
    EmptyDatabase,
    Unchanged { generation: u64 },
    Persist(TickPlan),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TickError {
    LineageRefused { known: Option<u64>, latest: u64 },
    GenerationExhausted,
}

impl std::fmt::Display for TickError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TickError::LineageRefused { known, latest } => write!(
                f,
                "lineage guard refused push (known {known:?}, bucket latest {latest})"
            ),
            TickError::GenerationExhausted => f.write_str("backup generation space exhausted"),
        }
    }
}

impl std::error::Error for TickError {}

pub fn plan_tick(input: &TickInput) -> Result<TickOutcome, TickError> {
    if input.db_empty {
        return Ok(TickOutcome::EmptyDatabase);
    }
    let Some(local) = &input.local_dump else {
        return Ok(TickOutcome::EmptyDatabase);
    };
    let mut manifest = input.remote_manifest.clone().unwrap_or_default();
    let latest = manifest.latest().map(|entry| entry.generation);
    if verdict(input.lineage, latest) == LineageVerdict::Refuse {
        return Err(TickError::LineageRefused {
            known: input.lineage,
            latest: latest.unwrap_or(0),
        });
    }
    if let Some(newest) = manifest.latest()
        && input.previous_hash.as_ref() == Some(&local.hash)
        && newest.hash == local.hash
        && input.newest_remote_ok
    {
        return Ok(TickOutcome::Unchanged {
            generation: newest.generation,
        });
    }
    let generation = manifest
        .next_generation()
        .ok_or(TickError::GenerationExhausted)?;
    manifest.insert(BackupEntry {
        generation,
        id: input.new_id.clone(),
        size: local.size,
        hash: local.hash.clone(),
    });
    let evicted = manifest.retain(input.keep as usize);
    Ok(TickOutcome::Persist(TickPlan {
        upload: DumpUpload {
            id: input.new_id.clone(),
            hash: local.hash.clone(),
            size: local.size,
        },
        manifest,
        manifest_changed: true,
        evicted,
        generation,
        last_hash: local.hash.clone(),
    }))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestorePlan {
    NotEmpty,
    NoBackups,
    Candidates {
        entries: Vec<BackupEntry>,
        continuity: u64,
    },
}

pub fn plan_restore(local_db_empty: bool, manifest: Option<&BackupManifest>) -> RestorePlan {
    if !local_db_empty {
        return RestorePlan::NotEmpty;
    }
    let Some(manifest) = manifest else {
        return RestorePlan::NoBackups;
    };
    let entries: Vec<BackupEntry> = manifest.newest_first().cloned().collect();
    match manifest.latest() {
        Some(latest) if !entries.is_empty() => RestorePlan::Candidates {
            entries,
            continuity: latest.generation,
        },
        _ => RestorePlan::NoBackups,
    }
}

pub fn adopt_generation(manifest: Option<&BackupManifest>) -> Option<u64> {
    manifest.and_then(|m| m.latest().map(|entry| entry.generation))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateVerdict {
    Imported,
    Invalid,
    LocalFailure,
    Aborted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterCandidate {
    Done,
    TryNext,
    Refuse,
    Aborted,
}

/// Only a proven corrupt candidate falls through; local failures refuse boot.
pub fn after_candidate(verdict: CandidateVerdict) -> AfterCandidate {
    match verdict {
        CandidateVerdict::Imported => AfterCandidate::Done,
        CandidateVerdict::Invalid => AfterCandidate::TryNext,
        CandidateVerdict::LocalFailure => AfterCandidate::Refuse,
        CandidateVerdict::Aborted => AfterCandidate::Aborted,
    }
}
