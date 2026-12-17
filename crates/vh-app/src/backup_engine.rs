//! SQLite backup engine: periodic dumps and newest-first boot restore.
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use vh_domain::backup::{
    AfterCandidate, BackupId, BackupManifest, CandidateVerdict, DumpFingerprint, RestorePlan,
    TickError, TickInput, TickOutcome, adopt_generation, after_candidate, plan_restore, plan_tick,
};
use vh_domain::config::{S3Settings, Settings};
use vh_domain::ctx::Ctx;
use vh_domain::paths::Layout;
use vh_domain::ports::{Expect, ObjectStore, StoreError};
use vh_domain::time::Clock;
use vh_platform::fs;
use vh_platform::hash::{sha256_bytes, sha256_file};
use vh_platform::sqlite::{self, ImportError};

use crate::backup_sidecars::{
    BackupSidecars, clear_restore_intent, load_restore_intent, save_restore_intent,
};

const META_MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_BACKUP_BYTES: u64 = 4 * 1024 * 1024 * 1024;
static SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackupOutcome {
    EmptyDatabase,
    Unchanged { generation: u64 },
    Persisted { generation: u64 },
    Refused(String),
    Aborted,
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreOutcome {
    NotNeeded,
    NoBackups,
    Restored { generation: u64 },
    Exhausted,
    Refused(String),
    Aborted,
    Failed(String),
}

#[derive(Debug)]
enum OpError {
    Aborted,
    Failed(String),
}

impl From<StoreError> for OpError {
    fn from(value: StoreError) -> Self {
        match value {
            StoreError::Aborted => OpError::Aborted,
            other => OpError::Failed(other.to_string()),
        }
    }
}

struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct StoredBackupManifest {
    manifest: BackupManifest,
    version: String,
}

pub struct BackupEngine<'a> {
    layout: Layout,
    s3: &'a S3Settings,
    store: &'a dyn ObjectStore,
    clock: &'a dyn Clock,
    keep: u32,
}

impl<'a> BackupEngine<'a> {
    pub fn new(
        settings: &'a Settings,
        store: &'a dyn ObjectStore,
        clock: &'a dyn Clock,
    ) -> Result<Self, String> {
        let s3 = settings
            .s3()
            .ok_or_else(|| "database backup requires S3 configuration".to_string())?;
        Ok(Self {
            layout: settings.layout().clone(),
            s3,
            store,
            clock,
            keep: settings.backup().keep(),
        })
    }

    fn key(&self, suffix: &str) -> String {
        self.s3.object_key(suffix)
    }

    fn object_key(&self, id: &BackupId) -> String {
        self.key(&format!("backup/objects/{id}"))
    }

    fn read_manifest(&self, ctx: &Ctx) -> Result<Option<StoredBackupManifest>, OpError> {
        let Some(object) =
            self.store
                .get_bytes_versioned(&self.key("backup/manifest"), META_MAX_BYTES, ctx)?
        else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&object.bytes)
            .map_err(|_| OpError::Failed("backup manifest is not UTF-8".into()))?;
        let manifest = BackupManifest::decode(text, META_MAX_BYTES)
            .map_err(|e| OpError::Failed(format!("invalid backup manifest: {e}")))?;
        Ok(Some(StoredBackupManifest {
            manifest,
            version: object.version,
        }))
    }

    fn stage_path(&self, prefix: &str) -> Result<PathBuf, OpError> {
        let dir = self.layout.staging_dir();
        fs::ensure_dir(&dir, 0o700)
            .map_err(|e| OpError::Failed(format!("cannot prepare staging directory: {e}")))?;
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        Ok(dir.join(format!("{prefix}-{}-{seq}.sqlite3", std::process::id())))
    }

    fn next_id(&self) -> Result<BackupId, OpError> {
        let now = self.clock.now();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let material = format!(
            "{}:{}:{}:{}",
            now.as_unix(),
            std::process::id(),
            seq,
            fs::unique_suffix()
        );
        let digest = sha256_bytes(material.as_bytes())
            .map_err(|e| OpError::Failed(format!("cannot derive backup id: {e}")))?;
        let suffix: String = digest.as_str().chars().take(8).collect();
        BackupId::parse(&format!("db-{}-{}", now.as_unix(), suffix))
            .map_err(|e| OpError::Failed(format!("cannot build backup id: {e}")))
    }

    fn save_sidecars(&self, sidecars: &BackupSidecars, ctx: &Ctx) -> Result<(), OpError> {
        sidecars.save(&self.layout, self.s3, ctx).map_err(|m| {
            if ctx.check().is_err() {
                OpError::Aborted
            } else {
                OpError::Failed(m)
            }
        })
    }

    fn save_sidecars_fresh(&self, sidecars: &BackupSidecars) -> Result<(), OpError> {
        let ctx = Ctx::unbounded(vh_domain::ctx::Cancel::new());
        sidecars
            .save(&self.layout, self.s3, &ctx)
            .map_err(OpError::Failed)
    }

    /// Delete backup objects no longer referenced by the remote manifest, so
    /// failed manifest publishes and interrupted eviction cleanups do not
    /// accumulate objects forever.
    fn cleanup_unreferenced_objects(
        &self,
        manifest: Option<&BackupManifest>,
        ctx: &Ctx,
    ) -> Result<(), OpError> {
        let prefix = self.key("backup/objects/");
        let listed = self.store.list(&prefix, ctx)?;
        let referenced: std::collections::BTreeSet<&str> = manifest
            .into_iter()
            .flat_map(|manifest| manifest.entries())
            .map(|entry| entry.id.as_str())
            .collect();
        let stale: Vec<String> = listed
            .into_iter()
            .filter_map(|object| {
                let id = object.key.strip_prefix(&prefix)?;
                (!referenced.contains(id)).then_some(object.key)
            })
            .collect();
        if !stale.is_empty() {
            self.store.delete_many(&stale, ctx)?;
        }
        Ok(())
    }

    /// Adopt the bucket's newest backup generation as local lineage.
    pub fn adopt(&self, ctx: &Ctx) -> Result<Option<u64>, String> {
        if ctx.check().is_err() {
            return Err("backup adopt aborted".into());
        }
        let manifest = self.read_manifest(ctx).map_err(|e| match e {
            OpError::Aborted => "backup adopt aborted".to_string(),
            OpError::Failed(msg) => msg,
        })?;
        let Some(generation) = adopt_generation(manifest.as_ref().map(|m| &m.manifest)) else {
            return Ok(None);
        };
        let last_hash = manifest
            .as_ref()
            .and_then(|m| m.manifest.latest())
            .map(|entry| entry.hash.clone());
        let mut sidecars = BackupSidecars::load(&self.layout, self.s3)?;
        sidecars.lineage = Some(generation);
        sidecars.last_hash = last_hash;
        sidecars.save(&self.layout, self.s3, ctx)?;
        Ok(Some(generation))
    }

    pub fn tick(&self, ctx: &Ctx) -> BackupOutcome {
        match self.tick_inner(ctx) {
            Ok(outcome) => outcome,
            Err(OpError::Aborted) => BackupOutcome::Aborted,
            Err(OpError::Failed(msg)) => BackupOutcome::Failed(msg),
        }
    }

    fn tick_inner(&self, ctx: &Ctx) -> Result<BackupOutcome, OpError> {
        if ctx.check().is_err() {
            return Err(OpError::Aborted);
        }
        let db_path = self.layout.db_path();
        let db_empty = sqlite::is_empty(&db_path, ctx)
            .map_err(|e| OpError::Failed(format!("cannot inspect database: {e}")))?;
        if db_empty {
            return Ok(BackupOutcome::EmptyDatabase);
        }
        let stage_path = self.stage_path("dump")?;
        let _stage = TempFile(stage_path.clone());
        sqlite::dump(&db_path, &stage_path, ctx).map_err(|e| match e {
            sqlite::SqliteError::Aborted => OpError::Aborted,
            other => OpError::Failed(format!("database dump failed: {other}")),
        })?;
        if ctx.check().is_err() {
            return Err(OpError::Aborted);
        }
        let meta = std::fs::symlink_metadata(&stage_path)
            .map_err(|e| OpError::Failed(format!("cannot inspect dump: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(OpError::Failed("dump is not a regular file".into()));
        }
        let size = meta.len();
        if size > MAX_BACKUP_BYTES {
            return Err(OpError::Failed("dump exceeds maximum backup size".into()));
        }
        let max_usize = usize::try_from(MAX_BACKUP_BYTES)
            .map_err(|_| OpError::Failed("backup size limit exceeds platform".into()))?;
        let hash = sha256_file(&stage_path, max_usize)
            .map_err(|e| OpError::Failed(format!("cannot hash dump: {e}")))?;
        let local_dump = DumpFingerprint { hash, size };

        let remote_manifest = self.read_manifest(ctx)?;
        self.cleanup_unreferenced_objects(remote_manifest.as_ref().map(|m| &m.manifest), ctx)?;
        let mut sidecars = BackupSidecars::load(&self.layout, self.s3).map_err(OpError::Failed)?;
        if let Some(intent) = load_restore_intent(&self.layout, self.s3).map_err(OpError::Failed)? {
            let accepted = remote_manifest
                .as_ref()
                .and_then(|m| m.manifest.latest())
                .is_some_and(|entry| entry.generation >= intent.generation);
            if accepted {
                sidecars.lineage = Some(
                    sidecars
                        .lineage
                        .map_or(intent.generation, |known| known.max(intent.generation)),
                );
                sidecars.last_hash = Some(intent.hash);
                self.save_sidecars_fresh(&sidecars)?;
            }
            clear_restore_intent(&self.layout, self.s3).map_err(OpError::Failed)?;
        }
        if let Some(newest) = remote_manifest.as_ref().and_then(|m| m.manifest.latest())
            && sidecars
                .lineage
                .is_none_or(|known| known < newest.generation)
            && sidecars.last_hash.as_ref() == Some(&newest.hash)
            && local_dump.hash == newest.hash
            && local_dump.size == newest.size
        {
            sidecars.lineage = Some(newest.generation);
            self.save_sidecars_fresh(&sidecars)?;
        }
        let newest_remote_ok = match remote_manifest.as_ref().and_then(|m| m.manifest.latest()) {
            Some(entry) => match self.store.head(&self.object_key(&entry.id), ctx)? {
                Some(meta) => meta.size == entry.size,
                None => false,
            },
            None => false,
        };
        let new_id = self.next_id()?;
        let input = TickInput {
            db_empty: false,
            remote_manifest: remote_manifest.as_ref().map(|m| m.manifest.clone()),
            lineage: sidecars.lineage,
            local_dump: Some(local_dump),
            previous_hash: sidecars.last_hash.clone(),
            newest_remote_ok,
            keep: self.keep,
            new_id,
        };
        let outcome = match plan_tick(&input) {
            Ok(outcome) => outcome,
            Err(err @ TickError::LineageRefused { .. }) => {
                return Ok(BackupOutcome::Refused(format!(
                    "{err}; set VH_BACKUP_ADOPT=true for one boot to adopt the bucket's newest generation"
                )));
            }
            Err(err @ TickError::GenerationExhausted) => {
                return Ok(BackupOutcome::Refused(err.to_string()));
            }
        };
        let plan = match outcome {
            TickOutcome::EmptyDatabase => return Ok(BackupOutcome::EmptyDatabase),
            TickOutcome::Unchanged { generation } => {
                return Ok(BackupOutcome::Unchanged { generation });
            }
            TickOutcome::Persist(plan) => plan,
        };
        if ctx.check().is_err() {
            return Err(OpError::Aborted);
        }
        let previous_sidecars = BackupSidecars {
            lineage: sidecars.lineage,
            last_hash: sidecars.last_hash.clone(),
        };
        sidecars.lineage = Some(plan.generation);
        sidecars.last_hash = Some(plan.last_hash.clone());
        let object_key = self.key(&format!("backup/objects/{}", plan.upload.id));
        self.store.put_file(
            &object_key,
            &stage_path,
            plan.upload.size,
            &plan.upload.hash,
            ctx,
        )?;
        if ctx.check().is_err() {
            return Err(OpError::Aborted);
        }
        // The lineage sidecar is durable before the manifest advances.
        self.save_sidecars(&sidecars, ctx)?;
        if ctx.check().is_err() {
            return Err(OpError::Aborted);
        }
        if plan.manifest_changed {
            let expected = remote_manifest.as_ref().map(|m| m.version.as_str());
            match self.store.put_bytes_versioned(
                &self.key("backup/manifest"),
                plan.manifest.encode().as_bytes(),
                expected,
                ctx,
            ) {
                Ok(()) => {}
                Err(StoreError::Conflict) => {
                    if let Err(err) = previous_sidecars.save_exact(&self.layout, self.s3) {
                        eprintln!(
                            "supervisor: cannot restore backup sidecars after conflict: {err}"
                        );
                        return Ok(BackupOutcome::Failed(format!(
                            "backup manifest changed concurrently and sidecar rollback failed: {err}"
                        )));
                    }
                    return Ok(BackupOutcome::Refused(
                        "remote backup manifest changed concurrently; retry backup".into(),
                    ));
                }
                Err(err) => {
                    if let Err(save_err) = previous_sidecars.save_exact(&self.layout, self.s3) {
                        eprintln!(
                            "supervisor: cannot restore backup sidecars after failure: {save_err}"
                        );
                        return Ok(BackupOutcome::Failed(format!(
                            "backup manifest publish failed: {err}; sidecar rollback failed: {save_err}"
                        )));
                    }
                    return Err(err.into());
                }
            }
        }
        if !plan.evicted.is_empty() {
            let keys: Vec<String> = plan
                .evicted
                .iter()
                .map(|entry| self.key(&format!("backup/objects/{}", entry.id)))
                .collect();
            self.store.delete_many(&keys, ctx)?;
        }
        Ok(BackupOutcome::Persisted {
            generation: plan.generation,
        })
    }

    pub fn restore(&self, ctx: &Ctx) -> RestoreOutcome {
        match self.restore_inner(ctx) {
            Ok(outcome) => outcome,
            Err(OpError::Aborted) => RestoreOutcome::Aborted,
            Err(OpError::Failed(msg)) => RestoreOutcome::Failed(msg),
        }
    }

    fn restore_inner(&self, ctx: &Ctx) -> Result<RestoreOutcome, OpError> {
        if ctx.check().is_err() {
            return Err(OpError::Aborted);
        }
        let db_path = self.layout.db_path();
        let local_empty = sqlite::is_empty(&db_path, ctx)
            .map_err(|e| OpError::Failed(format!("cannot inspect database: {e}")))?;
        if !local_empty {
            return Ok(RestoreOutcome::NotNeeded);
        }
        let manifest = self.read_manifest(ctx)?;
        let (entries, continuity) =
            match plan_restore(local_empty, manifest.as_ref().map(|m| &m.manifest)) {
                RestorePlan::NotEmpty => return Ok(RestoreOutcome::NotNeeded),
                RestorePlan::NoBackups => return Ok(RestoreOutcome::NoBackups),
                RestorePlan::Candidates {
                    entries,
                    continuity,
                } => (entries, continuity),
            };
        clear_restore_intent(&self.layout, self.s3).map_err(OpError::Failed)?;
        let data_root = self.layout.data_root();
        fs::ensure_root_dir(data_root, 0o770)
            .map_err(|e| OpError::Failed(format!("cannot prepare data directory: {e}")))?;
        let mut sidecars = BackupSidecars::load(&self.layout, self.s3).map_err(OpError::Failed)?;

        for entry in entries {
            if ctx.check().is_err() {
                return Err(OpError::Aborted);
            }
            let stage_path = self.stage_path("restore")?;
            let _stage = TempFile(stage_path.clone());
            let key = self.object_key(&entry.id);
            let expect = Expect {
                size: Some(entry.size),
                sha256: Some(entry.hash.clone()),
                max_bytes: MAX_BACKUP_BYTES,
            };
            let downloaded = self.store.get_to_file(&key, &stage_path, &expect, ctx);
            let verdict = match downloaded {
                Ok(()) => {
                    save_restore_intent(&self.layout, self.s3, continuity, &entry.hash).map_err(
                        |e| OpError::Failed(format!("cannot record restore intent: {e}")),
                    )?;
                    match sqlite::import(&stage_path, &db_path, ctx) {
                        Ok(()) => CandidateVerdict::Imported,
                        Err(ImportError::Invalid) => {
                            clear_restore_intent(&self.layout, self.s3).map_err(OpError::Failed)?;
                            CandidateVerdict::Invalid
                        }
                        Err(ImportError::Local) => {
                            // Keep the intent: import may have published the database before a
                            // local sync error, and the next tick reconciles lineage from it.
                            CandidateVerdict::LocalFailure
                        }
                        Err(ImportError::Aborted) => {
                            clear_restore_intent(&self.layout, self.s3).map_err(OpError::Failed)?;
                            CandidateVerdict::Aborted
                        }
                    }
                }
                Err(StoreError::Invalid(_) | StoreError::Missing) => CandidateVerdict::Invalid,
                Err(StoreError::Aborted) => CandidateVerdict::Aborted,
                Err(_) => CandidateVerdict::LocalFailure,
            };
            match after_candidate(verdict) {
                AfterCandidate::Done => {
                    sidecars.lineage = Some(continuity);
                    sidecars.last_hash = Some(entry.hash.clone());
                    self.save_sidecars_fresh(&sidecars)?;
                    clear_restore_intent(&self.layout, self.s3).map_err(OpError::Failed)?;
                    return Ok(RestoreOutcome::Restored {
                        generation: entry.generation,
                    });
                }
                AfterCandidate::TryNext => continue,
                AfterCandidate::Refuse => {
                    return Ok(RestoreOutcome::Refused(
                        "local failure while restoring database".into(),
                    ));
                }
                AfterCandidate::Aborted => return Err(OpError::Aborted),
            }
        }
        Ok(RestoreOutcome::Exhausted)
    }
}

#[cfg(test)]
mod tests;
