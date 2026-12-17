//! State-sync engine: manifest/tombstone protocol over an ObjectStore.
use std::collections::BTreeSet;
use std::os::fd::AsRawFd;

use vh_domain::config::{S3Settings, Settings};
use vh_domain::content::ContentHash;
use vh_domain::ctx::{Cancel, Ctx};
use vh_domain::paths::{DurableClass, Layout, RelativePath, durable_class};
use vh_domain::ports::{Expect, ObjectStore, StoreError};
use vh_domain::sync::{PushInput, PushRefusal, SyncManifest, Tombstones, plan_push};
use vh_domain::time::Clock;
use vh_platform::fs::{self, EntryKind};

use crate::identity::sidecar_identity;
use crate::scan::{MAX_OBJECT_BYTES, ScanError, scan_local};
use crate::sync_paths::{destination, prepare_parent};
use crate::sync_sidecars::SyncSidecars;

const META_MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreScope {
    Critical,
    Bulk,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    NoChanges,
    Pushed {
        uploaded: usize,
        manifest_updated: bool,
    },
    Restored {
        pulled: usize,
        incomplete: usize,
    },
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

pub struct SyncEngine<'a> {
    layout: Layout,
    s3: &'a S3Settings,
    store: &'a dyn ObjectStore,
    clock: &'a dyn Clock,
    sidecar_id: String,
}

struct StoredManifest {
    manifest: SyncManifest,
    version: String,
}

struct StoredTombstones {
    tombstones: Tombstones,
    version: Option<String>,
}

impl<'a> SyncEngine<'a> {
    pub fn new(
        settings: &'a Settings,
        store: &'a dyn ObjectStore,
        clock: &'a dyn Clock,
    ) -> Result<Self, String> {
        let s3 = settings
            .s3()
            .ok_or_else(|| "state sync requires S3 configuration".to_string())?;
        let sidecar_id = sidecar_identity(s3)?;
        Ok(Self {
            layout: settings.layout().clone(),
            s3,
            store,
            clock,
            sidecar_id,
        })
    }

    fn key(&self, suffix: &str) -> String {
        self.s3.object_key(suffix)
    }

    fn map_scan(err: ScanError) -> OpError {
        match err {
            ScanError::Aborted => OpError::Aborted,
            ScanError::Invalid(msg) => OpError::Failed(msg),
        }
    }

    fn flush_sidecars(layout: &Layout, id: &str, sidecars: &SyncSidecars) -> Result<(), String> {
        let ctx = Ctx::unbounded(Cancel::new());
        sidecars.save(layout, id, &ctx)
    }

    fn read_manifest(&self, ctx: &Ctx) -> Result<Option<StoredManifest>, OpError> {
        let Some(object) =
            self.store
                .get_bytes_versioned(&self.key("manifest"), META_MAX_BYTES, ctx)?
        else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&object.bytes)
            .map_err(|_| OpError::Failed("manifest is not UTF-8".into()))?;
        let manifest = SyncManifest::decode(text, META_MAX_BYTES)
            .map_err(|e| OpError::Failed(format!("invalid manifest: {e}")))?;
        Ok(Some(StoredManifest {
            manifest,
            version: object.version,
        }))
    }

    fn read_tombstones(&self, ctx: &Ctx) -> Result<StoredTombstones, OpError> {
        let Some(object) =
            self.store
                .get_bytes_versioned(&self.key("tombstones"), META_MAX_BYTES, ctx)?
        else {
            return Ok(StoredTombstones {
                tombstones: Tombstones::default(),
                version: None,
            });
        };
        let text = std::str::from_utf8(&object.bytes)
            .map_err(|_| OpError::Failed("tombstones are not UTF-8".into()))?;
        let tombstones = Tombstones::decode(text, META_MAX_BYTES)
            .map_err(|e| OpError::Failed(format!("invalid tombstones: {e}")))?;
        Ok(StoredTombstones {
            tombstones,
            version: Some(object.version),
        })
    }

    fn list_objects(&self, ctx: &Ctx) -> Result<BTreeSet<ContentHash>, OpError> {
        let prefix = self.key("objects/");
        let listed = self.store.list(&prefix, ctx)?;
        let mut out = BTreeSet::new();
        for object in listed {
            let suffix = object
                .key
                .strip_prefix(&prefix)
                .ok_or_else(|| OpError::Failed("object listing outside prefix".into()))?;
            let hash = ContentHash::parse(suffix)
                .map_err(|_| OpError::Failed(format!("unexpected object key {}", object.key)))?;
            out.insert(hash);
        }
        Ok(out)
    }

    pub fn push(&self, ctx: &Ctx) -> SyncOutcome {
        match self.push_inner(ctx) {
            Ok(outcome) => outcome,
            Err(OpError::Aborted) => SyncOutcome::Aborted,
            Err(OpError::Failed(msg)) => SyncOutcome::Failed(msg),
        }
    }

    fn push_inner(&self, ctx: &Ctx) -> Result<SyncOutcome, OpError> {
        if ctx.check().is_err() {
            return Err(OpError::Aborted);
        }
        let local = scan_local(&self.layout, ctx).map_err(Self::map_scan)?;
        let remote_manifest = self.read_manifest(ctx)?;
        let remote_tombstones = self.read_tombstones(ctx)?;
        let remote_objects = self.list_objects(ctx)?;
        let mut sidecars =
            SyncSidecars::load(&self.layout, &self.sidecar_id).map_err(OpError::Failed)?;

        let input = PushInput {
            local,
            remote_manifest: remote_manifest.as_ref().map(|m| m.manifest.clone()),
            remote_tombstones: remote_tombstones.tombstones.clone(),
            remote_objects,
            missing: sidecars.missing.clone(),
            incomplete: sidecars.incomplete.iter().cloned().collect(),
            repair: sidecars.repair.iter().cloned().collect(),
            now: self.clock.now(),
        };
        let plan = match plan_push(&input) {
            Ok(plan) => plan,
            Err(err) => return Ok(SyncOutcome::Refused(describe_refusal(err))),
        };
        if ctx.check().is_err() {
            return Err(OpError::Aborted);
        }

        let mut uploaded = 0usize;
        let mut uploaded_paths: BTreeSet<RelativePath> = BTreeSet::new();
        for upload in &plan.uploads {
            if ctx.check().is_err() {
                return Err(OpError::Aborted);
            }
            let Some(path) = vh_domain::paths::local_path(&self.layout, &upload.path) else {
                return Err(OpError::Failed(format!(
                    "upload path not allowlisted: {}",
                    upload.path
                )));
            };
            let key = self.key(&format!("objects/{}", upload.object));
            if let Err(err) = self
                .store
                .put_file(&key, &path, upload.size, &upload.object, ctx)
            {
                if matches!(&err, StoreError::Aborted) || ctx.check().is_err() {
                    return Err(OpError::Aborted);
                }
                sidecars.repair.insert(upload.path.clone());
                if let Err(save_err) =
                    Self::flush_sidecars(&self.layout, &self.sidecar_id, &sidecars)
                {
                    eprintln!("supervisor: cannot save repair sidecar: {save_err}");
                }
                return Err(OpError::Failed(format!(
                    "cannot upload {}: {err}",
                    upload.path
                )));
            }
            uploaded += 1;
            uploaded_paths.insert(upload.path.clone());
        }

        if ctx.check().is_err() {
            return Err(OpError::Aborted);
        }
        let tombstones_changed = plan.tombstones != remote_tombstones.tombstones;
        let manifest_mutated = plan.manifest_changed
            || (remote_manifest.is_some() && (tombstones_changed || !plan.gc_objects.is_empty()));
        if manifest_mutated {
            let expected = remote_manifest.as_ref().map(|m| m.version.as_str());
            match self.store.put_bytes_versioned(
                &self.key("manifest"),
                plan.manifest.encode().as_bytes(),
                expected,
                ctx,
            ) {
                Ok(()) => {}
                Err(StoreError::Conflict) => {
                    return Ok(SyncOutcome::Refused(
                        "remote manifest changed concurrently; retry state sync".into(),
                    ));
                }
                Err(err) => return Err(err.into()),
            }
        }
        if tombstones_changed {
            match self.store.put_bytes_versioned(
                &self.key("tombstones"),
                plan.tombstones.encode().as_bytes(),
                remote_tombstones.version.as_deref(),
                ctx,
            ) {
                Ok(()) => {}
                Err(StoreError::Conflict) => {
                    return Ok(SyncOutcome::Refused(
                        "remote tombstones changed concurrently; retry state sync".into(),
                    ));
                }
                Err(err) => return Err(err.into()),
            }
        }

        let mut sidecar_dirty = false;
        for path in &uploaded_paths {
            if sidecars.repair.remove(path) {
                sidecar_dirty = true;
            }
        }
        if plan.missing != sidecars.missing {
            sidecars.missing = plan.missing.clone();
            sidecar_dirty = true;
        }
        if sidecar_dirty {
            sidecars
                .save(&self.layout, &self.sidecar_id, ctx)
                .map_err(|m| {
                    if ctx.check().is_err() {
                        OpError::Aborted
                    } else {
                        OpError::Failed(m)
                    }
                })?;
        }

        let gc_keys: Vec<String> = plan
            .gc_objects
            .iter()
            .map(|hash| self.key(&format!("objects/{hash}")))
            .collect();
        if !gc_keys.is_empty() {
            self.store.delete_many(&gc_keys, ctx)?;
        }

        if ctx.check().is_err() {
            return Err(OpError::Aborted);
        }
        let remote_changed = uploaded > 0 || plan.manifest_changed || tombstones_changed;
        if remote_changed {
            Ok(SyncOutcome::Pushed {
                uploaded,
                manifest_updated: plan.manifest_changed,
            })
        } else {
            Ok(SyncOutcome::NoChanges)
        }
    }

    pub fn restore(&self, scope: RestoreScope, ctx: &Ctx) -> SyncOutcome {
        match self.restore_inner(scope, ctx) {
            Ok(outcome) => outcome,
            Err(OpError::Aborted) => SyncOutcome::Aborted,
            Err(OpError::Failed(msg)) => SyncOutcome::Failed(msg),
        }
    }

    fn restore_inner(&self, scope: RestoreScope, ctx: &Ctx) -> Result<SyncOutcome, OpError> {
        if ctx.check().is_err() {
            return Err(OpError::Aborted);
        }
        let Some(stored_manifest) = self.read_manifest(ctx)? else {
            return Ok(SyncOutcome::Refused("remote manifest is missing".into()));
        };
        let manifest = stored_manifest.manifest;
        let tombstones = self.read_tombstones(ctx)?.tombstones;
        let mut sidecars =
            SyncSidecars::load(&self.layout, &self.sidecar_id).map_err(OpError::Failed)?;
        let result = self.restore_entries(scope, &manifest, &tombstones, ctx, &mut sidecars);
        let flushed = Self::flush_sidecars(&self.layout, &self.sidecar_id, &sidecars);
        match (result, flushed) {
            (Ok(outcome), Ok(())) => Ok(outcome),
            (Ok(_), Err(e)) => Err(OpError::Failed(format!(
                "cannot save restore sidecars: {e}"
            ))),
            (Err(err), Err(save_err)) => {
                eprintln!("supervisor: cannot flush restore sidecars: {save_err}");
                Err(err)
            }
            (Err(err), Ok(())) => Err(err),
        }
    }

    fn restore_entries(
        &self,
        scope: RestoreScope,
        manifest: &SyncManifest,
        tombstones: &Tombstones,
        ctx: &Ctx,
        sidecars: &mut SyncSidecars,
    ) -> Result<SyncOutcome, OpError> {
        let mut pulled = 0usize;
        let mut failures = 0usize;

        for (path, entry) in manifest.entries() {
            if !scope_matches(scope, &self.layout, path) {
                continue;
            }
            if tombstones.get(path).is_some() {
                sidecars.incomplete.remove(path);
                continue;
            }
            let dest = destination(&self.layout, path).map_err(OpError::Failed)?;
            let parent = match prepare_parent(&dest) {
                Ok(parent) => parent,
                Err(_) => {
                    sidecars.incomplete.insert(path.clone());
                    failures += 1;
                    continue;
                }
            };
            match fs::stat_at(parent.as_raw_fd(), &dest.final_name) {
                Ok(Some(stat)) => {
                    if stat.kind == EntryKind::File {
                        sidecars.incomplete.remove(path);
                        continue;
                    }
                    sidecars.incomplete.insert(path.clone());
                    failures += 1;
                    continue;
                }
                Ok(None) => {}
                Err(_) => {
                    sidecars.incomplete.insert(path.clone());
                    failures += 1;
                    continue;
                }
            }
            if ctx.check().is_err() {
                return Err(OpError::Aborted);
            }
            let stage_name = format!(".{}.restore-{}", dest.final_name, fs::unique_suffix());
            let stage = fs::fd_child_path(&parent, &stage_name);
            let key = self.key(&format!("objects/{}", entry.hash));
            let expect = Expect {
                size: Some(entry.size),
                sha256: Some(entry.hash.clone()),
                max_bytes: MAX_OBJECT_BYTES as u64,
            };
            match self.store.get_to_file(&key, &stage, &expect, ctx) {
                Ok(()) => {}
                Err(StoreError::Aborted) => {
                    let _ = fs::unlink_at(parent.as_raw_fd(), &stage_name);
                    return Err(OpError::Aborted);
                }
                Err(_) => {
                    let _ = fs::unlink_at(parent.as_raw_fd(), &stage_name);
                    sidecars.incomplete.insert(path.clone());
                    failures += 1;
                    continue;
                }
            }
            if ctx.check().is_err() {
                let _ = fs::unlink_at(parent.as_raw_fd(), &stage_name);
                return Err(OpError::Aborted);
            }
            let published =
                fs::link_at_noreplace(parent.as_raw_fd(), &stage_name, &dest.final_name);
            let _ = fs::unlink_at(parent.as_raw_fd(), &stage_name);
            match published {
                Ok(()) => {
                    let _ = fs::sync_dir_fd(parent.as_raw_fd());
                    pulled += 1;
                    sidecars.incomplete.remove(path);
                }
                Err(err) if err.is_already_exists() => {
                    sidecars.incomplete.remove(path);
                }
                Err(_) => {
                    sidecars.incomplete.insert(path.clone());
                    failures += 1;
                }
            }
        }

        let live: BTreeSet<&RelativePath> = manifest.entries().map(|(path, _)| path).collect();
        let stale: Vec<RelativePath> = sidecars
            .incomplete
            .iter()
            .filter(|path| !live.contains(*path))
            .cloned()
            .collect();
        for path in stale {
            sidecars.incomplete.remove(&path);
        }

        Ok(SyncOutcome::Restored {
            pulled,
            incomplete: failures,
        })
    }
}

fn scope_matches(scope: RestoreScope, layout: &Layout, path: &RelativePath) -> bool {
    match durable_class(layout, path) {
        Some(DurableClass::Critical) => matches!(scope, RestoreScope::Critical),
        Some(DurableClass::Bulk) => matches!(scope, RestoreScope::Bulk),
        None => false,
    }
}

fn describe_refusal(refusal: PushRefusal) -> String {
    match refusal {
        PushRefusal::InvalidPath(path) => {
            format!("push input contains a non-allowlisted path: {path}")
        }
        PushRefusal::CriticalMissing(path) => format!("critical path missing: {path}"),
        PushRefusal::MassDeletion {
            tombstoned,
            manifest,
        } => format!("mass deletion refused: {tombstoned} of {manifest} paths"),
    }
}
