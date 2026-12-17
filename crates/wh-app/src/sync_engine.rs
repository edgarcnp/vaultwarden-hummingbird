//! State-sync engine: manifest/tombstone protocol over an ObjectStore.
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

use wh_domain::config::{S3Settings, Settings};
use wh_domain::content::ContentHash;
use wh_domain::ctx::Ctx;
use wh_domain::paths::{DurableClass, Layout, RelativePath, durable_class, local_path};
use wh_domain::ports::{Expect, ObjectStore, StoreError};
use wh_domain::sync::{PushInput, PushRefusal, SyncManifest, Tombstones, plan_push};
use wh_domain::time::Clock;
use wh_platform::fs;
use wh_platform::hash::sha256_bytes;

use crate::scan::{MAX_OBJECT_BYTES, ScanError, scan_local};
use crate::sync_sidecars::SyncSidecars;

const META_MAX_BYTES: usize = 4 * 1024 * 1024;
static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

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

impl<'a> SyncEngine<'a> {
    pub fn new(
        settings: &'a Settings,
        store: &'a dyn ObjectStore,
        clock: &'a dyn Clock,
    ) -> Result<Self, String> {
        let s3 = settings
            .s3()
            .ok_or_else(|| "state sync requires S3 configuration".to_string())?;
        let identity = format!("{}\n{}\n{}", s3.endpoint(), s3.bucket(), s3.prefix());
        let digest = sha256_bytes(identity.as_bytes())
            .map_err(|e| format!("cannot compute sidecar identity: {e}"))?;
        let sidecar_id: String = digest.as_str().chars().take(16).collect();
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

    fn read_manifest(&self, ctx: &Ctx) -> Result<Option<SyncManifest>, OpError> {
        let Some(bytes) = self
            .store
            .get_bytes(&self.key("manifest"), META_MAX_BYTES, ctx)?
        else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| OpError::Failed("manifest is not UTF-8".into()))?;
        let manifest = SyncManifest::decode(text, META_MAX_BYTES)
            .map_err(|e| OpError::Failed(format!("invalid manifest: {e}")))?;
        Ok(Some(manifest))
    }

    fn read_tombstones(&self, ctx: &Ctx) -> Result<Tombstones, OpError> {
        let Some(bytes) = self
            .store
            .get_bytes(&self.key("tombstones"), META_MAX_BYTES, ctx)?
        else {
            return Ok(Tombstones::default());
        };
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| OpError::Failed("tombstones are not UTF-8".into()))?;
        Tombstones::decode(text, META_MAX_BYTES)
            .map_err(|e| OpError::Failed(format!("invalid tombstones: {e}")))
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
            remote_manifest,
            remote_tombstones: remote_tombstones.clone(),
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
            let path = local_path(&self.layout, &upload.path).ok_or_else(|| {
                OpError::Failed(format!("upload path not allowlisted: {}", upload.path))
            })?;
            let key = self.key(&format!("objects/{}", upload.object));
            self.store
                .put_file(&key, &path, upload.size, &upload.object, ctx)?;
            uploaded += 1;
            uploaded_paths.insert(upload.path.clone());
        }

        let tombstones_changed = plan.tombstones != remote_tombstones;
        if tombstones_changed {
            self.store.put_bytes(
                &self.key("tombstones"),
                plan.tombstones.encode().as_bytes(),
                ctx,
            )?;
        }
        if plan.manifest_changed {
            self.store.put_bytes(
                &self.key("manifest"),
                plan.manifest.encode().as_bytes(),
                ctx,
            )?;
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
        let Some(manifest) = self.read_manifest(ctx)? else {
            return Ok(SyncOutcome::Refused("remote manifest is missing".into()));
        };
        let tombstones = self.read_tombstones(ctx)?;
        let mut sidecars =
            SyncSidecars::load(&self.layout, &self.sidecar_id).map_err(OpError::Failed)?;
        let mut pulled = 0usize;
        let mut failures = 0usize;

        for (path, entry) in manifest.entries() {
            if !scope_matches(scope, &self.layout, path) {
                continue;
            }
            if tombstones.get(path).is_some() {
                continue;
            }
            let Some(dst) = local_path(&self.layout, path) else {
                return Err(OpError::Failed(format!("manifest path not mapped: {path}")));
            };
            match std::fs::symlink_metadata(&dst) {
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    sidecars.incomplete.insert(path.clone());
                    failures += 1;
                    continue;
                }
            }
            if ctx.check().is_err() {
                let _ = sidecars.save(&self.layout, &self.sidecar_id, ctx);
                return Err(OpError::Aborted);
            }
            let Some(parent) = dst.parent() else {
                return Err(OpError::Failed(format!(
                    "restore destination has no parent: {path}"
                )));
            };
            if fs::ensure_dir(parent, 0o700).is_err() {
                sidecars.incomplete.insert(path.clone());
                failures += 1;
                continue;
            }
            if fs::ensure_dir(&self.layout.staging_dir(), 0o700).is_err() {
                return Err(OpError::Failed("cannot prepare staging directory".into()));
            }
            let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let stage = self
                .layout
                .staging_dir()
                .join(format!("restore-{}-{seq}", entry.hash));
            let key = self.key(&format!("objects/{}", entry.hash));
            let expect = Expect {
                size: Some(entry.size),
                sha256: Some(entry.hash.clone()),
                max_bytes: MAX_OBJECT_BYTES as u64,
            };
            match self.store.get_to_file(&key, &stage, &expect, ctx) {
                Ok(()) => {}
                Err(StoreError::Aborted) => {
                    let _ = std::fs::remove_file(&stage);
                    let _ = sidecars.save(&self.layout, &self.sidecar_id, ctx);
                    return Err(OpError::Aborted);
                }
                Err(_) => {
                    let _ = std::fs::remove_file(&stage);
                    sidecars.incomplete.insert(path.clone());
                    failures += 1;
                    continue;
                }
            }
            if ctx.check().is_err() {
                let _ = std::fs::remove_file(&stage);
                let _ = sidecars.save(&self.layout, &self.sidecar_id, ctx);
                return Err(OpError::Aborted);
            }
            let published = std::fs::hard_link(&stage, &dst);
            let _ = std::fs::remove_file(&stage);
            match published {
                Ok(()) => {
                    pulled += 1;
                    sidecars.incomplete.remove(path);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    sidecars.incomplete.remove(path);
                }
                Err(_) => {
                    sidecars.incomplete.insert(path.clone());
                    failures += 1;
                }
            }
        }

        sidecars
            .save(&self.layout, &self.sidecar_id, ctx)
            .map_err(|m| {
                if ctx.check().is_err() {
                    OpError::Aborted
                } else {
                    OpError::Failed(m)
                }
            })?;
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
        PushRefusal::CriticalMissing(path) => format!("critical path missing: {path}"),
        PushRefusal::MassDeletion {
            tombstoned,
            manifest,
        } => format!("mass deletion refused: {tombstoned} of {manifest} paths"),
    }
}
