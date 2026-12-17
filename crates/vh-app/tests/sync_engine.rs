use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use vh_app::sync_engine::{RestoreScope, SyncEngine, SyncOutcome};
use vh_domain::config::{Settings, resolve};
use vh_domain::ctx::{Cancel, Ctx};
use vh_domain::paths::Layout;
use vh_domain::ports::ObjectStore;
use vh_domain::ports::VersionedBytes;
use vh_domain::time::{Clock, Timestamp};
use vh_platform::memory_store::MemoryObjectStore;

static SEQ: AtomicUsize = AtomicUsize::new(0);

struct TestClock(Arc<Mutex<Timestamp>>);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }
}

fn ctx() -> Ctx {
    Ctx::unbounded(Cancel::new())
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vh-sync-{}-{}-{}",
        name,
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn layout(root: &std::path::Path) -> Layout {
    Layout::new(root.join("data"), root.join("state"))
}

fn settings_for(layout: &Layout) -> Settings {
    let pairs = vec![
        (
            "VH_S3_ENDPOINT".to_string(),
            "https://s3.example.test".to_string(),
        ),
        ("VH_S3_BUCKET".to_string(), "vault-bucket".to_string()),
        ("VH_S3_PREFIX".to_string(), "team".to_string()),
        ("VH_S3_ACCESS_KEY".to_string(), "AKIA".to_string()),
        ("VH_S3_SECRET_KEY".to_string(), "secret".to_string()),
    ];
    let settings = resolve(&pairs, &[], layout.clone()).expect("config");
    // Make backup flags irrelevant; sync is enabled because S3 is configured.
    assert!(settings.s3().is_some());
    settings
}

fn write(path: &std::path::Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
}

fn engine<'a>(
    settings: &'a Settings,
    store: &'a MemoryObjectStore,
    clock: &'a TestClock,
) -> SyncEngine<'a> {
    SyncEngine::new(settings, store, clock).expect("engine")
}

fn manifest_text(store: &MemoryObjectStore, prefix: &str) -> String {
    let key = format!("{prefix}/manifest");
    String::from_utf8(store.get_bytes(&key, 1 << 20, &ctx()).unwrap().unwrap()).unwrap()
}

fn object_exists(store: &MemoryObjectStore, prefix: &str, bytes: &[u8]) -> bool {
    let hash = vh_platform::hash::sha256_bytes(bytes).unwrap();
    let key = format!("{prefix}/objects/{hash}");
    store.head(&key, &ctx()).unwrap().is_some()
}

#[test]
fn push_uploads_allowlisted_files_and_second_push_is_noop() {
    let root = scratch("push");
    let l = layout(&root);
    let settings = settings_for(&l);
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    write(&l.data_root().join("config.json"), b"cfg");
    write(&l.data_root().join("rsa_key.pem"), b"private");
    write(&l.data_root().join("attachments/u/one.bin"), b"attachment");
    write(&l.data_root().join("sends/s1"), b"send");
    write(&l.data_root().join("db.sqlite3"), b"not synced");
    std::fs::create_dir_all(l.node_dir()).unwrap();
    write(&l.node_state_file(), b"node-state");
    let eng = engine(&settings, &store, &clock);

    let outcome = eng.push(&ctx());
    assert_eq!(
        outcome,
        SyncOutcome::Pushed {
            uploaded: 5,
            manifest_updated: true
        }
    );
    let manifest = manifest_text(&store, "team");
    assert!(manifest.contains("vault/config.json"));
    assert!(manifest.contains("vault/attachments/u/one.bin"));
    assert!(manifest.contains("node/state"));
    assert!(!manifest.contains("db.sqlite3"));
    assert!(object_exists(&store, "team", b"attachment"));

    let again = eng.push(&ctx());
    assert_eq!(again, SyncOutcome::NoChanges);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn changed_file_uploads_new_object_and_gcs_old_one() {
    let root = scratch("changed");
    let l = layout(&root);
    let settings = settings_for(&l);
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    write(&l.data_root().join("config.json"), b"v1");
    let eng = engine(&settings, &store, &clock);
    assert_eq!(
        eng.push(&ctx()),
        SyncOutcome::Pushed {
            uploaded: 1,
            manifest_updated: true
        }
    );
    write(&l.data_root().join("config.json"), b"v2");
    let outcome = eng.push(&ctx());
    assert_eq!(
        outcome,
        SyncOutcome::Pushed {
            uploaded: 1,
            manifest_updated: true
        }
    );
    assert!(object_exists(&store, "team", b"v2"));
    assert!(!object_exists(&store, "team", b"v1"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn restore_splits_critical_and_bulk_and_never_overwrites_local_files() {
    let producer_root = scratch("restore-producer");
    let pl = layout(&producer_root);
    let ps = settings_for(&pl);
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    write(&pl.data_root().join("config.json"), b"cfg");
    write(&pl.data_root().join("rsa_key.pem"), b"private");
    write(&pl.data_root().join("attachments/a"), b"attachment");
    write(&pl.data_root().join("sends/b"), b"send");
    std::fs::create_dir_all(pl.node_dir()).unwrap();
    write(&pl.node_state_file(), b"node");
    let producer = engine(&ps, &store, &clock);
    assert_eq!(
        producer.push(&ctx()),
        SyncOutcome::Pushed {
            uploaded: 5,
            manifest_updated: true
        }
    );

    let consumer_root = scratch("restore-consumer");
    let cl = layout(&consumer_root);
    let cs = settings_for(&cl);
    write(&cl.data_root().join("config.json"), b"existing-local");
    let consumer = engine(&cs, &store, &clock);
    let critical = consumer.restore(RestoreScope::Critical, &ctx());
    assert_eq!(
        critical,
        SyncOutcome::Restored {
            pulled: 2,
            incomplete: 0
        }
    );
    assert_eq!(std::fs::read(cl.node_state_file()).unwrap(), b"node");
    assert_eq!(
        std::fs::read(cl.data_root().join("rsa_key.pem")).unwrap(),
        b"private"
    );
    assert_eq!(
        std::fs::read(cl.data_root().join("config.json")).unwrap(),
        b"existing-local"
    );
    assert!(
        !cl.data_root().join("attachments/a").exists(),
        "bulk pulls later"
    );
    let bulk = consumer.restore(RestoreScope::Bulk, &ctx());
    assert_eq!(
        bulk,
        SyncOutcome::Restored {
            pulled: 2,
            incomplete: 0
        }
    );
    assert_eq!(
        std::fs::read(cl.data_root().join("attachments/a")).unwrap(),
        b"attachment"
    );
    assert_eq!(
        std::fs::read(cl.data_root().join("sends/b")).unwrap(),
        b"send"
    );
    let _ = std::fs::remove_dir_all(&producer_root);
    let _ = std::fs::remove_dir_all(&consumer_root);
}

#[test]
fn tampered_object_is_marked_incomplete_and_blocks_push_replacement() {
    let producer_root = scratch("incomplete-producer");
    let pl = layout(&producer_root);
    let ps = settings_for(&pl);
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    write(&pl.data_root().join("attachments/a"), b"good");
    let producer = engine(&ps, &store, &clock);
    producer.push(&ctx());
    let hash = vh_platform::hash::sha256_bytes(b"good").unwrap();
    let object_key = format!("team/objects/{hash}");
    store.put_bytes(&object_key, b"evil", &ctx()).unwrap();

    let consumer_root = scratch("incomplete-consumer");
    let cl = layout(&consumer_root);
    let cs = settings_for(&cl);
    let consumer = engine(&cs, &store, &clock);
    let outcome = consumer.restore(RestoreScope::Bulk, &ctx());
    assert_eq!(
        outcome,
        SyncOutcome::Restored {
            pulled: 0,
            incomplete: 1
        }
    );
    assert!(!cl.data_root().join("attachments/a").exists());
    // Fix bucket object back to good bytes, restore again clears the marker.
    store.put_bytes(&object_key, b"good", &ctx()).unwrap();
    assert_eq!(
        consumer.restore(RestoreScope::Bulk, &ctx()),
        SyncOutcome::Restored {
            pulled: 1,
            incomplete: 0
        }
    );
    assert_eq!(
        std::fs::read(cl.data_root().join("attachments/a")).unwrap(),
        b"good"
    );
    let _ = std::fs::remove_dir_all(&producer_root);
    let _ = std::fs::remove_dir_all(&consumer_root);
}

#[test]
fn cancelled_context_aborts_push() {
    let root = scratch("abort");
    let l = layout(&root);
    let settings = settings_for(&l);
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    write(&l.data_root().join("config.json"), b"cfg");
    let eng = engine(&settings, &store, &clock);
    let cancel = Cancel::new();
    cancel.cancel();
    assert_eq!(eng.push(&Ctx::unbounded(cancel)), SyncOutcome::Aborted);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn push_uploads_unchanged_file_when_remote_object_is_missing() {
    let root = scratch("repair-missing-object");
    let l = layout(&root);
    let settings = settings_for(&l);
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    write(&l.data_root().join("config.json"), b"cfg");
    let eng = engine(&settings, &store, &clock);
    assert_eq!(
        eng.push(&ctx()),
        SyncOutcome::Pushed {
            uploaded: 1,
            manifest_updated: true
        }
    );
    let hash = vh_platform::hash::sha256_bytes(b"cfg").unwrap();
    let object_key = format!("team/objects/{hash}");
    store.delete(&object_key, &ctx()).unwrap();
    assert!(store.head(&object_key, &ctx()).unwrap().is_none());

    let again = eng.push(&ctx());
    assert_eq!(
        again,
        SyncOutcome::Pushed {
            uploaded: 1,
            manifest_updated: false
        },
        "deleted remote object must be re-uploaded"
    );
    assert!(store.head(&object_key, &ctx()).unwrap().is_some());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn restore_works_when_data_and_state_are_on_different_filesystems() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let tmp = std::env::temp_dir();
    let shm = PathBuf::from("/dev/shm");
    if !shm.is_dir() {
        return;
    }
    let shm_probe = shm.join(format!("vh-sync-dev-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&shm_probe);
    if std::fs::create_dir(&shm_probe).is_err() {
        return;
    }
    let different =
        std::fs::metadata(&shm_probe).unwrap().dev() != std::fs::metadata(&tmp).unwrap().dev();
    let _ = std::fs::remove_dir_all(&shm_probe);
    if !different {
        return;
    }

    let producer_root = scratch("crossfs-producer");
    let pl = layout(&producer_root);
    let ps = settings_for(&pl);
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    write(&pl.data_root().join("config.json"), b"cfg");
    write(&pl.data_root().join("attachments/a"), b"attachment");
    let producer = engine(&ps, &store, &clock);
    assert!(matches!(producer.push(&ctx()), SyncOutcome::Pushed { .. }));

    let consumer_data = shm.join(format!(
        "vh-sync-crossfs-data-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let consumer_state = scratch("crossfs-state");
    let _ = std::fs::remove_dir_all(&consumer_data);
    std::fs::create_dir_all(&consumer_data).unwrap();
    std::fs::set_permissions(&consumer_data, std::fs::Permissions::from_mode(0o770)).unwrap();
    let cl = Layout::new(&consumer_data, &consumer_state);
    let cs = settings_for(&cl);
    let consumer = engine(&cs, &store, &clock);
    assert_eq!(
        consumer.restore(RestoreScope::Critical, &ctx()),
        SyncOutcome::Restored {
            pulled: 1,
            incomplete: 0
        }
    );
    assert_eq!(
        std::fs::read(consumer_data.join("config.json")).unwrap(),
        b"cfg"
    );
    assert_eq!(
        consumer.restore(RestoreScope::Bulk, &ctx()),
        SyncOutcome::Restored {
            pulled: 1,
            incomplete: 0
        }
    );
    assert_eq!(
        std::fs::read(consumer_data.join("attachments/a")).unwrap(),
        b"attachment"
    );
    let _ = std::fs::remove_dir_all(&producer_root);
    let _ = std::fs::remove_dir_all(&consumer_data);
    let _ = std::fs::remove_dir_all(&consumer_state);
}

#[test]
fn restore_refuses_symlinked_parent_and_preserves_directory_modes() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let producer_root = scratch("symlink-producer");
    let pl = layout(&producer_root);
    let ps = settings_for(&pl);
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    write(&pl.data_root().join("attachments/evil"), b"attacker");
    let producer = engine(&ps, &store, &clock);
    assert!(matches!(producer.push(&ctx()), SyncOutcome::Pushed { .. }));

    let consumer_root = scratch("symlink-consumer");
    let cl = layout(&consumer_root);
    let cs = settings_for(&cl);
    std::fs::create_dir_all(cl.control_dir()).unwrap();
    std::fs::set_permissions(cl.control_dir(), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::create_dir_all(cl.data_root()).unwrap();
    std::fs::set_permissions(cl.data_root(), std::fs::Permissions::from_mode(0o770)).unwrap();
    symlink(cl.control_dir(), cl.data_root().join("attachments")).unwrap();

    let consumer = engine(&cs, &store, &clock);
    let outcome = consumer.restore(RestoreScope::Bulk, &ctx());
    assert_eq!(
        outcome,
        SyncOutcome::Restored {
            pulled: 0,
            incomplete: 1
        }
    );
    assert!(
        !cl.control_dir().join("evil").exists(),
        "restore escaped through the symlinked parent"
    );
    assert_eq!(
        std::fs::metadata(cl.control_dir())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "existing control directory mode must not be clobbered"
    );
    let _ = std::fs::remove_dir_all(&producer_root);
    let _ = std::fs::remove_dir_all(&consumer_root);
}

#[test]
fn restore_preserves_existing_directory_modes_under_data() {
    use std::os::unix::fs::PermissionsExt;
    let producer_root = scratch("modes-producer");
    let pl = layout(&producer_root);
    let ps = settings_for(&pl);
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    write(&pl.data_root().join("attachments/a"), b"attachment");
    let producer = engine(&ps, &store, &clock);
    assert!(matches!(producer.push(&ctx()), SyncOutcome::Pushed { .. }));

    let consumer_root = scratch("modes-consumer");
    let cl = layout(&consumer_root);
    let cs = settings_for(&cl);
    std::fs::create_dir_all(cl.data_root().join("attachments")).unwrap();
    std::fs::set_permissions(cl.data_root(), std::fs::Permissions::from_mode(0o770)).unwrap();
    std::fs::set_permissions(
        cl.data_root().join("attachments"),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    let consumer = engine(&cs, &store, &clock);
    assert_eq!(
        consumer.restore(RestoreScope::Bulk, &ctx()),
        SyncOutcome::Restored {
            pulled: 1,
            incomplete: 0
        }
    );
    assert_eq!(
        std::fs::metadata(cl.data_root())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o770
    );
    assert_eq!(
        std::fs::metadata(cl.data_root().join("attachments"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o750
    );
    let _ = std::fs::remove_dir_all(&producer_root);
    let _ = std::fs::remove_dir_all(&consumer_root);
}

struct AbortStore {
    inner: MemoryObjectStore,
    cancel: Cancel,
    calls: std::sync::atomic::AtomicUsize,
}

impl ObjectStore for AbortStore {
    fn put_bytes(
        &self,
        key: &str,
        bytes: &[u8],
        ctx: &Ctx,
    ) -> Result<(), vh_domain::ports::StoreError> {
        self.inner.put_bytes(key, bytes, ctx)
    }
    fn put_file(
        &self,
        key: &str,
        path: &std::path::Path,
        size: u64,
        sha256: &vh_domain::content::ContentHash,
        ctx: &Ctx,
    ) -> Result<(), vh_domain::ports::StoreError> {
        self.inner.put_file(key, path, size, sha256, ctx)
    }
    fn get_bytes(
        &self,
        key: &str,
        max: usize,
        ctx: &Ctx,
    ) -> Result<Option<Vec<u8>>, vh_domain::ports::StoreError> {
        self.inner.get_bytes(key, max, ctx)
    }
    fn get_bytes_versioned(
        &self,
        key: &str,
        max: usize,
        ctx: &Ctx,
    ) -> Result<Option<VersionedBytes>, vh_domain::ports::StoreError> {
        self.inner.get_bytes_versioned(key, max, ctx)
    }
    fn put_bytes_versioned(
        &self,
        key: &str,
        bytes: &[u8],
        expected: Option<&str>,
        ctx: &Ctx,
    ) -> Result<(), vh_domain::ports::StoreError> {
        self.inner.put_bytes_versioned(key, bytes, expected, ctx)
    }
    fn get_to_file(
        &self,
        _key: &str,
        _dst: &std::path::Path,
        _expect: &vh_domain::ports::Expect,
        _ctx: &Ctx,
    ) -> Result<(), vh_domain::ports::StoreError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            return Err(vh_domain::ports::StoreError::Invalid("tampered".into()));
        }
        self.cancel.cancel();
        Err(vh_domain::ports::StoreError::Aborted)
    }
    fn head(
        &self,
        key: &str,
        ctx: &Ctx,
    ) -> Result<Option<vh_domain::ports::ObjectMeta>, vh_domain::ports::StoreError> {
        self.inner.head(key, ctx)
    }
    fn list(
        &self,
        prefix: &str,
        ctx: &Ctx,
    ) -> Result<Vec<vh_domain::ports::ListedObject>, vh_domain::ports::StoreError> {
        self.inner.list(prefix, ctx)
    }
    fn delete(&self, key: &str, ctx: &Ctx) -> Result<(), vh_domain::ports::StoreError> {
        self.inner.delete(key, ctx)
    }
    fn delete_many(&self, keys: &[String], ctx: &Ctx) -> Result<(), vh_domain::ports::StoreError> {
        self.inner.delete_many(keys, ctx)
    }
}

#[test]
fn restore_abort_flushes_incomplete_markers_with_a_fresh_context() {
    let producer_root = scratch("abort-markers-producer");
    let pl = layout(&producer_root);
    let ps = settings_for(&pl);
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    write(&pl.data_root().join("attachments/a"), b"aaaa");
    write(&pl.data_root().join("attachments/b"), b"bbbb");
    let producer = engine(&ps, &store, &clock);
    assert!(matches!(producer.push(&ctx()), SyncOutcome::Pushed { .. }));

    let consumer_root = scratch("abort-markers-consumer");
    let cl = layout(&consumer_root);
    let cs = settings_for(&cl);
    let cancel = Cancel::new();
    let abort_store = AbortStore {
        inner: MemoryObjectStore::default(),
        cancel: cancel.clone(),
        calls: std::sync::atomic::AtomicUsize::new(0),
    };
    // Copy manifest/tombstones/objects into the abort store.
    for key in [
        "team/manifest".to_string(),
        format!(
            "team/objects/{}",
            vh_platform::hash::sha256_bytes(b"aaaa").unwrap()
        ),
        format!(
            "team/objects/{}",
            vh_platform::hash::sha256_bytes(b"bbbb").unwrap()
        ),
    ] {
        if let Some(bytes) = store.get_bytes(&key, 1 << 20, &ctx()).unwrap() {
            abort_store.inner.put_bytes(&key, &bytes, &ctx()).unwrap();
        }
    }
    let consumer = SyncEngine::new(&cs, &abort_store, &clock).unwrap();
    let outcome = consumer.restore(RestoreScope::Bulk, &Ctx::unbounded(cancel));
    assert_eq!(outcome, SyncOutcome::Aborted);
    let sidecars_dir = cl.sidecars_dir();
    let mut found = false;
    if let Ok(entries) = std::fs::read_dir(&sidecars_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("incomplete-") {
                let text = std::fs::read_to_string(entry.path()).unwrap();
                if text.contains("vault/attachments/a") {
                    found = true;
                }
            }
        }
    }
    assert!(
        found,
        "incomplete marker for the earlier failed path must survive abort"
    );
    let _ = std::fs::remove_dir_all(&producer_root);
    let _ = std::fs::remove_dir_all(&consumer_root);
}

struct ConflictStore {
    inner: MemoryObjectStore,
    manifest_conflict: AtomicBool,
    competing_manifest: Vec<u8>,
}

impl ObjectStore for ConflictStore {
    fn put_bytes(
        &self,
        key: &str,
        bytes: &[u8],
        ctx: &Ctx,
    ) -> Result<(), vh_domain::ports::StoreError> {
        self.inner.put_bytes(key, bytes, ctx)
    }
    fn put_file(
        &self,
        key: &str,
        path: &std::path::Path,
        size: u64,
        sha256: &vh_domain::content::ContentHash,
        ctx: &Ctx,
    ) -> Result<(), vh_domain::ports::StoreError> {
        self.inner.put_file(key, path, size, sha256, ctx)
    }
    fn get_bytes(
        &self,
        key: &str,
        max: usize,
        ctx: &Ctx,
    ) -> Result<Option<Vec<u8>>, vh_domain::ports::StoreError> {
        self.inner.get_bytes(key, max, ctx)
    }
    fn get_bytes_versioned(
        &self,
        key: &str,
        max: usize,
        ctx: &Ctx,
    ) -> Result<Option<VersionedBytes>, vh_domain::ports::StoreError> {
        let read = self.inner.get_bytes_versioned(key, max, ctx)?;
        if key == "team/manifest"
            && self.manifest_conflict.swap(false, Ordering::SeqCst)
            && read.is_some()
        {
            self.inner.put_bytes(key, &self.competing_manifest, ctx)?;
        }
        Ok(read)
    }
    fn put_bytes_versioned(
        &self,
        key: &str,
        bytes: &[u8],
        expected: Option<&str>,
        ctx: &Ctx,
    ) -> Result<(), vh_domain::ports::StoreError> {
        self.inner.put_bytes_versioned(key, bytes, expected, ctx)
    }
    fn get_to_file(
        &self,
        key: &str,
        dst: &std::path::Path,
        expect: &vh_domain::ports::Expect,
        ctx: &Ctx,
    ) -> Result<(), vh_domain::ports::StoreError> {
        self.inner.get_to_file(key, dst, expect, ctx)
    }
    fn head(
        &self,
        key: &str,
        ctx: &Ctx,
    ) -> Result<Option<vh_domain::ports::ObjectMeta>, vh_domain::ports::StoreError> {
        self.inner.head(key, ctx)
    }
    fn list(
        &self,
        prefix: &str,
        ctx: &Ctx,
    ) -> Result<Vec<vh_domain::ports::ListedObject>, vh_domain::ports::StoreError> {
        self.inner.list(prefix, ctx)
    }
    fn delete(&self, key: &str, ctx: &Ctx) -> Result<(), vh_domain::ports::StoreError> {
        self.inner.delete(key, ctx)
    }
    fn delete_many(&self, keys: &[String], ctx: &Ctx) -> Result<(), vh_domain::ports::StoreError> {
        self.inner.delete_many(keys, ctx)
    }
}

#[test]
fn push_refuses_when_remote_manifest_changed_concurrently() {
    let root = scratch("manifest-conflict");
    let l = layout(&root);
    let settings = settings_for(&l);
    let store = ConflictStore {
        inner: MemoryObjectStore::default(),
        manifest_conflict: AtomicBool::new(false),
        competing_manifest: b"concurrent-writer-manifest".to_vec(),
    };
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    write(&l.data_root().join("config.json"), b"v1");
    let eng = SyncEngine::new(&settings, &store, &clock).unwrap();
    assert_eq!(
        eng.push(&ctx()),
        SyncOutcome::Pushed {
            uploaded: 1,
            manifest_updated: true
        }
    );
    let old_hash = vh_platform::hash::sha256_bytes(b"v1").unwrap();
    let old_object = format!("team/objects/{old_hash}");
    write(&l.data_root().join("config.json"), b"v2");
    store.manifest_conflict.store(true, Ordering::SeqCst);

    let outcome = eng.push(&ctx());
    assert!(
        matches!(&outcome, SyncOutcome::Refused(msg) if msg.contains("manifest")),
        "got {outcome:?}"
    );
    assert_eq!(
        store
            .inner
            .get_bytes("team/manifest", 1024, &ctx())
            .unwrap()
            .unwrap(),
        b"concurrent-writer-manifest"
    );
    assert!(
        store.inner.head(&old_object, &ctx()).unwrap().is_some(),
        "optimistic conflict must not garbage-collect objects"
    );
    let _ = std::fs::remove_dir_all(&root);
}
