use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use vh_app::backup_engine::{BackupEngine, BackupOutcome};
use vh_domain::backup::BackupManifest;
use vh_domain::config::{Settings, resolve};
use vh_domain::ctx::{Cancel, Ctx};
use vh_domain::paths::Layout;
use vh_domain::ports::{Expect, ListedObject, ObjectMeta, ObjectStore, StoreError, VersionedBytes};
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
        "vh-backup-conflict-{name}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn layout(root: &Path) -> Layout {
    Layout::new(root.join("data"), root.join("state"))
}

fn settings_for(layout: &Layout, keep: &str) -> Settings {
    let pairs = vec![
        (
            "VH_S3_ENDPOINT".to_string(),
            "https://s3.example.test".to_string(),
        ),
        ("VH_S3_BUCKET".to_string(), "vault-bucket".to_string()),
        ("VH_S3_PREFIX".to_string(), "team".to_string()),
        ("VH_S3_ACCESS_KEY".to_string(), "AKIA".to_string()),
        ("VH_S3_SECRET_KEY".to_string(), "secret".to_string()),
        ("VH_BACKUP_ENABLED".to_string(), "true".to_string()),
        ("VH_BACKUP_KEEP".to_string(), keep.to_string()),
    ];
    resolve(&pairs, &[], layout.clone()).expect("config")
}

fn make_db(path: &Path, rows: usize) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, value TEXT NOT NULL);",
    )
    .unwrap();
    for i in 0..rows {
        conn.execute(
            "INSERT INTO items (value) VALUES (?1)",
            [format!("row-{i}")],
        )
        .unwrap();
    }
}

fn replace_db(path: &Path, rows: usize) {
    let _ = std::fs::remove_file(path);
    for suffix in ["-wal", "-shm"] {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(os));
    }
    make_db(path, rows);
}

fn sidecar(layout: &Layout, prefix: &str) -> String {
    let dir = layout.sidecars_dir();
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(prefix) {
            found.push(std::fs::read_to_string(entry.path()).unwrap());
        }
    }
    assert_eq!(found.len(), 1, "expected one {prefix} sidecar");
    found.remove(0)
}

fn read_manifest(store: &MemoryObjectStore) -> BackupManifest {
    let bytes = store
        .get_bytes("team/backup/manifest", 1 << 20, &ctx())
        .unwrap()
        .expect("manifest");
    let text = String::from_utf8(bytes).unwrap();
    BackupManifest::decode(&text, 1 << 20).unwrap()
}

struct ConflictStore {
    inner: MemoryObjectStore,
    manifest_conflict: AtomicBool,
    manifest_fail: AtomicBool,
    competing_manifest: Vec<u8>,
}

impl ObjectStore for ConflictStore {
    fn put_bytes(&self, key: &str, bytes: &[u8], ctx: &Ctx) -> Result<(), StoreError> {
        self.inner.put_bytes(key, bytes, ctx)
    }
    fn put_file(
        &self,
        key: &str,
        path: &Path,
        size: u64,
        sha256: &vh_domain::content::ContentHash,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        self.inner.put_file(key, path, size, sha256, ctx)
    }
    fn get_bytes(&self, key: &str, max: usize, ctx: &Ctx) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.get_bytes(key, max, ctx)
    }
    fn get_bytes_versioned(
        &self,
        key: &str,
        max: usize,
        ctx: &Ctx,
    ) -> Result<Option<VersionedBytes>, StoreError> {
        let read = self.inner.get_bytes_versioned(key, max, ctx)?;
        if key == "team/backup/manifest"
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
    ) -> Result<(), StoreError> {
        if key == "team/backup/manifest" && self.manifest_fail.swap(false, Ordering::SeqCst) {
            return Err(StoreError::Permanent("manifest write failed".into()));
        }
        self.inner.put_bytes_versioned(key, bytes, expected, ctx)
    }
    fn get_to_file(
        &self,
        key: &str,
        dst: &Path,
        expect: &Expect,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        self.inner.get_to_file(key, dst, expect, ctx)
    }
    fn head(&self, key: &str, ctx: &Ctx) -> Result<Option<ObjectMeta>, StoreError> {
        self.inner.head(key, ctx)
    }
    fn list(&self, prefix: &str, ctx: &Ctx) -> Result<Vec<ListedObject>, StoreError> {
        self.inner.list(prefix, ctx)
    }
    fn delete(&self, key: &str, ctx: &Ctx) -> Result<(), StoreError> {
        self.inner.delete(key, ctx)
    }
    fn delete_many(&self, keys: &[String], ctx: &Ctx) -> Result<(), StoreError> {
        self.inner.delete_many(keys, ctx)
    }
}

#[test]
fn backup_refuses_and_rolls_back_sidecars_on_manifest_conflict() {
    let root = scratch("manifest-conflict");
    let l = layout(&root);
    let settings = settings_for(&l, "1");
    let store = ConflictStore {
        inner: MemoryObjectStore::default(),
        manifest_conflict: AtomicBool::new(false),
        manifest_fail: AtomicBool::new(false),
        competing_manifest: b"concurrent-writer-backup-manifest".to_vec(),
    };
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    make_db(&l.db_path(), 2);
    let eng = BackupEngine::new(&settings, &store, &clock).unwrap();
    assert_eq!(eng.tick(&ctx()), BackupOutcome::Persisted { generation: 1 });
    let first = read_manifest(&store.inner);
    let first_id = first.latest().unwrap().id.clone();
    let first_key = format!("team/backup/objects/{first_id}");
    let lineage_before = sidecar(&l, "backup-lineage-");
    let last_before = sidecar(&l, "backup-last-");

    replace_db(&l.db_path(), 4);
    *clock.0.lock().unwrap() = Timestamp::from_unix(1_700_000_010);
    store.manifest_conflict.store(true, Ordering::SeqCst);
    let outcome = eng.tick(&ctx());
    assert!(
        matches!(&outcome, BackupOutcome::Refused(msg) if msg.contains("manifest")),
        "got {outcome:?}"
    );
    assert_eq!(
        store
            .inner
            .get_bytes("team/backup/manifest", 1 << 20, &ctx())
            .unwrap()
            .unwrap(),
        b"concurrent-writer-backup-manifest"
    );
    assert!(
        store.inner.head(&first_key, &ctx()).unwrap().is_some(),
        "conflict must not delete evicted objects"
    );
    assert_eq!(sidecar(&l, "backup-lineage-"), lineage_before);
    assert_eq!(sidecar(&l, "backup-last-"), last_before);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn backup_restores_sidecars_and_removes_uncommitted_object_after_manifest_failure() {
    let root = scratch("manifest-failure");
    let l = layout(&root);
    let settings = settings_for(&l, "3");
    let store = ConflictStore {
        inner: MemoryObjectStore::default(),
        manifest_conflict: AtomicBool::new(false),
        manifest_fail: AtomicBool::new(false),
        competing_manifest: Vec::new(),
    };
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    make_db(&l.db_path(), 2);
    let eng = BackupEngine::new(&settings, &store, &clock).unwrap();
    assert_eq!(eng.tick(&ctx()), BackupOutcome::Persisted { generation: 1 });
    let lineage_before = sidecar(&l, "backup-lineage-");
    let last_before = sidecar(&l, "backup-last-");

    replace_db(&l.db_path(), 4);
    *clock.0.lock().unwrap() = Timestamp::from_unix(1_700_000_010);
    store.manifest_fail.store(true, Ordering::SeqCst);
    let outcome = eng.tick(&ctx());
    assert!(
        matches!(&outcome, BackupOutcome::Failed(msg) if msg.contains("manifest write failed")),
        "got {outcome:?}"
    );
    assert_eq!(sidecar(&l, "backup-lineage-"), lineage_before);
    assert_eq!(sidecar(&l, "backup-last-"), last_before);
    assert_eq!(
        store
            .inner
            .list("team/backup/objects/", &ctx())
            .unwrap()
            .len(),
        1,
        "failed manifest must remove its own uncommitted object"
    );

    let outcome = eng.tick(&ctx());
    assert_eq!(outcome, BackupOutcome::Persisted { generation: 2 });
    assert_eq!(
        store
            .inner
            .list("team/backup/objects/", &ctx())
            .unwrap()
            .len(),
        2,
        "committed manifest retains referenced objects"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn missing_manifest_never_deletes_retained_backup_objects() {
    let root = scratch("missing-manifest");
    let l = layout(&root);
    let settings = settings_for(&l, "3");
    let store = ConflictStore {
        inner: MemoryObjectStore::default(),
        manifest_conflict: AtomicBool::new(false),
        manifest_fail: AtomicBool::new(false),
        competing_manifest: Vec::new(),
    };
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    make_db(&l.db_path(), 2);
    let eng = BackupEngine::new(&settings, &store, &clock).unwrap();
    assert_eq!(eng.tick(&ctx()), BackupOutcome::Persisted { generation: 1 });
    let first = read_manifest(&store.inner).latest().unwrap().id.clone();
    let first_key = format!("team/backup/objects/{first}");
    store.inner.delete("team/backup/manifest", &ctx()).unwrap();

    let outcome = eng.tick(&ctx());
    assert_eq!(outcome, BackupOutcome::Persisted { generation: 1 });
    assert!(
        store.inner.head(&first_key, &ctx()).unwrap().is_some(),
        "a 404 manifest must not trigger deletion of stored objects"
    );
    assert_eq!(
        store
            .inner
            .list("team/backup/objects/", &ctx())
            .unwrap()
            .len(),
        2
    );
    let _ = std::fs::remove_dir_all(&root);
}
