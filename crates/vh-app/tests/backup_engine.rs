use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use vh_app::backup_engine::{BackupEngine, BackupOutcome, RestoreOutcome};
use vh_domain::backup::BackupManifest;
use vh_domain::config::{Settings, resolve};
use vh_domain::ctx::{Cancel, Ctx};
use vh_domain::paths::Layout;
use vh_domain::ports::ObjectStore;
use vh_domain::time::{Clock, Timestamp};
use vh_platform::memory_store::MemoryObjectStore;

static SEQ: AtomicUsize = AtomicUsize::new(0);

struct TestClock(Arc<Mutex<Timestamp>>);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }
}

impl TestClock {
    fn set(&self, secs: u64) {
        *self.0.lock().unwrap() = Timestamp::from_unix(secs);
    }
}

fn ctx() -> Ctx {
    Ctx::unbounded(Cancel::new())
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vh-backup-{}-{}-{}",
        name,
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

fn row_count(path: &Path) -> i64 {
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    conn.query_row("SELECT count(*) FROM items", [], |r| r.get(0))
        .unwrap()
}

fn manifest(store: &MemoryObjectStore, ctx: &Ctx) -> Option<BackupManifest> {
    let bytes = store
        .get_bytes("team/backup/manifest", 1 << 20, ctx)
        .unwrap()?;
    let text = String::from_utf8(bytes).unwrap();
    Some(BackupManifest::decode(&text, 1 << 20).unwrap())
}

fn object_keys(store: &MemoryObjectStore, ctx: &Ctx) -> Vec<String> {
    store
        .list("team/backup/objects/", ctx)
        .unwrap()
        .into_iter()
        .map(|o| o.key)
        .collect()
}

fn engine<'a>(
    settings: &'a Settings,
    store: &'a MemoryObjectStore,
    clock: &'a TestClock,
) -> BackupEngine<'a> {
    BackupEngine::new(settings, store, clock).expect("backup engine")
}

#[test]
fn empty_or_missing_database_is_never_dumped() {
    let root = scratch("empty");
    let l = layout(&root);
    let settings = settings_for(&l, "3");
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    let eng = engine(&settings, &store, &clock);
    assert_eq!(eng.tick(&ctx()), BackupOutcome::EmptyDatabase);
    assert!(manifest(&store, &ctx()).is_none());
    assert!(object_keys(&store, &ctx()).is_empty());

    // Schema with zero user tables is also empty.
    std::fs::create_dir_all(l.data_root()).unwrap();
    let conn = rusqlite::Connection::open(l.db_path()).unwrap();
    conn.execute_batch("PRAGMA user_version=1;").unwrap();
    drop(conn);
    assert_eq!(eng.tick(&ctx()), BackupOutcome::EmptyDatabase);
    assert!(manifest(&store, &ctx()).is_none());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn tick_persists_generations_applies_keep_and_skips_unchanged_dump() {
    let root = scratch("persist");
    let l = layout(&root);
    let settings = settings_for(&l, "2");
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    make_db(&l.db_path(), 3);
    let eng = engine(&settings, &store, &clock);

    assert_eq!(eng.tick(&ctx()), BackupOutcome::Persisted { generation: 1 });
    let m1 = manifest(&store, &ctx()).expect("manifest");
    assert_eq!(m1.latest().unwrap().generation, 1);
    let first_id = m1.latest().unwrap().id.clone();
    let first_key = format!("team/backup/objects/{first_id}");
    let first_bytes = store
        .get_bytes(&first_key, 1 << 20, &ctx())
        .unwrap()
        .unwrap();
    assert_eq!(
        vh_platform::hash::sha256_bytes(&first_bytes).unwrap(),
        m1.latest().unwrap().hash
    );

    // Same database with the same clock: unchanged, no new generation.
    assert_eq!(eng.tick(&ctx()), BackupOutcome::Unchanged { generation: 1 });
    assert_eq!(object_keys(&store, &ctx()).len(), 1);

    // Content change with later clock creates generation 2.
    replace_db(&l.db_path(), 5);
    clock.set(1_700_000_010);
    assert_eq!(eng.tick(&ctx()), BackupOutcome::Persisted { generation: 2 });
    assert_eq!(manifest(&store, &ctx()).unwrap().len(), 2);

    // Third change evicts generation 1 and its object.
    replace_db(&l.db_path(), 7);
    clock.set(1_700_000_020);
    assert_eq!(eng.tick(&ctx()), BackupOutcome::Persisted { generation: 3 });
    let m3 = manifest(&store, &ctx()).unwrap();
    assert_eq!(
        m3.entries().map(|e| e.generation).collect::<Vec<_>>(),
        vec![2, 3]
    );
    assert!(!store.head(&first_key, &ctx()).unwrap().is_some());
    assert_eq!(object_keys(&store, &ctx()).len(), 2);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn restore_imports_newest_dump_only_into_empty_database() {
    let producer_root = scratch("restore-producer");
    let pl = layout(&producer_root);
    let ps = settings_for(&pl, "3");
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    make_db(&pl.db_path(), 4);
    let producer = engine(&ps, &store, &clock);
    assert_eq!(
        producer.tick(&ctx()),
        BackupOutcome::Persisted { generation: 1 }
    );

    let consumer_root = scratch("restore-consumer");
    let cl = layout(&consumer_root);
    let cs = settings_for(&cl, "3");
    let consumer = engine(&cs, &store, &clock);
    assert_eq!(
        consumer.restore(&ctx()),
        RestoreOutcome::Restored { generation: 1 }
    );
    assert_eq!(row_count(&cl.db_path()), 4);
    assert_eq!(consumer.restore(&ctx()), RestoreOutcome::NotNeeded);
    let _ = std::fs::remove_dir_all(&producer_root);
    let _ = std::fs::remove_dir_all(&consumer_root);
}

#[test]
fn corrupt_newest_candidate_falls_back_to_older_generation() {
    let producer_root = scratch("fallback-producer");
    let pl = layout(&producer_root);
    let ps = settings_for(&pl, "3");
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    make_db(&pl.db_path(), 1);
    let producer = engine(&ps, &store, &clock);
    assert_eq!(
        producer.tick(&ctx()),
        BackupOutcome::Persisted { generation: 1 }
    );
    replace_db(&pl.db_path(), 2);
    clock.set(1_700_000_010);
    assert_eq!(
        producer.tick(&ctx()),
        BackupOutcome::Persisted { generation: 2 }
    );

    let m = manifest(&store, &ctx()).unwrap();
    let newest = m.latest().unwrap().id.clone();
    let newest_key = format!("team/backup/objects/{newest}");
    store
        .put_bytes(&newest_key, b"corrupt bytes", &ctx())
        .unwrap();

    let consumer_root = scratch("fallback-consumer");
    let cl = layout(&consumer_root);
    let cs = settings_for(&cl, "3");
    let consumer = engine(&cs, &store, &clock);
    assert_eq!(
        consumer.restore(&ctx()),
        RestoreOutcome::Restored { generation: 1 }
    );
    assert_eq!(row_count(&cl.db_path()), 1);
    let _ = std::fs::remove_dir_all(&producer_root);
    let _ = std::fs::remove_dir_all(&consumer_root);
}

#[test]
fn stale_lineage_refuses_backup_push() {
    let producer_root = scratch("lineage-producer");
    let pl = layout(&producer_root);
    let ps = settings_for(&pl, "3");
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    make_db(&pl.db_path(), 1);
    let producer = engine(&ps, &store, &clock);
    assert_eq!(
        producer.tick(&ctx()),
        BackupOutcome::Persisted { generation: 1 }
    );

    let other_root = scratch("lineage-other");
    let ol = layout(&other_root);
    let os = settings_for(&ol, "3");
    make_db(&ol.db_path(), 9);
    let other = engine(&os, &store, &clock);
    match other.tick(&ctx()) {
        BackupOutcome::Refused(msg) => assert!(msg.contains("lineage"), "msg: {msg}"),
        other => panic!("expected lineage refusal, got {other:?}"),
    }
    assert!(
        manifest(&store, &ctx())
            .unwrap()
            .latest()
            .unwrap()
            .generation
            == 1
    );
    let _ = std::fs::remove_dir_all(&producer_root);
    let _ = std::fs::remove_dir_all(&other_root);
}

#[test]
fn cancelled_context_aborts_tick_without_publishing() {
    let root = scratch("abort");
    let l = layout(&root);
    let settings = settings_for(&l, "3");
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    make_db(&l.db_path(), 2);
    let eng = engine(&settings, &store, &clock);
    let cancel = Cancel::new();
    cancel.cancel();
    assert_eq!(eng.tick(&Ctx::unbounded(cancel)), BackupOutcome::Aborted);
    assert!(manifest(&store, &ctx()).is_none());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn adopt_records_bucket_newest_generation_and_allows_future_ticks() {
    let producer_root = scratch("adopt-producer");
    let pl = layout(&producer_root);
    let ps = settings_for(&pl, "3");
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    make_db(&pl.db_path(), 1);
    let producer = engine(&ps, &store, &clock);
    assert_eq!(
        producer.tick(&ctx()),
        BackupOutcome::Persisted { generation: 1 }
    );

    let other_root = scratch("adopt-other");
    let ol = layout(&other_root);
    let os = settings_for(&ol, "3");
    make_db(&ol.db_path(), 3);
    let other = engine(&os, &store, &clock);
    assert_eq!(other.adopt(&ctx()).unwrap(), Some(1));
    let newest_hash = manifest(&store, &ctx())
        .unwrap()
        .latest()
        .unwrap()
        .hash
        .clone();
    let last_sidecars: Vec<String> = std::fs::read_dir(ol.sidecars_dir())
        .unwrap()
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("backup-last-")
        })
        .map(|entry| std::fs::read_to_string(entry.path()).unwrap())
        .collect();
    assert_eq!(
        last_sidecars.len(),
        1,
        "adopt must record last-hash sidecar"
    );
    assert!(
        last_sidecars[0].contains(newest_hash.as_str()),
        "adopt last-hash sidecar missing newest hash: {last_sidecars:?}"
    );
    clock.set(1_700_000_010);
    assert_eq!(
        other.tick(&ctx()),
        BackupOutcome::Persisted { generation: 2 }
    );

    let empty_root = scratch("adopt-empty");
    let el = layout(&empty_root);
    let es = settings_for(&el, "3");
    let empty_store = MemoryObjectStore::default();
    let empty = engine(&es, &empty_store, &clock);
    assert_eq!(empty.adopt(&ctx()).unwrap(), None);
    let _ = std::fs::remove_dir_all(&producer_root);
    let _ = std::fs::remove_dir_all(&other_root);
    let _ = std::fs::remove_dir_all(&empty_root);
}

struct OrderStore {
    inner: MemoryObjectStore,
    sidecars_dir: PathBuf,
    sidecar_before_manifest: std::sync::atomic::AtomicBool,
}

impl ObjectStore for OrderStore {
    fn put_bytes(
        &self,
        key: &str,
        bytes: &[u8],
        ctx: &Ctx,
    ) -> Result<(), vh_domain::ports::StoreError> {
        if key.ends_with("backup/manifest") {
            let has_lineage = std::fs::read_dir(&self.sidecars_dir)
                .map(|entries| {
                    entries.flatten().any(|entry| {
                        entry
                            .file_name()
                            .to_string_lossy()
                            .starts_with("backup-lineage-")
                    })
                })
                .unwrap_or(false);
            self.sidecar_before_manifest
                .store(has_lineage, Ordering::SeqCst);
        }
        self.inner.put_bytes(key, bytes, ctx)
    }
    fn put_file(
        &self,
        key: &str,
        path: &Path,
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
    ) -> Result<Option<vh_domain::ports::VersionedBytes>, vh_domain::ports::StoreError> {
        self.inner.get_bytes_versioned(key, max, ctx)
    }
    fn put_bytes_versioned(
        &self,
        key: &str,
        bytes: &[u8],
        expected: Option<&str>,
        ctx: &Ctx,
    ) -> Result<(), vh_domain::ports::StoreError> {
        if key.ends_with("backup/manifest") {
            let has_lineage = std::fs::read_dir(&self.sidecars_dir)
                .map(|entries| {
                    entries.flatten().any(|entry| {
                        entry
                            .file_name()
                            .to_string_lossy()
                            .starts_with("backup-lineage-")
                    })
                })
                .unwrap_or(false);
            self.sidecar_before_manifest
                .store(has_lineage, Ordering::SeqCst);
        }
        self.inner.put_bytes_versioned(key, bytes, expected, ctx)
    }
    fn get_to_file(
        &self,
        key: &str,
        dst: &Path,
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
fn lineage_sidecar_is_durable_before_remote_manifest_advances() {
    let root = scratch("sidecar-order");
    let l = layout(&root);
    let settings = settings_for(&l, "3");
    let store = OrderStore {
        inner: MemoryObjectStore::default(),
        sidecars_dir: l.sidecars_dir(),
        sidecar_before_manifest: std::sync::atomic::AtomicBool::new(false),
    };
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    make_db(&l.db_path(), 2);
    let eng = BackupEngine::new(&settings, &store, &clock).expect("engine");
    assert_eq!(eng.tick(&ctx()), BackupOutcome::Persisted { generation: 1 });
    assert!(
        store.sidecar_before_manifest.load(Ordering::SeqCst),
        "lineage sidecar must be saved before the backup manifest is written"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn stale_lineage_matching_newest_remote_dump_is_recovered() {
    let root = scratch("lineage-recover");
    let l = layout(&root);
    let settings = settings_for(&l, "3");
    let store = MemoryObjectStore::default();
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    make_db(&l.db_path(), 1);
    let eng = engine(&settings, &store, &clock);
    assert_eq!(eng.tick(&ctx()), BackupOutcome::Persisted { generation: 1 });
    // Simulate a crash after the remote manifest advanced but before the local
    // lineage sidecar was saved: keep last_hash but regress lineage to none.
    let sides = l.sidecars_dir();
    for entry in std::fs::read_dir(&sides).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("backup-lineage-") {
            std::fs::remove_file(entry.path()).unwrap();
        }
    }
    let outcome = eng.tick(&ctx());
    assert_eq!(
        outcome,
        BackupOutcome::Unchanged { generation: 1 },
        "stale lineage should recover from matching last hash"
    );
    let lineage_files: Vec<_> = std::fs::read_dir(&sides)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("backup-lineage-")
        })
        .collect();
    assert!(
        !lineage_files.is_empty(),
        "recovered lineage should be persisted"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn backup_ids_are_unique_for_same_second_ticks_and_restarts() {
    let clock = TestClock(Arc::new(Mutex::new(Timestamp::from_unix(1_700_000_000))));
    let mut ids = Vec::new();
    for name in ["unique-a", "unique-b"] {
        let root = scratch(name);
        let l = layout(&root);
        let settings = settings_for(&l, "3");
        let store = MemoryObjectStore::default();
        make_db(&l.db_path(), 2);
        let eng = engine(&settings, &store, &clock);
        assert_eq!(eng.tick(&ctx()), BackupOutcome::Persisted { generation: 1 });
        let m = manifest(&store, &ctx()).expect("manifest");
        ids.push(m.latest().unwrap().id.clone());
        let _ = std::fs::remove_dir_all(&root);
    }
    assert_ne!(
        ids[0], ids[1],
        "same-second restarts must not reuse backup ids"
    );
}
