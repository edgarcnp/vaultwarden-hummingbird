use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use vh_app::maintenance::Reactor;
use vh_domain::config::{Settings, resolve};
use vh_domain::content::ContentHash;
use vh_domain::ctx::{Cancel, Ctx};
use vh_domain::paths::Layout;
use vh_domain::ports::{Expect, ListedObject, ObjectMeta, ObjectStore, StoreError};
use vh_domain::time::{Clock, Timestamp};
use vh_platform::memory_store::MemoryObjectStore;

static SEQ: AtomicUsize = AtomicUsize::new(0);

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix(1_700_000_000)
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vh-reactor-{}-{}-{}",
        name,
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn reactor_runs_periodic_sync_and_backup_until_stopped() {
    let root = scratch("periodic");
    let layout = Layout::new(root.join("data"), root.join("state"));
    std::fs::create_dir_all(layout.data_root()).unwrap();
    std::fs::write(layout.data_root().join("config.json"), b"cfg").unwrap();
    let conn = rusqlite::Connection::open(layout.db_path()).unwrap();
    conn.execute_batch(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL); INSERT INTO items(value) VALUES ('x');",
    )
    .unwrap();
    drop(conn);
    let pairs = vec![
        ("VH_S3_ENDPOINT".into(), "https://s3.example.test".into()),
        ("VH_S3_BUCKET".into(), "bucket".into()),
        ("VH_S3_PREFIX".into(), "team".into()),
        ("VH_S3_ACCESS_KEY".into(), "AKIA".into()),
        ("VH_S3_SECRET_KEY".into(), "secret".into()),
        ("VH_S3_SYNC_INTERVAL".into(), "1".into()),
        ("VH_BACKUP_ENABLED".into(), "true".into()),
        ("VH_BACKUP_INTERVAL".into(), "1".into()),
        ("VH_TAILSCALE_AUTHKEY".into(), "tskey".into()),
    ];
    let settings: Settings = resolve(&pairs, &[], layout.clone()).expect("config");
    let store = Arc::new(MemoryObjectStore::default());
    let reactor = Reactor::spawn(
        &settings,
        Arc::clone(&store) as Arc<dyn ObjectStore>,
        Arc::new(TestClock),
    )
    .expect("reactor");
    let ctx = Ctx::unbounded(Cancel::new());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let sync = store
            .get_bytes("team/manifest", 1 << 20, &ctx)
            .unwrap()
            .is_some();
        let backup = store
            .get_bytes("team/backup/manifest", 1 << 20, &ctx)
            .unwrap()
            .is_some();
        if sync && backup {
            break;
        }
        if Instant::now() >= deadline {
            panic!("reactor did not publish both manifests (sync={sync}, backup={backup})");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    reactor.stop();
    let _ = std::fs::remove_dir_all(&root);
}

struct BlockingStore {
    inner: MemoryObjectStore,
    entered: (Mutex<bool>, Condvar),
    release: (Mutex<bool>, Condvar),
}

impl BlockingStore {
    fn new() -> Self {
        Self {
            inner: MemoryObjectStore::default(),
            entered: (Mutex::new(false), Condvar::new()),
            release: (Mutex::new(false), Condvar::new()),
        }
    }

    fn wait_entered(&self, timeout: Duration) {
        let (lock, cv) = &self.entered;
        let mut entered = lock.lock().unwrap();
        let deadline = Instant::now() + timeout;
        while !*entered {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "store was never queried");
            let (guard, _) = cv.wait_timeout(entered, left).unwrap();
            entered = guard;
        }
    }

    fn release(&self) {
        let (lock, cv) = &self.release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }

    fn wait_for_release(&self, ctx: &Ctx) -> Result<(), StoreError> {
        let (lock, cv) = &self.release;
        let mut released = lock.lock().unwrap();
        while !*released {
            let (guard, _) = cv
                .wait_timeout(released, Duration::from_millis(50))
                .unwrap();
            released = guard;
            if ctx.check().is_err() {
                return Err(StoreError::Aborted);
            }
        }
        Ok(())
    }
}

impl ObjectStore for BlockingStore {
    fn put_bytes(&self, key: &str, bytes: &[u8], ctx: &Ctx) -> Result<(), StoreError> {
        self.inner.put_bytes(key, bytes, ctx)
    }

    fn put_file(
        &self,
        key: &str,
        path: &Path,
        size: u64,
        sha256: &ContentHash,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        self.inner.put_file(key, path, size, sha256, ctx)
    }

    fn get_bytes(
        &self,
        key: &str,
        max_bytes: usize,
        ctx: &Ctx,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let (lock, cv) = &self.entered;
        *lock.lock().unwrap() = true;
        cv.notify_all();
        self.wait_for_release(ctx)?;
        self.inner.get_bytes(key, max_bytes, ctx)
    }

    fn get_bytes_versioned(
        &self,
        key: &str,
        max_bytes: usize,
        ctx: &Ctx,
    ) -> Result<Option<vh_domain::ports::VersionedBytes>, StoreError> {
        let (lock, cv) = &self.entered;
        *lock.lock().unwrap() = true;
        cv.notify_all();
        self.wait_for_release(ctx)?;
        self.inner.get_bytes_versioned(key, max_bytes, ctx)
    }

    fn put_bytes_versioned(
        &self,
        key: &str,
        bytes: &[u8],
        expected: Option<&str>,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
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
fn reactor_stop_is_bounded_when_a_task_is_stuck() {
    let root = scratch("bounded-stop");
    let layout = Layout::new(root.join("data"), root.join("state"));
    let pairs = vec![
        ("VH_S3_ENDPOINT".into(), "https://s3.example.test".into()),
        ("VH_S3_BUCKET".into(), "bucket".into()),
        ("VH_S3_PREFIX".into(), "team".into()),
        ("VH_S3_ACCESS_KEY".into(), "AKIA".into()),
        ("VH_S3_SECRET_KEY".into(), "secret".into()),
        ("VH_TAILSCALE_AUTHKEY".into(), "tskey".into()),
    ];
    let settings: Settings = resolve(&pairs, &[], layout).expect("config");
    let store = Arc::new(BlockingStore::new());
    let reactor = Reactor::spawn(
        &settings,
        Arc::clone(&store) as Arc<dyn ObjectStore>,
        Arc::new(TestClock),
    )
    .expect("reactor");
    store.wait_entered(Duration::from_secs(2));
    let start = Instant::now();
    reactor.stop_bounded(Duration::from_millis(50));
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "reactor stop was not bounded: {:?}",
        start.elapsed()
    );
    store.release();
    std::thread::sleep(Duration::from_millis(100));
    let _ = std::fs::remove_dir_all(&root);
}
