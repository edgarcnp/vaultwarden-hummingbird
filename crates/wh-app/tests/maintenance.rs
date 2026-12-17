use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use wh_app::maintenance::Reactor;
use wh_domain::config::{Settings, resolve};
use wh_domain::ctx::{Cancel, Ctx};
use wh_domain::paths::Layout;
use wh_domain::ports::ObjectStore;
use wh_domain::time::{Clock, Timestamp};
use wh_platform::memory_store::MemoryObjectStore;

static SEQ: AtomicUsize = AtomicUsize::new(0);

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix(1_700_000_000)
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "wh-reactor-{}-{}-{}",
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
        ("WH_S3_ENDPOINT".into(), "https://s3.example.test".into()),
        ("WH_S3_BUCKET".into(), "bucket".into()),
        ("WH_S3_PREFIX".into(), "team".into()),
        ("WH_S3_ACCESS_KEY".into(), "AKIA".into()),
        ("WH_S3_SECRET_KEY".into(), "secret".into()),
        ("WH_S3_SYNC_INTERVAL".into(), "1".into()),
        ("WH_BACKUP_ENABLED".into(), "true".into()),
        ("WH_BACKUP_INTERVAL".into(), "1".into()),
        ("WH_TAILSCALE_AUTHKEY".into(), "tskey".into()),
    ];
    let settings: Settings = resolve(&pairs, &[], layout.clone()).expect("config");
    let store = Arc::new(MemoryObjectStore::default());
    let reactor = Reactor::spawn(
        &settings,
        Arc::clone(&store) as Arc<dyn ObjectStore>,
        Arc::new(TestClock),
    );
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
