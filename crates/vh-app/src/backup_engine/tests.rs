use super::*;
use vh_domain::config::resolve;
use vh_domain::ctx::{Cancel, Ctx};
use vh_domain::time::Timestamp;
use vh_platform::memory_store::MemoryObjectStore;

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix(1_700_000_000)
    }
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vh-backup-unit-{name}-{}-{}",
        std::process::id(),
        fs::unique_suffix()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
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
        ("VH_BACKUP_ENABLED".to_string(), "true".to_string()),
    ];
    resolve(&pairs, &[], layout.clone()).expect("config")
}

fn make_db(path: &std::path::Path) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL);
         INSERT INTO items(value) VALUES ('x');",
    )
    .unwrap();
}

#[test]
fn restore_intent_recovers_stale_lineage_on_next_tick() {
    let root = scratch("intent");
    let producer_layout = Layout::new(root.join("pdata"), root.join("pstate"));
    let consumer_layout = Layout::new(root.join("cdata"), root.join("cstate"));
    let producer_settings = settings_for(&producer_layout);
    let consumer_settings = settings_for(&consumer_layout);
    let store = MemoryObjectStore::default();
    let clock = FixedClock;
    let ctx = Ctx::unbounded(Cancel::new());
    make_db(&producer_layout.db_path());
    let producer = BackupEngine::new(&producer_settings, &store, &clock).unwrap();
    assert_eq!(
        producer.tick(&ctx),
        BackupOutcome::Persisted { generation: 1 }
    );
    let manifest = producer.read_manifest(&ctx).unwrap().unwrap();
    let entry = manifest.manifest.latest().unwrap();
    if let Some(parent) = consumer_layout.db_path().parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::copy(producer_layout.db_path(), consumer_layout.db_path()).unwrap();
    save_restore_intent(
        &consumer_layout,
        consumer_settings.s3().unwrap(),
        entry.generation,
        &entry.hash,
    )
    .unwrap();
    let consumer = BackupEngine::new(&consumer_settings, &store, &clock).unwrap();
    let outcome = consumer.tick(&ctx);
    assert!(
        matches!(
            outcome,
            BackupOutcome::Unchanged { generation: 1 } | BackupOutcome::Persisted { generation: 2 }
        ),
        "intent should recover lineage: {outcome:?}"
    );
    assert!(
        load_restore_intent(&consumer_layout, consumer_settings.s3().unwrap())
            .unwrap()
            .is_none(),
        "intent must be cleared after recovery"
    );
    let _ = std::fs::remove_dir_all(&root);
}
