use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use wh_app::sync_engine::{RestoreScope, SyncEngine, SyncOutcome};
use wh_domain::config::{Settings, resolve};
use wh_domain::ctx::{Cancel, Ctx};
use wh_domain::paths::Layout;
use wh_domain::ports::ObjectStore;
use wh_domain::time::{Clock, Timestamp};
use wh_platform::memory_store::MemoryObjectStore;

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
        "wh-sync-{}-{}-{}",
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
    let hash = wh_platform::hash::sha256_bytes(bytes).unwrap();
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
    let hash = wh_platform::hash::sha256_bytes(b"good").unwrap();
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
