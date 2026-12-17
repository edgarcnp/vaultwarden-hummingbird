use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use vh_app::sync_engine::{SyncEngine, SyncOutcome};
use vh_domain::config::{Settings, resolve};
use vh_domain::ctx::{Cancel, Ctx};
use vh_domain::paths::Layout;
use vh_domain::ports::ObjectStore;
use vh_domain::time::{Clock, Timestamp};
use vh_platform::memory_store::MemoryObjectStore;

static SEQ: AtomicUsize = AtomicUsize::new(0);

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix(1_700_000_000)
    }
}

fn ctx() -> Ctx {
    Ctx::unbounded(Cancel::new())
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vh-scan-{}-{}-{}",
        name,
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn settings(layout: &Layout) -> Settings {
    let pairs = vec![
        (
            "VH_S3_ENDPOINT".to_string(),
            "https://s3.example.test".to_string(),
        ),
        ("VH_S3_BUCKET".to_string(), "bucket".to_string()),
        ("VH_S3_PREFIX".to_string(), "team".to_string()),
        ("VH_S3_ACCESS_KEY".to_string(), "AKIA".to_string()),
        ("VH_S3_SECRET_KEY".to_string(), "secret".to_string()),
    ];
    resolve(&pairs, &[], layout.clone()).expect("config")
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
}

fn harness(root: &Path) -> (Layout, Settings, MemoryObjectStore, TestClock) {
    let layout = Layout::new(root.join("data"), root.join("state"));
    let settings = settings(&layout);
    (layout, settings, MemoryObjectStore::default(), TestClock)
}

#[test]
fn unsafe_tree_entry_names_are_rejected_without_echoing_them() {
    let outside = scratch("unsafe-outside");
    write(&outside.join("secret"), b"outside-secret");
    let root = scratch("unsafe-name");
    let (l, s, store, clock) = harness(&root);
    std::fs::create_dir_all(l.data_root().join("attachments")).unwrap();
    symlink(
        outside.join("secret"),
        l.data_root().join("attachments/bad\nname"),
    )
    .unwrap();
    let eng = SyncEngine::new(&s, &store, &clock).unwrap();
    match eng.push(&ctx()) {
        SyncOutcome::Failed(msg) => {
            assert!(
                !msg.contains('\n'),
                "error echoed a control character: {msg:?}"
            );
            assert!(
                !msg.contains("bad"),
                "error echoed an untrusted entry name: {msg:?}"
            );
        }
        other => panic!("expected failed push, got {other:?}"),
    }
    assert!(
        store.list("team/", &ctx()).unwrap().is_empty(),
        "refused scan must upload nothing"
    );
    let _ = std::fs::remove_dir_all(&outside);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn push_refuses_symlinked_file_or_directory_in_durable_set() {
    let outside = scratch("outside");
    write(&outside.join("secret"), b"outside-secret");

    // Symlinked user file inside an allowlisted bulk tree.
    let root1 = scratch("file-link");
    let (l1, s1, store1, clock1) = harness(&root1);
    std::fs::create_dir_all(l1.data_root().join("attachments")).unwrap();
    symlink(
        outside.join("secret"),
        l1.data_root().join("attachments/link"),
    )
    .unwrap();
    let eng1 = SyncEngine::new(&s1, &store1, &clock1).unwrap();
    assert!(matches!(eng1.push(&ctx()), SyncOutcome::Failed(_)));
    assert!(store1.list("team/", &ctx()).unwrap().is_empty());

    // Symlinked critical file.
    let root2 = scratch("config-link");
    let (l2, s2, store2, clock2) = harness(&root2);
    std::fs::create_dir_all(l2.data_root()).unwrap();
    symlink(outside.join("secret"), l2.data_root().join("config.json")).unwrap();
    let eng2 = SyncEngine::new(&s2, &store2, &clock2).unwrap();
    assert!(matches!(eng2.push(&ctx()), SyncOutcome::Failed(_)));
    assert!(store2.list("team/", &ctx()).unwrap().is_empty());

    // Symlinked tree root.
    let root3 = scratch("dir-link");
    let (l3, s3, store3, clock3) = harness(&root3);
    std::fs::create_dir_all(l3.node_dir()).unwrap();
    symlink(outside.join("secret"), l3.node_cert_dir()).unwrap();
    let eng3 = SyncEngine::new(&s3, &store3, &clock3).unwrap();
    assert!(matches!(eng3.push(&ctx()), SyncOutcome::Failed(_)));
    assert!(store3.list("team/", &ctx()).unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&outside);
    let _ = std::fs::remove_dir_all(&root1);
    let _ = std::fs::remove_dir_all(&root2);
    let _ = std::fs::remove_dir_all(&root3);
}

#[test]
fn reserved_staging_files_are_ignored_and_never_uploaded() {
    let root = scratch("staging-ignore");
    let (l, s, store, clock) = harness(&root);
    write(&l.data_root().join("attachments/real"), b"real-upload");
    write(
        &l.data_root().join("attachments/.vh-tmp-leftover"),
        b"staged-content",
    );
    let eng = SyncEngine::new(&s, &store, &clock).unwrap();
    match eng.push(&ctx()) {
        SyncOutcome::Pushed { uploaded, .. } => assert_eq!(uploaded, 1),
        other => panic!("expected pushed, got {other:?}"),
    }
    let manifest = store
        .get_bytes("team/manifest", 1 << 20, &ctx())
        .unwrap()
        .unwrap();
    let text = String::from_utf8(manifest).unwrap();
    assert!(text.contains("vault/attachments/real"), "{text}");
    assert!(!text.contains(".vh-tmp-"), "{text}");
    let _ = std::fs::remove_dir_all(&root);
}
