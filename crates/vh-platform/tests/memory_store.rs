use std::sync::atomic::{AtomicUsize, Ordering};
use vh_domain::content::ContentHash;
use vh_domain::ctx::{Cancel, Ctx};
use vh_domain::ports::{Expect, ObjectStore, StoreError};
use vh_platform::memory_store::MemoryObjectStore;

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn ctx() -> Ctx {
    Ctx::unbounded(Cancel::new())
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vh-store-{}-{}-{}",
        name,
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn hash(bytes: &[u8]) -> ContentHash {
    vh_platform::hash::sha256_bytes(bytes).unwrap()
}

#[test]
fn put_head_get_list_delete_round_trip() {
    let store = MemoryObjectStore::default();
    let ctx = ctx();
    store.put_bytes("a/1", b"one", &ctx).unwrap();
    store.put_bytes("a/2", b"two-two", &ctx).unwrap();
    store.put_bytes("b/1", b"three", &ctx).unwrap();
    assert_eq!(
        store.get_bytes("a/1", 10, &ctx).unwrap(),
        Some(b"one".to_vec())
    );
    assert_eq!(store.get_bytes("missing", 10, &ctx).unwrap(), None);
    assert_eq!(store.head("a/2", &ctx).unwrap().unwrap().size, 7);
    assert!(store.head("missing", &ctx).unwrap().is_none());
    let listed: Vec<String> = store
        .list("a/", &ctx)
        .unwrap()
        .into_iter()
        .map(|o| o.key)
        .collect();
    assert_eq!(listed, vec!["a/1".to_string(), "a/2".to_string()]);
    assert!(store.get_bytes("a/2", 3, &ctx).is_err(), "max cap enforced");
    store.delete("a/1", &ctx).unwrap();
    store.delete("a/1", &ctx).unwrap();
    assert!(store.get_bytes("a/1", 10, &ctx).unwrap().is_none());
    store
        .delete_many(&["a/2".to_string(), "b/1".to_string()], &ctx)
        .unwrap();
    assert!(store.list("", &ctx).unwrap().is_empty());
}

#[test]
fn put_file_verifies_declared_size_and_hash() {
    let dir = scratch("putfile");
    let path = dir.join("data");
    std::fs::write(&path, b"payload").unwrap();
    let good = hash(b"payload");
    let store = MemoryObjectStore::default();
    let ctx = ctx();
    store.put_file("k", &path, 7, &good, &ctx).unwrap();
    assert_eq!(
        store.get_bytes("k", 100, &ctx).unwrap(),
        Some(b"payload".to_vec())
    );
    assert!(matches!(
        store.put_file("bad", &path, 8, &good, &ctx),
        Err(StoreError::Local(_))
    ));
    let wrong = hash(b"other");
    assert!(matches!(
        store.put_file("bad2", &path, 7, &wrong, &ctx),
        Err(StoreError::Local(_))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn get_to_file_checks_size_hash_and_cap_and_sets_private_mode() {
    let dir = scratch("getfile");
    let dst = dir.join("out");
    let store = MemoryObjectStore::default();
    let ctx = ctx();
    store.put_bytes("k", b"payload", &ctx).unwrap();
    let good = hash(b"payload");
    let expect = Expect {
        size: Some(7),
        sha256: Some(good.clone()),
        max_bytes: 100,
    };
    store.get_to_file("k", &dst, &expect, &ctx).unwrap();
    assert_eq!(std::fs::read(&dst).unwrap(), b"payload");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let wrong_hash = Expect {
        size: Some(7),
        sha256: Some(hash(b"other")),
        max_bytes: 100,
    };
    assert!(matches!(
        store.get_to_file("k", &dst, &wrong_hash, &ctx),
        Err(StoreError::Invalid(_))
    ));
    let wrong_size = Expect {
        size: Some(8),
        sha256: None,
        max_bytes: 100,
    };
    assert!(matches!(
        store.get_to_file("k", &dst, &wrong_size, &ctx),
        Err(StoreError::Invalid(_))
    ));
    let cap = Expect {
        size: None,
        sha256: None,
        max_bytes: 3,
    };
    assert!(matches!(
        store.get_to_file("k", &dst, &cap, &ctx),
        Err(StoreError::Invalid(_))
    ));
    let missing = Expect {
        size: None,
        sha256: None,
        max_bytes: 10,
    };
    assert_eq!(
        store
            .get_to_file("missing", &dst, &missing, &ctx)
            .unwrap_err(),
        StoreError::Missing
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cancelled_context_refuses_every_operation() {
    let cancel = Cancel::new();
    cancel.cancel();
    let ctx = Ctx::unbounded(cancel);
    let store = MemoryObjectStore::default();
    let expect = Expect {
        size: None,
        sha256: None,
        max_bytes: 10,
    };
    assert_eq!(
        store.put_bytes("k", b"x", &ctx).unwrap_err(),
        StoreError::Aborted
    );
    assert_eq!(
        store.get_bytes("k", 10, &ctx).unwrap_err(),
        StoreError::Aborted
    );
    assert_eq!(store.head("k", &ctx).unwrap_err(), StoreError::Aborted);
    assert_eq!(store.list("", &ctx).unwrap_err(), StoreError::Aborted);
    assert_eq!(store.delete("k", &ctx).unwrap_err(), StoreError::Aborted);
    assert_eq!(
        store
            .get_to_file("k", std::path::Path::new("/tmp/unused"), &expect, &ctx)
            .unwrap_err(),
        StoreError::Aborted
    );
}

#[test]
fn conditional_put_requires_matching_version_and_absence() {
    let store = MemoryObjectStore::default();
    let ctx = ctx();
    store
        .put_bytes_versioned("meta/manifest", b"one", None, &ctx)
        .unwrap();
    assert_eq!(
        store
            .put_bytes_versioned("meta/manifest", b"two", None, &ctx)
            .unwrap_err(),
        StoreError::Conflict
    );
    let first = store
        .get_bytes_versioned("meta/manifest", 100, &ctx)
        .unwrap()
        .expect("object");
    assert_eq!(first.bytes, b"one");
    assert!(!first.version.is_empty());

    assert_eq!(
        store
            .put_bytes_versioned("meta/manifest", b"bad", Some("stale"), &ctx)
            .unwrap_err(),
        StoreError::Conflict
    );
    store
        .put_bytes_versioned("meta/manifest", b"two", Some(&first.version), &ctx)
        .unwrap();
    let second = store
        .get_bytes_versioned("meta/manifest", 100, &ctx)
        .unwrap()
        .expect("object");
    assert_eq!(second.bytes, b"two");
    assert_ne!(first.version, second.version);
    assert_eq!(
        store
            .put_bytes_versioned("meta/manifest", b"stale", Some(&first.version), &ctx)
            .unwrap_err(),
        StoreError::Conflict
    );
    assert_eq!(
        store
            .put_bytes_versioned("meta/missing", b"x", Some(&second.version), &ctx)
            .unwrap_err(),
        StoreError::Conflict
    );
    assert_eq!(
        store
            .get_bytes_versioned("meta/missing", 100, &ctx)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .put_bytes_versioned("meta/missing", b"x", Some("nope"), &ctx)
            .unwrap_err(),
        StoreError::Conflict
    );
    assert_eq!(
        store
            .get_bytes_versioned("meta/missing", 100, &ctx)
            .unwrap(),
        None
    );
}
