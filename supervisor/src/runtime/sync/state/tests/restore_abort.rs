//! The sentinel an aborted restore records after the metadata load.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::super::{BULK_SENTINEL, read_incomplete, restore_bulk_at, write_incomplete};
use crate::runtime::sync::push::sync_state_at;
use crate::runtime::sync::synced::Roots;
use crate::runtime::sync::test_support::{
    empty_listing, fake_bucket, fake_bucket_capturing, req_path, sync_cfg,
};

/// A pass that stops after loading the metadata leaves the sentinel set:
/// the targets it never processed are unknown, so the next push must not
/// tombstone them. This is the mid-loop abort, distinct from the
/// bucket-unreachable path that records the same sentinel.
#[test]
fn an_aborted_restore_records_a_scope_sentinel() {
    let root = std::env::temp_dir().join(format!("vw-sup-abort-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let old = "a".repeat(64);
    let manifest = format!("v1\n{old} 5 attachments/a.txt\n");
    let stop = Arc::new(AtomicBool::new(false));
    let set = Arc::clone(&stop);
    let (endpoint, _seen) = fake_bucket(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && path.ends_with("/manifest") {
            (200, manifest.clone().into_bytes())
        } else if line.starts_with("GET") && path.ends_with("/tombstones") {
            // The next abort check is the one in the target loop.
            set.store(true, Ordering::SeqCst);
            (404, Vec::new())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, empty_listing())
        } else {
            (404, Vec::new())
        }
    });
    let cfg = sync_cfg(&endpoint);
    let flag = Arc::clone(&stop);
    assert!(
        !restore_bulk_at(&Roots::one(&root), &cfg, || flag.load(Ordering::SeqCst)),
        "the aborted pass reports failure"
    );
    assert!(
        read_incomplete(&root, &cfg).contains(BULK_SENTINEL),
        "the sentinel blocks pushes after the abort"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A bulk-only sentinel blocks user content, not the boot-critical files: a
/// failed attachment pass is not evidence that the identity or config failed
/// to restore. The critical upload must still reach the bucket.
#[test]
fn a_bulk_sentinel_does_not_block_critical_uploads() {
    let root = std::env::temp_dir().join(format!("vw-sup-bulkpush-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    std::fs::write(root.join("rsa_key"), b"newkey").unwrap();
    std::fs::write(root.join("attachments/a"), b"attachment").unwrap();
    let (endpoint, seen) = fake_bucket_capturing(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && path.ends_with("/manifest") {
            (200, b"v1\n".to_vec())
        } else if line.starts_with("GET") && path.ends_with("/tombstones") {
            (404, Vec::new())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, empty_listing())
        } else if line.starts_with("PUT") {
            (200, Vec::new())
        } else {
            (404, Vec::new())
        }
    });
    let cfg = sync_cfg(&endpoint);
    let mut incomplete = BTreeSet::new();
    incomplete.insert(BULK_SENTINEL.to_string());
    write_incomplete(&root, &cfg, &incomplete);

    assert!(
        !sync_state_at(&Roots::one(&root), &cfg, || false),
        "the blocked bulk path still fails the push"
    );
    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.iter().any(
            |(line, _)| line.starts_with("PUT") && req_path(line).contains("/objects/rsa_key/")
        ),
        "the critical key must upload despite the bulk sentinel: {seen:?}"
    );
    assert!(
        !seen.iter().any(|(line, _)| line.starts_with("PUT")
            && req_path(line).contains("/objects/attachments/a/")),
        "the bulk path stays blocked: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}
