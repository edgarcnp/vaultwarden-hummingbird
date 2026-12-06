//! Push-path tests that need a fake bucket: a file changed between the
//! hash and the upload must never be committed, and a rebuilt manifest must
//! never omit bucket content the push cannot prove is already local.

use std::collections::BTreeSet;

use super::super::state::{BULK_SENTINEL, CRITICAL_SENTINEL, write_incomplete};
use super::super::synced::Roots;
use super::super::test_support::{
    empty_listing, fake_bucket, fake_bucket_capturing, req_path, sync_cfg,
};
use super::sync_state_at;

/// A file changed while its upload is in flight must not be committed: the
/// object no longer matches the hash the manifest would record.
#[test]
fn a_file_changed_during_upload_is_not_committed() {
    let root = std::env::temp_dir().join(format!("vw-sup-changerace-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    let local = root.join("attachments/u");
    std::fs::write(&local, b"AAAA").unwrap();
    let local_path = local.to_string_lossy().into_owned();
    let (endpoint, seen) = fake_bucket(move |line| {
        let path = req_path(line);
        if line.starts_with("PUT") && path.contains("/objects/attachments/u/") {
            // Same size, different bytes, after the body was read.
            std::fs::write(&local_path, b"BBBB").unwrap();
            (200, Vec::new())
        } else if line.starts_with("GET")
            && (path.ends_with("/manifest") || path.ends_with("/tombstones"))
        {
            (404, Vec::new())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, empty_listing())
        } else if line.starts_with("PUT") || line.starts_with("DELETE") {
            (200, Vec::new())
        } else {
            (404, Vec::new())
        }
    });
    assert!(
        !sync_state_at(&Roots::one(&root), &sync_cfg(&endpoint), || false),
        "a changed file must fail the push"
    );
    let seen = seen.lock().unwrap().clone();
    assert!(
        !seen
            .iter()
            .any(|l| l.starts_with("PUT") && req_path(l).ends_with("/manifest")),
        "no manifest may name the changed bytes: {seen:?}"
    );
    assert!(
        !seen.iter().any(|l| l.starts_with("DELETE")),
        "a content-addressed key must not be deleted blindly: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A rebuilt manifest must not omit a newer content-addressed bucket object:
/// a locally present but different file is not proof that the bucket is
/// covered. Publishing the manifest would let the next push upload the stale
/// local bytes and GC the bucket's newer copy.
#[test]
fn a_rebuilt_manifest_never_omits_a_newer_bucket_object() {
    let root = std::env::temp_dir().join(format!("vw-sup-rebuild-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    std::fs::write(root.join("rsa_key"), b"key").unwrap();
    std::fs::write(root.join("attachments/x"), b"local-old").unwrap();
    let bucket_sha = "a".repeat(64);
    let listing = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Name>vw</Name><Prefix></Prefix><KeyCount>1</KeyCount><MaxKeys>1000</MaxKeys>\
         <IsTruncated>false</IsTruncated>\
         <Contents><Key>objects/attachments/x/{bucket_sha}</Key>\
         <LastModified>2026-01-01T00:00:00.000Z</LastModified><Size>9</Size></Contents>\
         </ListBucketResult>"
    );
    let (endpoint, seen) = fake_bucket_capturing(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && path.ends_with("/manifest") {
            (500, Vec::new())
        } else if line.starts_with("GET") && path.ends_with("/tombstones") {
            (404, Vec::new())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, listing.clone().into_bytes())
        } else if line.starts_with("PUT") {
            (200, Vec::new())
        } else if line.starts_with("POST") && line.contains("delete=") {
            (
                200,
                b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                  <DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                  </DeleteResult>"
                    .to_vec(),
            )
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
        "the unproven rebuild must fail the push"
    );
    let seen = seen.lock().unwrap().clone();
    assert!(
        !seen
            .iter()
            .any(|(line, _)| line.starts_with("PUT") && req_path(line).ends_with("/manifest")),
        "no rebuilt manifest may omit the bucket's newer object: {seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|(line, _)| line.starts_with("POST") && line.contains("delete=")),
        "the newer object must not be garbage-collected: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A rebuild whose content check passes still must not publish while a
/// restore block is recorded: the blocked path would be omitted, orphaning
/// its bucket object for a later stale upload and GC. The local bytes match
/// the bucket object here, so only the publish guard can catch it.
#[test]
fn a_rebuilt_manifest_waits_for_blocked_restores() {
    let root = std::env::temp_dir().join(format!("vw-sup-rebuildblock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    std::fs::write(root.join("rsa_key"), b"key").unwrap();
    std::fs::write(root.join("attachments/x"), b"bucket-new").unwrap();
    let bucket_sha = crate::util::hash::sha256_bytes(b"bucket-new");
    let listing = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Name>vw</Name><Prefix></Prefix><KeyCount>1</KeyCount><MaxKeys>1000</MaxKeys>\
         <IsTruncated>false</IsTruncated>\
         <Contents><Key>objects/attachments/x/{bucket_sha}</Key>\
         <LastModified>2026-01-01T00:00:00.000Z</LastModified><Size>10</Size></Contents>\
         </ListBucketResult>"
    );
    let (endpoint, seen) = fake_bucket_capturing(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && (path.ends_with("/manifest") || path.ends_with("/tombstones"))
        {
            (404, Vec::new())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, listing.clone().into_bytes())
        } else if line.starts_with("PUT") {
            (200, Vec::new())
        } else if line.starts_with("POST") && line.contains("delete=") {
            (
                200,
                b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                  <DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                  </DeleteResult>"
                    .to_vec(),
            )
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
        "a rebuild with a blocked restore must fail the push"
    );
    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.iter().any(
            |(line, _)| line.starts_with("PUT") && req_path(line).contains("/objects/rsa_key/")
        ),
        "the push must reach the publish decision: {seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|(line, _)| line.starts_with("PUT") && req_path(line).ends_with("/manifest")),
        "no manifest may omit a blocked path: {seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|(line, _)| line.starts_with("POST") && line.contains("delete=")),
        "the blocked path's object must not be garbage-collected: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A critical-only sentinel blocks identity and config uploads, while bulk
/// user content that the bulk pass did not block may still upload. The
/// loaded manifest isolates the sentinel from the rebuilt-manifest guard.
#[test]
fn a_critical_sentinel_blocks_critical_uploads() {
    let root = std::env::temp_dir().join(format!("vw-sup-critpush-{}", std::process::id()));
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
    incomplete.insert(CRITICAL_SENTINEL.to_string());
    write_incomplete(&root, &cfg, &incomplete);

    assert!(
        !sync_state_at(&Roots::one(&root), &cfg, || false),
        "the blocked critical path still fails the push"
    );
    let seen = seen.lock().unwrap().clone();
    assert!(
        !seen.iter().any(
            |(line, _)| line.starts_with("PUT") && req_path(line).contains("/objects/rsa_key/")
        ),
        "the critical key stays blocked: {seen:?}"
    );
    assert!(
        seen.iter().any(|(line, _)| line.starts_with("PUT")
            && req_path(line).contains("/objects/attachments/a/")),
        "bulk content the bulk pass did not block still uploads: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A legacy path key carries no hash, so the rebuild can only size-check it.
/// A local regular file of a different size is not proof that the bucket
/// copy is covered; the push must refuse before uploading or publishing.
#[test]
fn a_rebuilt_manifest_checks_legacy_sizes() {
    let root = std::env::temp_dir().join(format!("vw-sup-legacysize-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    std::fs::write(root.join("rsa_key"), b"key").unwrap();
    std::fs::write(root.join("attachments/x"), b"legacy-diff").unwrap();
    let listing = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Name>vw</Name><Prefix></Prefix><KeyCount>1</KeyCount><MaxKeys>1000</MaxKeys>\
         <IsTruncated>false</IsTruncated>\
         <Contents><Key>attachments/x</Key>\
         <LastModified>2026-01-01T00:00:00.000Z</LastModified><Size>9</Size></Contents>\
         </ListBucketResult>";
    let (endpoint, seen) = fake_bucket_capturing(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && (path.ends_with("/manifest") || path.ends_with("/tombstones"))
        {
            (404, Vec::new())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, listing.as_bytes().to_vec())
        } else if line.starts_with("PUT") {
            (200, Vec::new())
        } else {
            (404, Vec::new())
        }
    });
    assert!(
        !sync_state_at(&Roots::one(&root), &sync_cfg(&endpoint), || false),
        "a legacy size mismatch must fail the push"
    );
    let seen = seen.lock().unwrap().clone();
    assert!(
        !seen.iter().any(|(line, _)| line.starts_with("PUT")),
        "the unproven rebuild must not upload or publish: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The same size is all a legacy key can prove. When it matches, the rebuild
/// proceeds and migrates the file to a content-addressed key.
#[test]
fn a_matching_legacy_size_allows_the_rebuild() {
    let root = std::env::temp_dir().join(format!("vw-sup-legacyok-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    std::fs::write(root.join("rsa_key"), b"key").unwrap();
    std::fs::write(root.join("attachments/x"), b"legacy-ok").unwrap();
    let listing = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Name>vw</Name><Prefix></Prefix><KeyCount>1</KeyCount><MaxKeys>1000</MaxKeys>\
         <IsTruncated>false</IsTruncated>\
         <Contents><Key>attachments/x</Key>\
         <LastModified>2026-01-01T00:00:00.000Z</LastModified><Size>9</Size></Contents>\
         </ListBucketResult>";
    let (endpoint, seen) = fake_bucket_capturing(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && (path.ends_with("/manifest") || path.ends_with("/tombstones"))
        {
            (404, Vec::new())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, listing.as_bytes().to_vec())
        } else if line.starts_with("PUT") {
            (200, Vec::new())
        } else {
            (404, Vec::new())
        }
    });
    let cfg = sync_cfg(&endpoint);
    assert!(
        sync_state_at(&Roots::one(&root), &cfg, || false),
        "a matching legacy size is enough to rebuild"
    );
    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.iter().any(|(line, _)| line.starts_with("PUT")
            && req_path(line).contains("/objects/attachments/x/")),
        "the legacy file migrates to a content-addressed key: {seen:?}"
    );
    assert!(
        seen.iter()
            .any(|(line, _)| line.starts_with("PUT") && req_path(line).ends_with("/manifest")),
        "the rebuild publishes its manifest: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A legacy key older than the newest content-addressed object is a fallback,
/// not the current copy. Its stale size must not stall a migrated bucket after
/// the manifest is lost.
#[test]
fn a_stale_legacy_key_does_not_block_a_newer_content_object() {
    let root = std::env::temp_dir().join(format!("vw-sup-stalelegacy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    std::fs::write(root.join("rsa_key"), b"key").unwrap();
    std::fs::write(root.join("attachments/x"), b"bucket-new2").unwrap();
    let bucket_sha = crate::util::hash::sha256_bytes(b"bucket-new2");
    let listing = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Name>vw</Name><Prefix></Prefix><KeyCount>2</KeyCount><MaxKeys>1000</MaxKeys>\
         <IsTruncated>false</IsTruncated>\
         <Contents><Key>attachments/x</Key>\
         <LastModified>2026-01-01T00:00:00.000Z</LastModified><Size>9</Size></Contents>\
         <Contents><Key>objects/attachments/x/{bucket_sha}</Key>\
         <LastModified>2026-02-01T00:00:00.000Z</LastModified><Size>11</Size></Contents>\
         </ListBucketResult>"
    );
    let (endpoint, seen) = fake_bucket_capturing(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && (path.ends_with("/manifest") || path.ends_with("/tombstones"))
        {
            (404, Vec::new())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, listing.clone().into_bytes())
        } else if line.starts_with("PUT") {
            (200, Vec::new())
        } else {
            (404, Vec::new())
        }
    });
    assert!(
        sync_state_at(&Roots::one(&root), &sync_cfg(&endpoint), || false),
        "the newer content object supersedes the stale legacy key"
    );
    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|(line, _)| line.starts_with("PUT") && req_path(line).ends_with("/manifest")),
        "the rebuild publishes its manifest: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A zero-byte console folder marker under `objects/` is not a file and must
/// not disable every rebuild.
#[test]
fn an_object_folder_marker_does_not_block_a_rebuild() {
    let root = std::env::temp_dir().join(format!("vw-sup-foldermark-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("rsa_key"), b"key").unwrap();
    let listing = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Name>vw</Name><Prefix></Prefix><KeyCount>1</KeyCount><MaxKeys>1000</MaxKeys>\
         <IsTruncated>false</IsTruncated>\
         <Contents><Key>objects/attachments/</Key>\
         <LastModified>2026-01-01T00:00:00.000Z</LastModified><Size>0</Size></Contents>\
         </ListBucketResult>";
    let (endpoint, seen) = fake_bucket_capturing(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && (path.ends_with("/manifest") || path.ends_with("/tombstones"))
        {
            (404, Vec::new())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, listing.as_bytes().to_vec())
        } else if line.starts_with("PUT") {
            (200, Vec::new())
        } else {
            (404, Vec::new())
        }
    });
    assert!(
        sync_state_at(&Roots::one(&root), &sync_cfg(&endpoint), || false),
        "a folder marker is not uncovered content"
    );
    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|(line, _)| line.starts_with("PUT") && req_path(line).ends_with("/manifest")),
        "the rebuild publishes its manifest: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A rebuilt manifest is published only when every local path pushed
/// cleanly: one failed upload would leave its bucket object unlisted.
#[test]
fn a_failed_upload_blocks_the_rebuilt_manifest() {
    let root = std::env::temp_dir().join(format!("vw-sup-rebuildfail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    std::fs::write(root.join("rsa_key"), b"key").unwrap();
    std::fs::write(root.join("attachments/a"), b"attachment").unwrap();
    let (endpoint, seen) = fake_bucket_capturing(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && (path.ends_with("/manifest") || path.ends_with("/tombstones"))
        {
            (404, Vec::new())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, empty_listing())
        } else if line.starts_with("PUT") && path.contains("/objects/attachments/a/") {
            (500, Vec::new())
        } else if line.starts_with("PUT") {
            (200, Vec::new())
        } else {
            (404, Vec::new())
        }
    });
    assert!(
        !sync_state_at(&Roots::one(&root), &sync_cfg(&endpoint), || false),
        "the failed upload fails the push"
    );
    let seen = seen.lock().unwrap().clone();
    assert!(
        !seen
            .iter()
            .any(|(line, _)| line.starts_with("PUT") && req_path(line).ends_with("/manifest")),
        "no rebuilt manifest may omit the failed path: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A newer legacy key is the current source; an older content-addressed
/// object must not block the rebuild even when the local bytes differ from
/// that object.
#[test]
fn a_newer_legacy_key_supersedes_an_older_content_object() {
    let root = std::env::temp_dir().join(format!("vw-sup-newerlegacy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    std::fs::write(root.join("rsa_key"), b"key").unwrap();
    std::fs::write(root.join("attachments/x"), b"legacy-new").unwrap();
    let old_sha = crate::util::hash::sha256_bytes(b"bucket-old");
    let listing = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Name>vw</Name><Prefix></Prefix><KeyCount>2</KeyCount><MaxKeys>1000</MaxKeys>\
         <IsTruncated>false</IsTruncated>\
         <Contents><Key>objects/attachments/x/{old_sha}</Key>\
         <LastModified>2026-01-01T00:00:00.000Z</LastModified><Size>10</Size></Contents>\
         <Contents><Key>attachments/x</Key>\
         <LastModified>2026-02-01T00:00:00.000Z</LastModified><Size>10</Size></Contents>\
         </ListBucketResult>"
    );
    let (endpoint, seen) = fake_bucket_capturing(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && (path.ends_with("/manifest") || path.ends_with("/tombstones"))
        {
            (404, Vec::new())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, listing.clone().into_bytes())
        } else if line.starts_with("PUT") {
            (200, Vec::new())
        } else if line.starts_with("POST") && line.contains("delete=") {
            (
                200,
                b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                  <DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                  </DeleteResult>"
                    .to_vec(),
            )
        } else {
            (404, Vec::new())
        }
    });
    assert!(
        sync_state_at(&Roots::one(&root), &sync_cfg(&endpoint), || false),
        "the newer legacy key is the current source"
    );
    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|(line, _)| line.starts_with("PUT") && req_path(line).ends_with("/manifest")),
        "the rebuild publishes its manifest: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A content-addressed path whose newest version cannot be ordered is still
/// bucket content the rebuild cannot prove. It must block the push even when
/// the local file matches one of the versions; omitting it would let GC
/// delete the other.
#[test]
fn an_ambiguous_content_group_blocks_the_rebuild() {
    let root = std::env::temp_dir().join(format!("vw-sup-ambiguous-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    std::fs::write(root.join("rsa_key"), b"key").unwrap();
    std::fs::write(root.join("attachments/x"), b"bucket-a").unwrap();
    let sha_a = crate::util::hash::sha256_bytes(b"bucket-a");
    let sha_b = crate::util::hash::sha256_bytes(b"bucket-b");
    let listing = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Name>vw</Name><Prefix></Prefix><KeyCount>2</KeyCount><MaxKeys>1000</MaxKeys>\
         <IsTruncated>false</IsTruncated>\
         <Contents><Key>objects/attachments/x/{sha_a}</Key>\
         <LastModified>2026-01-01T00:00:00.000Z</LastModified><Size>8</Size></Contents>\
         <Contents><Key>objects/attachments/x/{sha_b}</Key>\
         <LastModified>2026-01-01T00:00:00.000Z</LastModified><Size>8</Size></Contents>\
         </ListBucketResult>"
    );
    let (endpoint, seen) = fake_bucket_capturing(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && (path.ends_with("/manifest") || path.ends_with("/tombstones"))
        {
            (404, Vec::new())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, listing.clone().into_bytes())
        } else if line.starts_with("PUT") {
            (200, Vec::new())
        } else if line.starts_with("POST") && line.contains("delete=") {
            (
                200,
                b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                  <DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                  </DeleteResult>"
                    .to_vec(),
            )
        } else {
            (404, Vec::new())
        }
    });
    assert!(
        !sync_state_at(&Roots::one(&root), &sync_cfg(&endpoint), || false),
        "the ambiguous content group must fail the push"
    );
    let seen = seen.lock().unwrap().clone();
    assert!(
        !seen
            .iter()
            .any(|(line, _)| line.starts_with("PUT") && req_path(line).ends_with("/manifest")),
        "no manifest may omit the ambiguous group: {seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|(line, _)| line.starts_with("POST") && line.contains("delete=")),
        "neither ambiguous object may be garbage-collected: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}
