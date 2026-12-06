//! Deletion, tombstone, and repair lifecycle: the grace window, the
//! volume-loss guards, identity protection, and the pull-side tombstone
//! checks.

use crate::runtime::sync::push::sync_state_at;
use crate::runtime::sync::synced::Roots;
use crate::runtime::sync::test_support::{
    empty_listing, fake_bucket, fake_bucket_capturing, req_path, sync_cfg,
};
use crate::util::hash::sha256_file;

use super::super::{object_key, read_repair, restore_state_at};

/// A file absent for the grace window becomes a tombstone: the
/// manifest entry is removed and the tombstone object is published
/// before the manifest write.
#[test]
fn a_deleted_file_becomes_a_tombstone_after_the_grace() {
    let root = std::env::temp_dir().join(format!("vw-sup-tomb-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("rsa_key"), b"key").unwrap();
    let sha_key = sha256_file(root.join("rsa_key").to_str().unwrap()).unwrap();
    let gone = "a".repeat(64);
    let manifest = format!("v1\n{gone} 3 attachments/gone\n{sha_key} 3 rsa_key\n");
    let (endpoint, reqs) = fake_bucket_capturing(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && path.ends_with("/manifest") {
            (200, manifest.clone().into_bytes())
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
    std::fs::write(
        root.join(cfg.sidecar_name("sync-missing")),
        b"0 attachments/gone\n",
    )
    .unwrap();
    assert!(sync_state_at(&Roots::one(&root), &cfg, || false));
    let reqs = reqs.lock().unwrap().clone();
    let tombstone = reqs
        .iter()
        .find(|(line, _)| line.starts_with("PUT") && req_path(line).ends_with("/tombstones"))
        .expect("tombstone list written");
    assert!(
        String::from_utf8_lossy(&tombstone.1).contains("attachments/gone"),
        "the deleted path is recorded"
    );
    let manifest = reqs
        .iter()
        .find(|(line, _)| line.starts_with("PUT") && req_path(line).ends_with("/manifest"))
        .expect("manifest rewritten");
    assert!(
        !String::from_utf8_lossy(&manifest.1).contains("attachments/gone"),
        "the deleted path leaves the manifest"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A disappearance large enough to be a lost volume is never treated as
/// user intent.
#[test]
fn a_mass_disappearance_is_not_a_deletion() {
    let root = std::env::temp_dir().join(format!("vw-sup-mass-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let mut manifest = String::from("v1\n");
    let mut missing = String::new();
    for i in 0..5 {
        manifest.push_str(&format!("{} 3 attachments/gone{i}\n", "a".repeat(64)));
        missing.push_str(&format!("0 attachments/gone{i}\n"));
    }
    let (endpoint, seen) = fake_bucket(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && path.ends_with("/manifest") {
            (200, manifest.clone().into_bytes())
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
    std::fs::write(root.join(cfg.sidecar_name("sync-missing")), missing).unwrap();
    assert!(sync_state_at(&Roots::one(&root), &cfg, || false));
    let seen = seen.lock().unwrap().clone();
    assert!(
        !seen
            .iter()
            .any(|l| l.starts_with("PUT") && req_path(l).ends_with("/tombstones")),
        "a mass disappearance must not publish tombstones: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// Two of five files is still more than a quarter of the manifest; a lost
/// `/data` volume can look like this even when `/state` identity survives.
#[test]
fn the_fraction_guard_refuses_a_large_partial_deletion() {
    let root = std::env::temp_dir().join(format!("vw-sup-fraction-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    let mut manifest = String::from("v1\n");
    for i in 0..3 {
        let name = format!("attachments/keep{i}");
        let bytes = format!("keep{i}");
        std::fs::write(root.join(&name), bytes.as_bytes()).unwrap();
        manifest.push_str(&format!(
            "{} {} {name}\n",
            crate::util::hash::sha256_bytes(bytes.as_bytes()),
            bytes.len()
        ));
    }
    let mut missing = String::new();
    for i in 0..2 {
        manifest.push_str(&format!("{} 4 attachments/gone{i}\n", "a".repeat(64)));
        missing.push_str(&format!("0 attachments/gone{i}\n"));
    }
    let (endpoint, seen) = fake_bucket(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && path.ends_with("/manifest") {
            (200, manifest.clone().into_bytes())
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
    std::fs::write(root.join(cfg.sidecar_name("sync-missing")), missing).unwrap();
    assert!(sync_state_at(&Roots::one(&root), &cfg, || false));
    let seen = seen.lock().unwrap().clone();
    assert!(
        !seen
            .iter()
            .any(|l| l.starts_with("PUT") && req_path(l).ends_with("/tombstones")),
        "two of five must be refused as probable volume loss: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_sole_missing_file_is_not_a_deletion() {
    let root = std::env::temp_dir().join(format!("vw-sup-sole-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let (endpoint, seen) = fake_bucket(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && path.ends_with("/manifest") {
            (
                200,
                format!("v1\n{} 3 attachments/sole\n", "a".repeat(64)).into_bytes(),
            )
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
    std::fs::write(
        root.join(cfg.sidecar_name("sync-missing")),
        b"0 attachments/sole\n",
    )
    .unwrap();
    assert!(sync_state_at(&Roots::one(&root), &cfg, || false));
    let seen = seen.lock().unwrap().clone();
    assert!(
        !seen
            .iter()
            .any(|l| l.starts_with("PUT") && req_path(l).ends_with("/tombstones")),
        "a sole missing file must not be tombstoned: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The node identity and certificates are never tombstoned, even after
/// the grace: user intent cannot erase the machine's identity.
#[test]
fn identity_files_are_never_tombstoned() {
    let root = std::env::temp_dir().join(format!("vw-sup-identity-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let (endpoint, seen) = fake_bucket(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && path.ends_with("/manifest") {
            (
                200,
                format!("v1\n{} 3 tailscaled.state\n", "a".repeat(64)).into_bytes(),
            )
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
    std::fs::write(
        root.join(cfg.sidecar_name("sync-missing")),
        b"0 tailscaled.state\n",
    )
    .unwrap();
    assert!(sync_state_at(&Roots::one(&root), &cfg, || false));
    let seen = seen.lock().unwrap().clone();
    assert!(
        !seen
            .iter()
            .any(|l| l.starts_with("PUT") && req_path(l).ends_with("/tombstones")),
        "the identity can never be tombstoned: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A same-size object with the wrong bytes is a hash failure. It must be
/// recorded for a forced re-upload; the later presence/size reconciliation
/// cannot see the difference and must not clear the repair.
#[test]
fn a_hash_mismatch_marks_the_path_for_repair() {
    let root = std::env::temp_dir().join(format!("vw-sup-repairhash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let expected = crate::util::hash::sha256_bytes(b"AAAA");
    let manifest = format!("v1\n{expected} 4 attachments/u\n");
    let object_suffix = format!("objects/attachments/u/{expected}");
    let (endpoint, _seen) = fake_bucket(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && path.ends_with("/manifest") {
            (200, manifest.clone().into_bytes())
        } else if line.starts_with("GET") && path.ends_with("/tombstones") {
            (404, Vec::new())
        } else if line.starts_with("GET") && path.ends_with(&object_suffix) {
            (200, b"BBBB".to_vec())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, empty_listing())
        } else {
            (404, Vec::new())
        }
    });
    let cfg = sync_cfg(&endpoint);
    assert!(
        !restore_state_at(&Roots::one(&root), &cfg, || false),
        "a hash mismatch must fail the pull"
    );
    let repair = read_repair(&root, &cfg);
    assert!(
        repair.contains("attachments/u"),
        "the path must be queued for repair: {repair:?}"
    );
    assert!(!root.join("attachments/u").exists());
    let _ = std::fs::remove_dir_all(&root);
}

/// An unreadable tombstone list refuses the pull: pulling on a guess
/// could resurrect a deleted file from a legacy key.
#[test]
fn a_corrupt_tombstone_list_refuses_the_pull() {
    let root = std::env::temp_dir().join(format!("vw-sup-tbad-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let sha = "e".repeat(64);
    let (endpoint, seen) = fake_bucket(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && path.ends_with("/manifest") {
            (200, format!("v1\n{sha} 4 rsa_key\n").into_bytes())
        } else if line.starts_with("GET") && path.ends_with("/tombstones") {
            (200, b"not a tombstone list".to_vec())
        } else {
            (404, Vec::new())
        }
    });
    assert!(!restore_state_at(
        &Roots::one(&root),
        &sync_cfg(&endpoint),
        || false
    ));
    assert!(!root.join("rsa_key").exists());
    let seen = seen.lock().unwrap().clone();
    assert!(
        !seen.iter().any(|l| l.contains("/objects/")),
        "no object may be fetched on an untrusted tombstone list: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A tombstoned path is never pulled, even when its old object or
/// legacy key still exists.
#[test]
fn a_pull_skips_a_tombstoned_path() {
    let root = std::env::temp_dir().join(format!("vw-sup-tskip-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let sha = "b".repeat(64);
    let key = object_key("attachments/gone", &sha);
    let manifest = format!("v1\n{sha} 4 attachments/gone\n");
    let (endpoint, seen) = fake_bucket(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && path.ends_with("/manifest") {
            (200, manifest.clone().into_bytes())
        } else if line.starts_with("GET") && path.ends_with("/tombstones") {
            (200, b"v1\n0 attachments/gone\n".to_vec())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, empty_listing())
        } else if line.starts_with("GET") && path.contains(&key) {
            (200, b"data".to_vec())
        } else {
            (404, Vec::new())
        }
    });
    assert!(restore_state_at(
        &Roots::one(&root),
        &sync_cfg(&endpoint),
        || false
    ));
    assert!(!root.join("attachments/gone").exists());
    let seen = seen.lock().unwrap().clone();
    assert!(
        !seen.iter().any(|l| l.contains("/objects/")),
        "a tombstoned object must not be fetched: {seen:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A file that reappears locally clears its tombstone and is uploaded.
#[test]
fn a_restored_file_clears_its_tombstone() {
    let root = std::env::temp_dir().join(format!("vw-sup-trestore-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    std::fs::write(root.join("attachments/u"), b"key").unwrap();
    let (endpoint, reqs) = fake_bucket_capturing(move |line| {
        let path = req_path(line);
        if line.starts_with("GET") && path.ends_with("/manifest") {
            (200, b"v1\n".to_vec())
        } else if line.starts_with("GET") && path.ends_with("/tombstones") {
            (200, b"v1\n0 attachments/u\n".to_vec())
        } else if line.starts_with("GET") && line.contains("list-type=2") {
            (200, empty_listing())
        } else if line.starts_with("PUT") {
            (200, Vec::new())
        } else {
            (404, Vec::new())
        }
    });
    assert!(sync_state_at(
        &Roots::one(&root),
        &sync_cfg(&endpoint),
        || false
    ));
    let reqs = reqs.lock().unwrap().clone();
    let tombstone = reqs
        .iter()
        .find(|(line, _)| line.starts_with("PUT") && req_path(line).ends_with("/tombstones"))
        .expect("tombstone list rewritten");
    assert!(
        !String::from_utf8_lossy(&tombstone.1).contains("attachments/u"),
        "the restored path leaves the tombstone list"
    );
    assert!(
        reqs.iter().any(|(line, _)| line.starts_with("PUT")
            && req_path(line).contains("/objects/attachments/u/")),
        "the restored file is uploaded"
    );
    let _ = std::fs::remove_dir_all(&root);
}
