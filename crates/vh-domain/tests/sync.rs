use std::collections::{BTreeMap, BTreeSet};
use vh_domain::content::ContentHash;
use vh_domain::paths::RelativePath;
use vh_domain::sidecar::PathSet;
use vh_domain::sync::{
    LocalFile, PushInput, PushRefusal, SyncEntry, SyncManifest, Tombstone, Tombstones, plan_push,
};
use vh_domain::time::Timestamp;

fn rel(s: &str) -> RelativePath {
    RelativePath::parse(s).expect("path")
}

fn h(c: char) -> ContentHash {
    ContentHash::parse(&c.to_string().repeat(64)).expect("hash")
}

fn lf(c: char, size: u64) -> LocalFile {
    LocalFile { hash: h(c), size }
}

fn m(entries: &[(&str, ContentHash, u64)]) -> SyncManifest {
    let mut out = SyncManifest::default();
    for (p, hash, size) in entries {
        out.insert(
            rel(p),
            SyncEntry {
                hash: hash.clone(),
                size: *size,
            },
        );
    }
    out
}

fn empty_input() -> PushInput {
    PushInput {
        local: BTreeMap::new(),
        remote_manifest: None,
        remote_tombstones: Tombstones::default(),
        remote_objects: BTreeSet::new(),
        missing: BTreeMap::new(),
        incomplete: BTreeSet::new(),
        repair: BTreeSet::new(),
        now: Timestamp::from_unix(1_700_000_000),
    }
}

#[test]
fn content_hash_accepts_only_lowercase_sha256_hex() {
    assert!(ContentHash::parse(&"a".repeat(64)).is_ok());
    for bad in [
        "".to_string(),
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
        format!("{} ", "a".repeat(63)),
    ] {
        assert!(ContentHash::parse(&bad).is_err(), "accepted {bad:?}");
    }
}

#[test]
fn manifest_round_trips_in_sorted_order_and_rejects_malformed() {
    let manifest = m(&[
        ("vault/attachments/b", h('b'), 2),
        ("node/state", h('a'), 1),
    ]);
    let encoded = manifest.encode();
    assert_eq!(
        encoded,
        format!(
            "vh-sync-v1\n{} 1 node/state\n{} 2 vault/attachments/b\n",
            h('a'),
            h('b')
        )
    );
    assert_eq!(SyncManifest::decode(&encoded, 4096).unwrap(), manifest);
    for bad in [
        "".to_string(),
        "wrong\n".to_string(),
        format!(
            "vh-sync-v1\n{} 1 node/state\n",
            h('a').to_string().replace('a', "A")
        ),
        format!("vh-sync-v1\n{} nope node/state\n", h('a')),
        format!("vh-sync-v1\n{} 1 vault/db.sqlite3\n", h('a')),
        format!(
            "vh-sync-v1\n{} 1 node/state\n{} 1 node/state\n",
            h('a'),
            h('b')
        ),
        format!("vh-sync-v1\n{} 1 node/state extra\n", h('a')),
        format!("vh-sync-v1\n\n{} 1 node/state\n", h('a')),
        format!("vh-sync-v1\n{} 1 node/state", h('a')),
        format!("vh-sync-v1\r\n{} 1 node/state\r\n", h('a')),
    ] {
        assert!(
            SyncManifest::decode(&bad, 4096).is_err(),
            "accepted {bad:?}"
        );
    }
    assert!(
        SyncManifest::decode(&encoded, 4).is_err(),
        "must enforce byte cap"
    );
}

#[test]
fn tombstones_round_trip_and_require_deletable_allowlisted_paths() {
    let mut t = Tombstones::default();
    t.insert(
        rel("vault/attachments/a"),
        Tombstone {
            hash: h('a'),
            size: 5,
            deleted_at: Timestamp::from_unix(100),
        },
    );
    let encoded = t.encode();
    assert_eq!(
        encoded,
        format!("vh-tomb-v1\n100 {} 5 vault/attachments/a\n", h('a'))
    );
    assert_eq!(Tombstones::decode(&encoded, 4096).unwrap(), t);
    for bad in [
        "vh-tomb-v2\n".to_string(),
        format!("vh-tomb-v1\n100 {} 5 node/state\n", h('a')),
        format!("vh-tomb-v1\n100 {} 5 vault/config.json\n", h('a')),
        format!("vh-tomb-v1\n100 {} 5 vault/attachments\n", h('a')),
        format!("vh-tomb-v1\n100 {} 5 vault/sends\n", h('a')),
        format!("vh-tomb-v1\n100 {} 5 vault/attachments/a", h('a')),
        format!("vh-tomb-v1\r\n100 {} 5 vault/attachments/a\r\n", h('a')),
        format!("vh-tomb-v1\nnope {} 5 vault/attachments/a\n", h('a')),
        format!(
            "vh-tomb-v1\n100 {} 5 vault/attachments/a\n100 {} 5 vault/attachments/a\n",
            h('a'),
            h('b')
        ),
    ] {
        assert!(Tombstones::decode(&bad, 4096).is_err(), "accepted {bad:?}");
    }
    assert_eq!(
        Tombstones::decode(&encoded, 4096)
            .unwrap()
            .get(&rel("vault/config.json")),
        None
    );
}

#[test]
fn path_set_codec_round_trips_and_is_strict() {
    let mut set = PathSet::new();
    set.insert(rel("vault/attachments/a"));
    set.insert(rel("vault/config.json"));
    let encoded = set.encode("vh-incomplete-v1");
    assert_eq!(
        encoded,
        "vh-incomplete-v1\nvault/attachments/a\nvault/config.json\n"
    );
    assert_eq!(
        PathSet::decode(&encoded, "vh-incomplete-v1", 1024).unwrap(),
        set
    );
    for bad in [
        "wrong\nvault/config.json\n".to_string(),
        "vh-incomplete-v1\n\nvault/config.json\n".to_string(),
        "vh-incomplete-v1\n../escape\n".to_string(),
        "vh-incomplete-v1\nvault/config.json\nvault/config.json\n".to_string(),
        "vh-incomplete-v1\nvault/secret.txt\n".to_string(),
        "vh-incomplete-v1\nvault/config.json".to_string(),
        "vh-incomplete-v1\r\nvault/config.json\r\n".to_string(),
    ] {
        assert!(
            PathSet::decode(&bad, "vh-incomplete-v1", 1024).is_err(),
            "accepted {bad:?}"
        );
    }
    assert!(
        PathSet::decode(&encoded, "vh-incomplete-v1", 5).is_err(),
        "must enforce byte cap"
    );
}

#[test]
fn push_uploads_new_files_and_skips_unchanged_ones() {
    let mut input = empty_input();
    input.local.insert(rel("vault/config.json"), lf('a', 10));
    let plan = plan_push(&input).unwrap();
    assert_eq!(plan.uploads.len(), 1);
    assert_eq!(plan.uploads[0].path, rel("vault/config.json"));
    assert_eq!(plan.manifest, m(&[("vault/config.json", h('a'), 10)]));
    assert!(plan.manifest_changed);
    assert!(plan.gc_objects.is_empty());

    let mut next = empty_input();
    next.local = input.local.clone();
    next.remote_manifest = Some(plan.manifest.clone());
    next.remote_objects.insert(h('a'));
    let plan2 = plan_push(&next).unwrap();
    assert!(plan2.uploads.is_empty());
    assert!(!plan2.manifest_changed);
    assert_eq!(plan2.manifest, plan.manifest);
}

#[test]
fn changed_content_uploads_and_old_object_becomes_garbage() {
    let mut input = empty_input();
    input.local.insert(rel("vault/config.json"), lf('a', 10));
    let first = plan_push(&input).unwrap();
    let mut next = input.clone();
    next.remote_manifest = Some(first.manifest.clone());
    next.remote_objects.insert(h('a'));
    next.local.insert(rel("vault/config.json"), lf('b', 11));
    let plan = plan_push(&next).unwrap();
    assert_eq!(plan.uploads.len(), 1);
    assert_eq!(plan.uploads[0].object, h('b'));
    assert!(plan.manifest_changed);
    assert!(plan.gc_objects.contains(&h('a')));
    assert!(!plan.gc_objects.contains(&h('b')));
}

#[test]
fn repair_forces_upload_even_when_hash_is_already_present() {
    let mut input = empty_input();
    input.local.insert(rel("vault/config.json"), lf('a', 10));
    input.remote_manifest = Some(m(&[("vault/config.json", h('a'), 10)]));
    input.remote_objects.insert(h('a'));
    input.repair.insert(rel("vault/config.json"));
    let plan = plan_push(&input).unwrap();
    assert_eq!(plan.uploads.len(), 1);
    assert!(!plan.manifest_changed);
}

#[test]
fn missing_deletable_path_waits_for_grace_then_tombstones_and_gcs() {
    let now = Timestamp::from_unix(1_700_000_000);
    let mut input = empty_input();
    input.now = now;
    input.remote_manifest = Some(m(&[
        ("vault/attachments/a", h('a'), 10),
        ("vault/attachments/b", h('b'), 5),
    ]));
    input.remote_objects.insert(h('a'));
    input.remote_objects.insert(h('b'));
    input.local.insert(rel("vault/attachments/b"), lf('b', 5));

    let plan = plan_push(&input).unwrap();
    assert!(plan.manifest.get(&rel("vault/attachments/a")).is_some());
    assert!(plan.tombstones.is_empty());
    assert_eq!(plan.missing.get(&rel("vault/attachments/a")), Some(&now));
    assert!(!plan.manifest_changed);

    input.missing = plan.missing.clone();
    input.now = Timestamp::from_unix(now.as_unix() + 86_399);
    let plan = plan_push(&input).unwrap();
    assert!(plan.tombstones.is_empty());
    assert!(!plan.manifest_changed);

    input.missing = plan.missing.clone();
    input.now = Timestamp::from_unix(now.as_unix() + 86_400);
    let plan = plan_push(&input).unwrap();
    let ts = plan
        .tombstones
        .get(&rel("vault/attachments/a"))
        .expect("tombstone");
    assert_eq!(ts.deleted_at, input.now);
    assert!(plan.manifest.get(&rel("vault/attachments/a")).is_none());
    assert!(plan.manifest_changed);
    assert!(plan.missing.is_empty());
    assert!(
        !plan.gc_objects.contains(&h('a')),
        "object has its own grace after deletion"
    );

    // 24h after the tombstone, the object is garbage-collected.
    input.remote_manifest = Some(plan.manifest.clone());
    input.remote_tombstones = plan.tombstones.clone();
    input.missing = plan.missing.clone();
    input.now = Timestamp::from_unix(now.as_unix() + 86_400 + 86_400);
    let later = plan_push(&input).unwrap();
    assert!(later.gc_objects.contains(&h('a')));
    assert!(later.tombstones.get(&rel("vault/attachments/a")).is_some());
}

#[test]
fn tombstones_are_pruned_after_retention() {
    let now = Timestamp::from_unix(2_000_000_000);
    let mut input = empty_input();
    input.now = now;
    let old = Timestamp::from_unix(now.as_unix() - 30 * 86_400);
    let mut t = Tombstones::default();
    t.insert(
        rel("vault/attachments/old"),
        Tombstone {
            hash: h('a'),
            size: 1,
            deleted_at: old,
        },
    );
    input.remote_tombstones = t;
    input.remote_objects.insert(h('a'));
    let plan = plan_push(&input).unwrap();
    assert!(plan.tombstones.is_empty());
    assert!(plan.gc_objects.contains(&h('a')));
}

#[test]
fn reappearing_path_clears_tombstone_and_uploads() {
    let mut t = Tombstones::default();
    t.insert(
        rel("vault/attachments/a"),
        Tombstone {
            hash: h('a'),
            size: 10,
            deleted_at: Timestamp::from_unix(100),
        },
    );
    let mut input = empty_input();
    input.remote_tombstones = t;
    input.remote_objects.insert(h('a'));
    input.local.insert(rel("vault/attachments/a"), lf('b', 11));
    let plan = plan_push(&input).unwrap();
    assert!(plan.tombstones.is_empty());
    assert_eq!(plan.uploads.len(), 1);
    assert_eq!(plan.uploads[0].object, h('b'));
    assert!(plan.gc_objects.contains(&h('a')));
}

#[test]
fn missing_non_deletable_path_refuses_push() {
    let mut input = empty_input();
    input.remote_manifest = Some(m(&[("node/state", h('a'), 10)]));
    let refusal = plan_push(&input).unwrap_err();
    assert_eq!(refusal, PushRefusal::CriticalMissing(rel("node/state")));
}

#[test]
fn incomplete_paths_are_neither_uploaded_nor_tombstoned() {
    let mut input = empty_input();
    input.remote_manifest = Some(m(&[("vault/attachments/a", h('a'), 10)]));
    input.local.insert(rel("vault/attachments/a"), lf('b', 11));
    input.incomplete.insert(rel("vault/attachments/a"));
    let plan = plan_push(&input).unwrap();
    assert!(plan.uploads.is_empty());
    assert_eq!(plan.manifest, m(&[("vault/attachments/a", h('a'), 10)]));
    assert!(plan.tombstones.is_empty());
    assert!(!plan.manifest_changed);
}

#[test]
fn mass_deletion_guards_refuse_suspicious_disappearance() {
    let now = Timestamp::from_unix(1_700_000_000 + 86_400);
    // All manifest entries gone.
    let mut all = empty_input();
    all.now = now;
    all.missing = [(
        "vault/attachments/only",
        Timestamp::from_unix(now.as_unix() - 86_400),
    )]
    .into_iter()
    .map(|(p, t)| (rel(p), t))
    .collect();
    all.remote_manifest = Some(m(&[("vault/attachments/only", h('a'), 1)]));
    assert!(matches!(
        plan_push(&all).unwrap_err(),
        PushRefusal::MassDeletion { .. }
    ));

    // More than 32 deletions in one pass.
    let mut many: SyncManifest = SyncManifest::default();
    let mut many_missing = BTreeMap::new();
    for i in 0..33 {
        let path = format!("vault/attachments/{i}");
        many.insert(
            rel(&path),
            SyncEntry {
                hash: h('a'),
                size: 1,
            },
        );
        many_missing.insert(rel(&path), Timestamp::from_unix(now.as_unix() - 86_400));
    }
    let mut over32 = empty_input();
    over32.now = now;
    over32.remote_manifest = Some(many);
    over32.missing = many_missing;
    assert!(matches!(
        plan_push(&over32).unwrap_err(),
        PushRefusal::MassDeletion { .. }
    ));

    // More than a quarter of a larger manifest.
    let mut quarter: SyncManifest = SyncManifest::default();
    let mut qmissing = BTreeMap::new();
    for i in 0..8 {
        let path = format!("vault/attachments/{i}");
        quarter.insert(
            rel(&path),
            SyncEntry {
                hash: h('a'),
                size: 1,
            },
        );
        if i < 3 {
            qmissing.insert(rel(&path), Timestamp::from_unix(now.as_unix() - 86_400));
        }
    }
    let mut q = empty_input();
    q.now = now;
    q.remote_manifest = Some(quarter);
    q.missing = qmissing;
    assert!(matches!(
        plan_push(&q).unwrap_err(),
        PushRefusal::MassDeletion { .. }
    ));

    // Two of eight (25%) is not more than a quarter.
    let mut two = q.clone();
    two.missing.retain(|_, _| true);
    let kept: BTreeMap<_, _> = two
        .missing
        .iter()
        .filter(|(p, _)| p.as_str().ends_with("/0") || p.as_str().ends_with("/1"))
        .map(|(p, t)| (p.clone(), *t))
        .collect();
    two.missing = kept;
    assert!(plan_push(&two).is_ok());
}

#[test]
fn empty_state_does_not_create_a_manifest() {
    let plan = plan_push(&empty_input()).unwrap();
    assert!(plan.uploads.is_empty());
    assert!(!plan.manifest_changed);
    assert!(plan.manifest.is_empty());
}

#[test]
fn plan_push_refuses_inputs_with_unsafe_or_non_allowlisted_paths() {
    let mut input = empty_input();
    input.local.insert(rel("vault/secret.txt"), lf('a', 1));
    assert_eq!(
        plan_push(&input).unwrap_err(),
        PushRefusal::InvalidPath(rel("vault/secret.txt"))
    );

    let mut input = empty_input();
    input.remote_manifest = Some(m(&[("vault/db.sqlite3", h('a'), 1)]));
    assert_eq!(
        plan_push(&input).unwrap_err(),
        PushRefusal::InvalidPath(rel("vault/db.sqlite3"))
    );

    let mut input = empty_input();
    let mut tombstones = Tombstones::default();
    tombstones.insert(
        rel("node/state"),
        Tombstone {
            hash: h('a'),
            size: 1,
            deleted_at: Timestamp::from_unix(100),
        },
    );
    input.remote_tombstones = tombstones;
    assert_eq!(
        plan_push(&input).unwrap_err(),
        PushRefusal::InvalidPath(rel("node/state"))
    );

    for bad in ["vault/attachments", "node/state"] {
        let mut input = empty_input();
        input.missing.insert(rel(bad), Timestamp::from_unix(100));
        assert_eq!(
            plan_push(&input).unwrap_err(),
            PushRefusal::InvalidPath(rel(bad))
        );
        let mut input = empty_input();
        input.incomplete.insert(rel(bad));
        if bad == "vault/attachments" {
            assert_eq!(
                plan_push(&input).unwrap_err(),
                PushRefusal::InvalidPath(rel(bad))
            );
        }
        let mut input = empty_input();
        input.repair.insert(rel(bad));
        if bad == "vault/attachments" {
            assert_eq!(
                plan_push(&input).unwrap_err(),
                PushRefusal::InvalidPath(rel(bad))
            );
        }
    }
}
