use vh_domain::backup::{
    AfterCandidate, BackupEntry, BackupId, BackupManifest, CandidateVerdict, LineageVerdict,
    RestorePlan, TickError, TickInput, TickOutcome, adopt_generation, after_candidate,
    decode_lineage, encode_lineage, plan_restore, plan_tick, verdict,
};
use vh_domain::content::ContentHash;

fn h(c: char) -> ContentHash {
    ContentHash::parse(&c.to_string().repeat(64)).expect("hash")
}

fn id(s: &str) -> BackupId {
    BackupId::parse(s).expect("id")
}

fn entry(generation: u64, name: &str, hash: char, size: u64) -> BackupEntry {
    BackupEntry {
        generation,
        id: id(name),
        size,
        hash: h(hash),
    }
}

fn manifest(entries: Vec<BackupEntry>) -> BackupManifest {
    let mut m = BackupManifest::default();
    for e in entries {
        m.insert(e);
    }
    m
}

fn input(manifest: Option<BackupManifest>, hash: char) -> TickInput {
    TickInput {
        db_empty: false,
        remote_manifest: manifest,
        lineage: None,
        local_dump: Some(vh_domain::backup::DumpFingerprint {
            hash: h(hash),
            size: 100,
        }),
        previous_hash: None,
        newest_remote_ok: false,
        keep: 3,
        new_id: id("db-1700000000-aabbccdd"),
    }
}

#[test]
fn backup_id_allows_lowercase_safe_names_only() {
    for good in ["db-1-aabbccdd", "b_1.x", "a"] {
        assert!(BackupId::parse(good).is_ok(), "{good}");
    }
    for bad in [
        "",
        "-leading",
        "UPPER",
        "a/b",
        "..",
        "a..b",
        "has space",
        &"a".repeat(129),
    ] {
        assert!(BackupId::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn manifest_round_trips_strictly_and_orders_by_generation() {
    let m = manifest(vec![entry(2, "db-2", 'b', 20), entry(1, "db-1", 'a', 10)]);
    let encoded = m.encode();
    assert_eq!(
        encoded,
        format!("vh-backup-v1\n1 db-1 10 {}\n2 db-2 20 {}\n", h('a'), h('b'))
    );
    let decoded = BackupManifest::decode(&encoded, 4096).unwrap();
    assert_eq!(decoded, m);
    assert_eq!(decoded.latest().map(|e| e.generation), Some(2));
    assert_eq!(decoded.next_generation(), Some(3));
    let newest: Vec<u64> = decoded.newest_first().map(|e| e.generation).collect();
    assert_eq!(newest, vec![2, 1]);
    for bad in [
        "".to_string(),
        "vh-backup-v2\n".to_string(),
        format!("vh-backup-v1\n0 db-1 10 {}\n", h('a')),
        format!("vh-backup-v1\n1 db-1 {}\n", h('a')),
        format!("vh-backup-v1\n2 db-2 10 {}\n1 db-1 10 {}\n", h('a'), h('b')),
        format!("vh-backup-v1\n1 UPPER 10 {}\n", h('a')),
        format!("vh-backup-v1\n1 db-1 10 {}\n2 db-1 10 {}\n", h('a'), h('b')),
        format!("vh-backup-v1\n1 db-1 nope {}\n", h('a')),
        format!("vh-backup-v1\n1 db-1 10 {}\n\n", h('a')),
        format!("vh-backup-v1\n1 db-1 10 {}", h('a')),
        format!("vh-backup-v1\r\n1 db-1 10 {}\r\n", h('a')),
    ] {
        assert!(
            BackupManifest::decode(&bad, 4096).is_err(),
            "accepted {bad:?}"
        );
    }
    assert!(
        BackupManifest::decode(&encoded, 2).is_err(),
        "must cap bytes"
    );
}

#[test]
fn retain_keeps_newest_and_returns_evicted_in_oldest_first_order() {
    let mut m = manifest(vec![
        entry(1, "db-1", 'a', 1),
        entry(2, "db-2", 'b', 2),
        entry(3, "db-3", 'c', 3),
    ]);
    let evicted = m.retain(2);
    assert_eq!(
        evicted.iter().map(|e| e.generation).collect::<Vec<_>>(),
        vec![1]
    );
    assert_eq!(
        m.entries().map(|e| e.generation).collect::<Vec<_>>(),
        vec![2, 3]
    );
    let all_evicted = m.retain(0);
    assert_eq!(all_evicted.len(), 2);
    assert!(m.is_empty());
}

#[test]
fn lineage_codec_is_strict() {
    assert_eq!(encode_lineage(42), "vh-lineage-v1\n42\n");
    assert_eq!(decode_lineage("vh-lineage-v1\n42\n", 64).unwrap(), 42);
    for bad in [
        "",
        "vh-lineage-v1\n",
        "wrong\n42\n",
        "vh-lineage-v1\nnope\n",
        "vh-lineage-v1\n42\n43\n",
        "vh-lineage-v1\n42\n\n",
        "vh-lineage-v1\n42",
        "vh-lineage-v1\r\n42\r\n",
    ] {
        assert!(decode_lineage(bad, 1024).is_err(), "accepted {bad:?}");
    }
    assert!(decode_lineage("vh-lineage-v1\n42\n", 5).is_err());
}

#[test]
fn lineage_verdict_matches_continuity_rules() {
    assert_eq!(verdict(None, None), LineageVerdict::Proceed);
    assert_eq!(verdict(Some(1), None), LineageVerdict::Proceed);
    assert_eq!(verdict(Some(5), Some(5)), LineageVerdict::Proceed);
    assert_eq!(verdict(Some(6), Some(5)), LineageVerdict::Proceed);
    assert_eq!(verdict(Some(4), Some(5)), LineageVerdict::Refuse);
    assert_eq!(verdict(None, Some(5)), LineageVerdict::Refuse);
}

#[test]
fn empty_database_is_never_dumped() {
    let mut i = input(None, 'a');
    i.db_empty = true;
    assert_eq!(plan_tick(&i).unwrap(), TickOutcome::EmptyDatabase);
    let mut j = input(None, 'a');
    j.local_dump = None;
    assert_eq!(plan_tick(&j).unwrap(), TickOutcome::EmptyDatabase);
    let mut k = input(Some(manifest(vec![entry(1, "db-1", 'a', 1)])), 'a');
    k.lineage = Some(1);
    k.db_empty = true;
    assert_eq!(plan_tick(&k).unwrap(), TickOutcome::EmptyDatabase);
}

#[test]
fn first_push_persists_generation_one() {
    let out = plan_tick(&input(None, 'a')).unwrap();
    let TickOutcome::Persist(plan) = out else {
        panic!("expected persist, got {out:?}");
    };
    assert_eq!(plan.generation, 1);
    assert!(plan.manifest_changed);
    assert_eq!(plan.upload.id, id("db-1700000000-aabbccdd"));
    assert_eq!(plan.upload.hash, h('a'));
    assert!(plan.evicted.is_empty());
    assert_eq!(plan.last_hash, h('a'));
    assert_eq!(plan.manifest.latest().map(|e| e.generation), Some(1));
}

#[test]
fn foreign_or_stale_lineage_refuses_to_push() {
    let m = Some(manifest(vec![entry(5, "db-5", 'e', 5)]));
    let mut i = input(m.clone(), 'a');
    assert_eq!(
        plan_tick(&i).unwrap_err(),
        TickError::LineageRefused {
            known: None,
            latest: 5
        }
    );
    i.lineage = Some(4);
    assert_eq!(
        plan_tick(&i).unwrap_err(),
        TickError::LineageRefused {
            known: Some(4),
            latest: 5
        }
    );
    i.lineage = Some(5);
    assert!(matches!(plan_tick(&i).unwrap(), TickOutcome::Persist(_)));
    i.lineage = Some(9);
    assert!(matches!(plan_tick(&i).unwrap(), TickOutcome::Persist(_)));
}

#[test]
fn unchanged_dump_is_skipped_only_when_remote_is_verified_same_hash() {
    let m = Some(manifest(vec![entry(1, "db-1", 'a', 100)]));
    let mut i = input(m.clone(), 'a');
    i.lineage = Some(1);
    i.previous_hash = Some(h('a'));
    i.newest_remote_ok = true;
    assert_eq!(
        plan_tick(&i).unwrap(),
        TickOutcome::Unchanged { generation: 1 }
    );

    i.newest_remote_ok = false;
    assert!(matches!(plan_tick(&i).unwrap(), TickOutcome::Persist(_)));

    i.newest_remote_ok = true;
    i.previous_hash = None;
    assert!(matches!(plan_tick(&i).unwrap(), TickOutcome::Persist(_)));

    i.previous_hash = Some(h('a'));
    i.local_dump = Some(vh_domain::backup::DumpFingerprint {
        hash: h('b'),
        size: 100,
    });
    assert!(matches!(plan_tick(&i).unwrap(), TickOutcome::Persist(_)));
}

#[test]
fn persist_prunes_entries_beyond_keep_after_manifest_update() {
    let m = Some(manifest(vec![
        entry(1, "db-1", 'a', 1),
        entry(2, "db-2", 'b', 2),
    ]));
    let mut i = input(m, 'c');
    i.lineage = Some(2);
    i.keep = 2;
    let TickOutcome::Persist(plan) = plan_tick(&i).unwrap() else {
        panic!("persist")
    };
    assert_eq!(plan.generation, 3);
    assert_eq!(
        plan.evicted
            .iter()
            .map(|e| e.generation)
            .collect::<Vec<_>>(),
        vec![1]
    );
    assert_eq!(
        plan.manifest
            .entries()
            .map(|e| e.generation)
            .collect::<Vec<_>>(),
        vec![2, 3]
    );
}

#[test]
fn exhausted_generation_space_is_refused() {
    let mut m = BackupManifest::default();
    m.insert(entry(u64::MAX, "db-max", 'a', 1));
    let mut i = input(Some(m), 'b');
    i.lineage = Some(u64::MAX);
    assert_eq!(plan_tick(&i).unwrap_err(), TickError::GenerationExhausted);
}

#[test]
fn restore_planning_never_overwrites_and_tries_newest_first() {
    let m = manifest(vec![entry(1, "db-1", 'a', 1), entry(2, "db-2", 'b', 2)]);
    assert_eq!(plan_restore(false, None), RestorePlan::NotEmpty);
    assert_eq!(plan_restore(true, None), RestorePlan::NoBackups);
    assert_eq!(
        plan_restore(true, Some(&BackupManifest::default())),
        RestorePlan::NoBackups
    );
    assert_eq!(
        plan_restore(true, Some(&m)),
        RestorePlan::Candidates {
            entries: vec![entry(2, "db-2", 'b', 2), entry(1, "db-1", 'a', 1)],
            continuity: 2,
        }
    );
    assert_eq!(adopt_generation(Some(&m)), Some(2));
    assert_eq!(adopt_generation(None), None);
}

#[test]
fn only_corrupt_candidates_fall_through() {
    assert_eq!(
        after_candidate(CandidateVerdict::Imported),
        AfterCandidate::Done
    );
    assert_eq!(
        after_candidate(CandidateVerdict::Invalid),
        AfterCandidate::TryNext
    );
    assert_eq!(
        after_candidate(CandidateVerdict::LocalFailure),
        AfterCandidate::Refuse
    );
    assert_eq!(
        after_candidate(CandidateVerdict::Aborted),
        AfterCandidate::Aborted
    );
}
