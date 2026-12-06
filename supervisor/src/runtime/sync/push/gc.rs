//! Bounded object GC over one bucket listing. Deletes only objects a
//! durable manifest supersedes or a grace-old tombstone covers; anything else
//! stays because it may be a crash's only copy.

use std::collections::{BTreeMap, BTreeSet};

use crate::config::SyncConfig;
use crate::s3::Client;
use crate::util::log;

use super::super::bucket::store_tombstones;
use super::super::manifest::{MANIFEST_NAME, Manifest};
use super::super::state::{object_key, split_object_key};
use super::super::synced::is_synced_file;
use super::super::tombstone::{MAX_GC_DELETES, TOMBSTONES_NAME, Tombstones, now_unix};

/// Bounded object GC over one listing. Deletes only objects a durable manifest
/// supersedes or a grace-old tombstone covers; anything else stays (it may be a
/// crash's only copy). Never fails the push.
pub(super) fn gc_objects(
    client: &Client,
    cfg: &SyncConfig,
    manifest: &Manifest,
    tombstones: &mut Tombstones,
    abort: &impl Fn() -> bool,
) -> bool {
    let listed = match client.list(cfg.prefix(), abort) {
        Ok(listed) => listed,
        Err(e) => {
            log::info(&format!("state sync: garbage collection skipped ({e})"));
            return false;
        }
    };
    let (deletable, prunable) = tombstones.gc_candidates(now_unix());
    let deletable: BTreeSet<String> = deletable.into_iter().collect();
    let present: BTreeMap<&str, u64> = listed
        .iter()
        .map(|item| (item.key.as_str(), item.size))
        .collect();
    let mut keys: Vec<String> = Vec::new();
    let mut capped = false;
    for item in &listed {
        if abort() {
            return false;
        }
        let key = &item.key;
        let delete = if let Some((rel, sha)) = split_object_key(key, cfg.prefix()) {
            if !is_synced_file(rel, cfg.state_file.as_deref()) {
                continue;
            }
            match manifest.get(rel) {
                Some(current) => {
                    // Never delete a fallback copy while the manifest's
                    // current object is absent or the wrong size: that
                    // copy may be the only restorable version.
                    let current_key =
                        format!("{}{}", cfg.prefix(), object_key(rel, &current.sha256));
                    let legacy_key = format!("{}{rel}", cfg.prefix());
                    let current_present = present
                        .get(current_key.as_str())
                        .is_some_and(|size| *size == current.size)
                        || present
                            .get(legacy_key.as_str())
                            .is_some_and(|size| *size == current.size);
                    (current.sha256 != sha && current_present) || deletable.contains(rel)
                }
                None => deletable.contains(rel),
            }
        } else if let Some(rel) = key.strip_prefix(cfg.prefix()) {
            if rel == MANIFEST_NAME
                || rel == TOMBSTONES_NAME
                || !is_synced_file(rel, cfg.state_file.as_deref())
            {
                continue;
            }
            deletable.contains(rel)
        } else {
            false
        };
        if !delete {
            continue;
        }
        if keys.len() >= MAX_GC_DELETES {
            log::info(&format!(
                "state sync: garbage collection hit its {MAX_GC_DELETES}-delete cap; \
                 the next push continues"
            ));
            capped = true;
            break;
        }
        keys.push(key.clone());
    }
    let mut deletes = 0usize;
    let mut failed = false;
    if !keys.is_empty() {
        match client.delete_many(&keys, abort) {
            Ok(()) => deletes = keys.len(),
            Err(e) => {
                log::err(&format!(
                    "state sync: cannot garbage-collect the selected objects ({e}); \
                     the next push retries"
                ));
                failed = true;
            }
        }
    }
    let mut pruned = false;
    if !failed && !capped {
        for rel in prunable {
            if tombstones.remove(&rel) {
                pruned = true;
            }
        }
    }
    if pruned && let Err(e) = store_tombstones(client, cfg, tombstones, abort) {
        log::err(&format!(
            "state sync: cannot prune the tombstone list ({e}); the next push retries"
        ));
        failed = true;
    }
    if deletes > 0 {
        log::info(&format!(
            "state sync: garbage-collected {deletes} object(s) ({})",
            cfg.remote
        ));
    }
    !failed
}
